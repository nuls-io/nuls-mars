//! OpenAI-compatible inference gateway, backend forwarding, and health probes.
//!
//! The gateway is intentionally small and dependency-light. It serves local
//! HTTP model backends such as vLLM, Ollama, and SGLang, while keeping model
//! discovery and energy accounting in `nuls-ai-service`.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nuls_core::{serialize::NulsReader, Address, ChainId};
use nuls_crypto::{CryptoRegistry, SignatureBundle};
use reqwest::blocking::Client;
use serde_json::{json, Value};
use sha3::{Digest, Sha3_256};
use thiserror::Error;

use crate::{BackendMode, EnergyManager, ModelInfo, ModelRegistry, ModelStatus, NonceTracker};

#[path = "local_backend.rs"]
mod local_backend;

type BackendAddrCache = HashMap<String, Vec<SocketAddr>>;

const MAX_HEADER_BYTES: usize = 32 * 1024;
const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_REQUEST_TIMEOUT_MS: u64 = 15_000;
const DEFAULT_HEALTH_INTERVAL_SECS: u64 = 30;
const DEFAULT_MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_BIND_ADDR: &str = "127.0.0.1:18190";
const DEFAULT_RATE_LIMIT_REQUESTS_PER_MINUTE: u32 = 120;
const DEFAULT_MAX_CONCURRENT_REQUESTS: u32 = 32;
const DEFAULT_BACKEND_MAX_RETRIES: u8 = 1;
const DEFAULT_BACKEND_RETRY_BACKOFF_MS: u64 = 100;
const DEFAULT_ENERGY_PER_1K_TOKENS: u64 = 1_000;
const MAX_SIGNED_REQUEST_LIFETIME_SECS: u64 = 300;
const MIN_INFERENCE_NONCE_BYTES: usize = 16;
const MAX_INFERENCE_NONCE_BYTES: usize = 128;
const INFERENCE_AUTH_DOMAIN: &[u8] = b"NULS-MARS:AI-INFERENCE-AUTH:v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BackendRoutingPolicy {
    #[default]
    PreferSelfHosted,
    PreferRelay,
    Any,
    OnlySelfHosted,
    OnlyRelay,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExternalRelayPolicy {
    Allow,
    #[default]
    RequireOptIn,
    Deny,
}

pub trait InferenceEnergyController: Send + Sync {
    fn available_energy(&self, address: &Address) -> u64;
    fn reserve_energy(
        &self,
        address: &Address,
        request_id: [u8; 32],
        amount: u64,
    ) -> Result<(), String>;
    fn settle_energy(
        &self,
        address: &Address,
        request_id: [u8; 32],
        reserved: u64,
        used: u64,
    ) -> Result<(), String>;
    fn release_energy(
        &self,
        address: &Address,
        request_id: [u8; 32],
        reserved: u64,
    ) -> Result<(), String>;
}

/// Non-durable controller used by unit tests and the standalone in-memory
/// module. Production modules inject the durable provider implementation.
pub struct DirectEnergyController {
    manager: Arc<RwLock<EnergyManager>>,
}

impl DirectEnergyController {
    pub fn new(manager: Arc<RwLock<EnergyManager>>) -> Self {
        Self { manager }
    }
}

impl InferenceEnergyController for DirectEnergyController {
    fn available_energy(&self, address: &Address) -> u64 {
        self.manager
            .read()
            .map(|manager| manager.get_available_energy(address))
            .unwrap_or(0)
    }

    fn reserve_energy(
        &self,
        address: &Address,
        _request_id: [u8; 32],
        amount: u64,
    ) -> Result<(), String> {
        self.manager
            .write()
            .map_err(|_| "energy lock poisoned".to_owned())?
            .reserve_energy(address, amount)
            .map_err(|error| error.to_string())
    }

    fn settle_energy(
        &self,
        address: &Address,
        _request_id: [u8; 32],
        reserved: u64,
        used: u64,
    ) -> Result<(), String> {
        self.manager
            .write()
            .map_err(|_| "energy lock poisoned".to_owned())?
            .settle_reserved_energy(address, reserved, used)
            .map_err(|error| error.to_string())
    }

    fn release_energy(
        &self,
        address: &Address,
        _request_id: [u8; 32],
        reserved: u64,
    ) -> Result<(), String> {
        self.manager
            .write()
            .map_err(|_| "energy lock poisoned".to_owned())?
            .release_reserved_energy(address, reserved)
            .map_err(|error| error.to_string())
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AiInferenceError {
    #[error("AI inference gateway is already running")]
    AlreadyRunning,
    #[error("AI inference gateway bind failed: {0}")]
    Bind(String),
    #[error("AI inference gateway I/O failed: {0}")]
    Io(String),
    #[error("invalid HTTP request: {0}")]
    InvalidRequest(String),
    #[error("request body exceeds configured limit")]
    BodyTooLarge,
    #[error("request is unauthorized")]
    Unauthorized,
    #[error("inference gateway rate limit exceeded")]
    RateLimited,
    #[error("inference gateway concurrency limit exceeded")]
    Overloaded,
    #[error("inference stream terminated after response started: {0}")]
    StreamTerminated(String),
    #[error("inference backend failed: {0}")]
    Backend(String),
    #[error("invalid inference backend endpoint: {0}")]
    InvalidEndpoint(String),
    #[error("invalid address: {0}")]
    InvalidAddress(String),
    #[error("invalid JSON-RPC request: {0}")]
    InvalidJsonRpc(String),
    #[error("energy operation failed: {0}")]
    Energy(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InferenceGatewayConfig {
    pub enabled: bool,
    /// Chain binding for signed inference requests and model registrations.
    pub chain_id: u16,
    pub bind_addr: String,
    pub request_timeout_ms: u64,
    pub health_interval_secs: u64,
    pub max_body_bytes: usize,
    pub auth_token: Option<String>,
    pub routing_policy: BackendRoutingPolicy,
    pub external_relay_policy: ExternalRelayPolicy,
    pub rate_limit_requests_per_minute: u32,
    pub max_concurrent_requests: u32,
    pub backend_max_retries: u8,
    pub backend_retry_backoff_ms: u64,
    pub energy_per_1k_tokens: u64,
    pub require_relay_tls: bool,
    /// Keys are `lowercase-model-id@origin`, values are node-local secrets.
    /// Wildcards and model-name matching are intentionally unsupported so a
    /// credential cannot be forwarded to a different provider endpoint.
    pub backend_auth_tokens: HashMap<String, String>,
    /// Lowercase 32-byte model IDs mapped to the exact operator-approved
    /// backend origin. An on-chain endpoint is never contacted unless it
    /// matches one of these local bindings.
    pub approved_backend_origins: HashMap<String, String>,
    /// Exact lowercase model ID to an operator-owned Unix socket. Model
    /// metadata cannot select a socket or redirect this local binding.
    pub local_backend_sockets: HashMap<String, String>,
}

impl Default for InferenceGatewayConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            chain_id: 1,
            bind_addr: DEFAULT_BIND_ADDR.to_owned(),
            request_timeout_ms: DEFAULT_REQUEST_TIMEOUT_MS,
            health_interval_secs: DEFAULT_HEALTH_INTERVAL_SECS,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            auth_token: None,
            routing_policy: BackendRoutingPolicy::PreferSelfHosted,
            external_relay_policy: ExternalRelayPolicy::RequireOptIn,
            rate_limit_requests_per_minute: DEFAULT_RATE_LIMIT_REQUESTS_PER_MINUTE,
            max_concurrent_requests: DEFAULT_MAX_CONCURRENT_REQUESTS,
            backend_max_retries: DEFAULT_BACKEND_MAX_RETRIES,
            backend_retry_backoff_ms: DEFAULT_BACKEND_RETRY_BACKOFF_MS,
            energy_per_1k_tokens: DEFAULT_ENERGY_PER_1K_TOKENS,
            require_relay_tls: true,
            backend_auth_tokens: HashMap::new(),
            approved_backend_origins: HashMap::new(),
            local_backend_sockets: HashMap::new(),
        }
    }
}

impl InferenceGatewayConfig {
    pub fn validate(&self) -> Result<(), AiInferenceError> {
        for (model_id, path) in &self.local_backend_sockets {
            if !is_lowercase_model_id(model_id) {
                return Err(AiInferenceError::InvalidEndpoint(
                    "local socket requires an exact lowercase model id".to_owned(),
                ));
            }
            local_backend::validate_path(std::path::Path::new(path))
                .map_err(|error| AiInferenceError::InvalidEndpoint(error.to_string()))?;
        }
        if self.bind_addr.parse::<std::net::SocketAddr>().is_err() {
            return Err(AiInferenceError::Bind(format!(
                "invalid bind address {}",
                self.bind_addr
            )));
        }
        if ChainId::new(self.chain_id).is_err() {
            return Err(AiInferenceError::InvalidRequest(
                "chain_id must be a valid NULS chain identifier".to_owned(),
            ));
        }
        if self.request_timeout_ms == 0 || self.request_timeout_ms > 300_000 {
            return Err(AiInferenceError::InvalidRequest(
                "request_timeout_ms must be in 1..=300000".to_owned(),
            ));
        }
        if self.health_interval_secs == 0 || self.health_interval_secs > 86_400 {
            return Err(AiInferenceError::InvalidRequest(
                "health_interval_secs must be in 1..=86400".to_owned(),
            ));
        }
        if self.max_body_bytes == 0 || self.max_body_bytes > MAX_RESPONSE_BYTES {
            return Err(AiInferenceError::InvalidRequest(
                "max_body_bytes must be in 1..=16777216".to_owned(),
            ));
        }
        if self
            .auth_token
            .as_ref()
            .is_some_and(|token| token.len() < 16)
        {
            return Err(AiInferenceError::Unauthorized);
        }
        for (binding, token) in &self.backend_auth_tokens {
            let Some((model_id, origin)) = parse_model_origin_binding(binding) else {
                return Err(AiInferenceError::InvalidEndpoint(
                    "backend credential must bind a lowercase model id to an origin".to_owned(),
                ));
            };
            let approved = self
                .approved_backend_origins
                .get(model_id)
                .and_then(|value| canonical_backend_origin(value));
            if token.len() < 16 || approved.as_deref() != Some(origin) {
                return Err(AiInferenceError::Unauthorized);
            }
        }
        for (model_id, origin) in &self.approved_backend_origins {
            if !is_lowercase_model_id(model_id)
                || canonical_backend_origin(origin).as_deref() != Some(origin.as_str())
            {
                return Err(AiInferenceError::InvalidEndpoint(
                    "approved backend origins require a lowercase model id and a canonical http(s) origin".to_owned(),
                ));
            }
        }
        if self.rate_limit_requests_per_minute == 0
            || self.rate_limit_requests_per_minute > 1_000_000
        {
            return Err(AiInferenceError::InvalidRequest(
                "rate_limit_requests_per_minute must be in 1..=1000000".to_owned(),
            ));
        }
        if self.max_concurrent_requests == 0 || self.max_concurrent_requests > 10_000 {
            return Err(AiInferenceError::InvalidRequest(
                "max_concurrent_requests must be in 1..=10000".to_owned(),
            ));
        }
        if self.backend_retry_backoff_ms > 60_000 {
            return Err(AiInferenceError::InvalidRequest(
                "backend_retry_backoff_ms must be <=60000".to_owned(),
            ));
        }
        if self.energy_per_1k_tokens == 0 || self.energy_per_1k_tokens > 1_000_000_000 {
            return Err(AiInferenceError::InvalidRequest(
                "energy_per_1k_tokens must be in 1..=1000000000".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InferenceServiceSnapshot {
    pub enabled: bool,
    pub running: bool,
    pub bind_addr: String,
    pub request_count: u64,
    pub failed_request_count: u64,
    pub last_health_check_unix_seconds: Option<u64>,
    pub healthy_backend_count: usize,
    pub rate_limited_count: u64,
    pub fallback_count: u64,
}

struct InferenceRuntime {
    config: InferenceGatewayConfig,
    registry: Arc<ModelRegistry>,
    energy_controller: Arc<dyn InferenceEnergyController>,
    rate_limiter: Arc<Mutex<RateLimitState>>,
    in_flight_connections: Arc<AtomicU64>,
    backend_addr_cache: Arc<RwLock<BackendAddrCache>>,
    request_nonces: Arc<NonceTracker>,
    rate_limited_count: Arc<AtomicU64>,
    fallback_count: Arc<AtomicU64>,
}

struct RateLimitState {
    window_started: Instant,
    requests_in_window: u32,
    in_flight: u32,
}

struct RateLimitPermit {
    state: Arc<Mutex<RateLimitState>>,
}

impl Drop for RateLimitPermit {
    fn drop(&mut self) {
        if let Ok(mut state) = self.state.lock() {
            state.in_flight = state.in_flight.saturating_sub(1);
        }
    }
}

struct ConnectionPermit {
    in_flight: Arc<AtomicU64>,
}

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        self.in_flight
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                Some(current.saturating_sub(1))
            })
            .ok();
    }
}

pub struct InferenceService {
    config: InferenceGatewayConfig,
    registry: Arc<ModelRegistry>,
    energy_controller: Arc<dyn InferenceEnergyController>,
    shutdown: Arc<AtomicBool>,
    running: Arc<AtomicBool>,
    accept_thread: Mutex<Option<JoinHandle<()>>>,
    health_thread: Mutex<Option<JoinHandle<()>>>,
    request_count: Arc<AtomicU64>,
    failed_request_count: Arc<AtomicU64>,
    last_health_check_unix_seconds: Arc<AtomicU64>,
    healthy_backend_count: Arc<AtomicU64>,
    rate_limited_count: Arc<AtomicU64>,
    fallback_count: Arc<AtomicU64>,
}

impl InferenceService {
    pub fn new(
        config: InferenceGatewayConfig,
        registry: Arc<ModelRegistry>,
        energy_controller: Arc<dyn InferenceEnergyController>,
    ) -> Self {
        Self {
            config,
            registry,
            energy_controller,
            shutdown: Arc::new(AtomicBool::new(false)),
            running: Arc::new(AtomicBool::new(false)),
            accept_thread: Mutex::new(None),
            health_thread: Mutex::new(None),
            request_count: Arc::new(AtomicU64::new(0)),
            failed_request_count: Arc::new(AtomicU64::new(0)),
            last_health_check_unix_seconds: Arc::new(AtomicU64::new(0)),
            healthy_backend_count: Arc::new(AtomicU64::new(0)),
            rate_limited_count: Arc::new(AtomicU64::new(0)),
            fallback_count: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn config(&self) -> &InferenceGatewayConfig {
        &self.config
    }

    pub fn snapshot(&self) -> InferenceServiceSnapshot {
        InferenceServiceSnapshot {
            enabled: self.config.enabled,
            running: self.running.load(Ordering::Acquire),
            bind_addr: self.config.bind_addr.clone(),
            request_count: self.request_count.load(Ordering::Relaxed),
            failed_request_count: self.failed_request_count.load(Ordering::Relaxed),
            last_health_check_unix_seconds: match self
                .last_health_check_unix_seconds
                .load(Ordering::Relaxed)
            {
                0 => None,
                value => Some(value),
            },
            healthy_backend_count: self.healthy_backend_count.load(Ordering::Relaxed) as usize,
            rate_limited_count: self.rate_limited_count.load(Ordering::Relaxed),
            fallback_count: self.fallback_count.load(Ordering::Relaxed),
        }
    }

    pub fn start(&self) -> Result<(), AiInferenceError> {
        if !self.config.enabled {
            return Ok(());
        }
        self.config.validate()?;
        if self.running.swap(true, Ordering::AcqRel) {
            return Err(AiInferenceError::AlreadyRunning);
        }
        let listener = match TcpListener::bind(&self.config.bind_addr) {
            Ok(listener) => listener,
            Err(error) => {
                self.running.store(false, Ordering::Release);
                return Err(AiInferenceError::Bind(error.to_string()));
            }
        };
        listener
            .set_nonblocking(true)
            .map_err(|error| AiInferenceError::Io(error.to_string()))?;
        self.shutdown.store(false, Ordering::Release);

        let runtime = Arc::new(InferenceRuntime {
            config: self.config.clone(),
            registry: self.registry.clone(),
            energy_controller: self.energy_controller.clone(),
            in_flight_connections: Arc::new(AtomicU64::new(0)),
            rate_limiter: Arc::new(Mutex::new(RateLimitState {
                window_started: Instant::now(),
                requests_in_window: 0,
                in_flight: 0,
            })),
            backend_addr_cache: Arc::new(RwLock::new(HashMap::new())),
            request_nonces: Arc::new(NonceTracker::new()),
            rate_limited_count: self.rate_limited_count.clone(),
            fallback_count: self.fallback_count.clone(),
        });
        let request_count = self.request_count.clone();
        let failed_request_count = self.failed_request_count.clone();
        let shutdown = self.shutdown.clone();
        let accept_runtime = runtime.clone();
        let accept_thread = thread::Builder::new()
            .name("nuls-ai-gateway".to_owned())
            .spawn(move || {
                while !shutdown.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let connection_permit = match acquire_connection_permit(&accept_runtime)
                            {
                                Ok(permit) => permit,
                                Err(error) => {
                                    let _ = write_json_response(
                                        &mut stream,
                                        inference_error_status(&error),
                                        json!({"error": error.to_string()}),
                                    );
                                    continue;
                                }
                            };
                            let runtime = accept_runtime.clone();
                            let request_count = request_count.clone();
                            let failed_request_count = failed_request_count.clone();
                            thread::spawn(move || {
                                let result = handle_connection(stream, &runtime, connection_permit);
                                request_count.fetch_add(1, Ordering::Relaxed);
                                if result.is_err() {
                                    failed_request_count.fetch_add(1, Ordering::Relaxed);
                                }
                            });
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(20));
                        }
                        Err(_) => break,
                    }
                }
            })
            .map_err(|error| AiInferenceError::Io(error.to_string()))?;
        let health_shutdown = self.shutdown.clone();
        let health_runtime = runtime;
        let last_health = self.last_health_check_unix_seconds.clone();
        let healthy_count = self.healthy_backend_count.clone();
        let health_thread = thread::Builder::new()
            .name("nuls-ai-health".to_owned())
            .spawn(move || {
                while !health_shutdown.load(Ordering::Acquire) {
                    let healthy = probe_models(&health_runtime);
                    last_health.store(unix_seconds(), Ordering::Relaxed);
                    healthy_count.store(healthy as u64, Ordering::Relaxed);
                    let wait = health_runtime.config.health_interval_secs.min(60);
                    for _ in 0..wait {
                        if health_shutdown.load(Ordering::Acquire) {
                            return;
                        }
                        thread::sleep(Duration::from_secs(1));
                    }
                }
            })
            .map_err(|error| AiInferenceError::Io(error.to_string()))?;
        *self
            .accept_thread
            .lock()
            .map_err(|_| AiInferenceError::Io("accept thread lock poisoned".to_owned()))? =
            Some(accept_thread);
        *self
            .health_thread
            .lock()
            .map_err(|_| AiInferenceError::Io("health thread lock poisoned".to_owned()))? =
            Some(health_thread);
        Ok(())
    }

    pub fn stop(&self) -> Result<(), AiInferenceError> {
        if !self.running.swap(false, Ordering::AcqRel) {
            return Ok(());
        }
        self.shutdown.store(true, Ordering::Release);
        if let Some(handle) = self
            .accept_thread
            .lock()
            .map_err(|_| AiInferenceError::Io("accept thread lock poisoned".to_owned()))?
            .take()
        {
            let _ = handle.join();
        }
        if let Some(handle) = self
            .health_thread
            .lock()
            .map_err(|_| AiInferenceError::Io("health thread lock poisoned".to_owned()))?
            .take()
        {
            let _ = handle.join();
        }
        Ok(())
    }
}

impl Drop for InferenceService {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

struct HttpRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn handle_connection(
    mut stream: TcpStream,
    runtime: &InferenceRuntime,
    _connection_permit: ConnectionPermit,
) -> Result<(), AiInferenceError> {
    let timeout = Duration::from_millis(runtime.config.request_timeout_ms);
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|error| AiInferenceError::Io(error.to_string()))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|error| AiInferenceError::Io(error.to_string()))?;
    let request = match read_http_request(&mut stream, runtime.config.max_body_bytes) {
        Ok(request) => request,
        Err(error) => {
            let status = inference_error_status(&error);
            let _ = write_json_response(&mut stream, status, json!({"error": error.to_string()}));
            return Err(error);
        }
    };
    if let Some(expected) = runtime.config.auth_token.as_deref() {
        let supplied = request
            .headers
            .get("authorization")
            .and_then(|value| value.strip_prefix("Bearer "));
        if supplied != Some(expected) {
            return write_json_response(&mut stream, 401, json!({"error":"unauthorized"}));
        }
    }
    let _request_permit = if request.method == "POST"
        && matches!(
            request.path.as_str(),
            "/v1/chat/completions" | "/v1/completions" | "/v1/embeddings" | "/v1/jsonrpc"
        ) {
        match acquire_request_permit(runtime) {
            Ok(permit) => Some(permit),
            Err(error) => {
                let status = inference_error_status(&error);
                let _ =
                    write_json_response(&mut stream, status, json!({"error": error.to_string()}));
                return Err(error);
            }
        }
    } else {
        None
    };
    let result = match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/healthz") => write_json_response(
            &mut stream,
            200,
            json!({"status":"ok","gateway":runtime.config.bind_addr}),
        ),
        ("GET", "/v1/models") => {
            write_json_response(&mut stream, 200, models_json(&runtime.registry))
        }
        ("POST", "/v1/chat/completions")
        | ("POST", "/v1/completions")
        | ("POST", "/v1/embeddings") => handle_inference_request(&mut stream, runtime, &request),
        ("POST", "/v1/jsonrpc") => handle_json_rpc(&mut stream, runtime, &request),
        _ => write_json_response(&mut stream, 404, json!({"error":"route_not_found"})),
    };
    if let Err(error) = &result {
        if matches!(error, AiInferenceError::StreamTerminated(_)) {
            let _ = stream.shutdown(Shutdown::Both);
            return result;
        }
        let _ = write_json_response(
            &mut stream,
            inference_error_status(error),
            json!({"error": error.to_string()}),
        );
    }
    let _ = stream.shutdown(Shutdown::Both);
    result
}

fn inference_error_status(error: &AiInferenceError) -> u16 {
    match error {
        AiInferenceError::Unauthorized => 401,
        AiInferenceError::RateLimited => 429,
        AiInferenceError::Overloaded => 503,
        AiInferenceError::BodyTooLarge => 413,
        AiInferenceError::Backend(_) | AiInferenceError::InvalidEndpoint(_) => 502,
        AiInferenceError::Energy(_) => 402,
        AiInferenceError::InvalidRequest(_) | AiInferenceError::InvalidJsonRpc(_) => 400,
        _ => 500,
    }
}

fn acquire_request_permit(runtime: &InferenceRuntime) -> Result<RateLimitPermit, AiInferenceError> {
    let mut state = runtime
        .rate_limiter
        .lock()
        .map_err(|_| AiInferenceError::Io("rate limiter lock poisoned".to_owned()))?;
    if state.window_started.elapsed() >= Duration::from_secs(60) {
        state.window_started = Instant::now();
        state.requests_in_window = 0;
    }
    if state.requests_in_window >= runtime.config.rate_limit_requests_per_minute {
        runtime.rate_limited_count.fetch_add(1, Ordering::Relaxed);
        return Err(AiInferenceError::RateLimited);
    }
    if state.in_flight >= runtime.config.max_concurrent_requests {
        return Err(AiInferenceError::Overloaded);
    }
    state.requests_in_window = state.requests_in_window.saturating_add(1);
    state.in_flight = state.in_flight.saturating_add(1);
    Ok(RateLimitPermit {
        state: runtime.rate_limiter.clone(),
    })
}

fn acquire_connection_permit(
    runtime: &InferenceRuntime,
) -> Result<ConnectionPermit, AiInferenceError> {
    let limit = runtime.config.max_concurrent_requests.max(1) as u64;
    runtime
        .in_flight_connections
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
            if current < limit {
                Some(current.saturating_add(1))
            } else {
                None
            }
        })
        .map_err(|_| AiInferenceError::Overloaded)?;
    Ok(ConnectionPermit {
        in_flight: runtime.in_flight_connections.clone(),
    })
}

fn read_http_request(
    stream: &mut TcpStream,
    max_body_bytes: usize,
) -> Result<HttpRequest, AiInferenceError> {
    // Accepted sockets can inherit a nonblocking listener on some platforms.
    // This synchronous parser relies on the installed read timeout, not EAGAIN.
    stream
        .set_nonblocking(false)
        .map_err(|error| AiInferenceError::Io(error.to_string()))?;
    let mut bytes = Vec::new();
    let mut header_end = None;
    while header_end.is_none() {
        let mut chunk = [0u8; 4096];
        let read = stream
            .read(&mut chunk)
            .map_err(|error| AiInferenceError::Io(error.to_string()))?;
        if read == 0 {
            return Err(AiInferenceError::InvalidRequest(
                "connection closed before headers".to_owned(),
            ));
        }
        bytes.extend_from_slice(&chunk[..read]);
        if bytes.len() > MAX_HEADER_BYTES + max_body_bytes {
            return Err(AiInferenceError::BodyTooLarge);
        }
        header_end = bytes
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .map(|index| index + 4);
    }
    let header_end = header_end.expect("header end checked");
    if header_end > MAX_HEADER_BYTES {
        return Err(AiInferenceError::InvalidRequest(
            "HTTP headers too large".to_owned(),
        ));
    }
    let header_text = std::str::from_utf8(&bytes[..header_end])
        .map_err(|_| AiInferenceError::InvalidRequest("headers are not UTF-8".to_owned()))?;
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_owned();
    let path = parts.next().unwrap_or_default().to_owned();
    let version = parts.next().unwrap_or_default();
    if parts.next().is_some() || method.is_empty() || path.is_empty() || version != "HTTP/1.1" {
        return Err(AiInferenceError::InvalidRequest(
            "malformed request line".to_owned(),
        ));
    }
    let mut headers = HashMap::new();
    for line in lines.filter(|line| !line.is_empty()) {
        let (key, value) = line
            .split_once(':')
            .ok_or_else(|| AiInferenceError::InvalidRequest("malformed header".to_owned()))?;
        headers.insert(key.trim().to_ascii_lowercase(), value.trim().to_owned());
    }
    let content_length = headers
        .get("content-length")
        .map(|value| value.parse::<usize>())
        .transpose()
        .map_err(|_| AiInferenceError::InvalidRequest("invalid content-length".to_owned()))?
        .unwrap_or(0);
    if content_length > max_body_bytes {
        return Err(AiInferenceError::BodyTooLarge);
    }
    while bytes.len() < header_end + content_length {
        let mut chunk = [0u8; 8192];
        let read = stream
            .read(&mut chunk)
            .map_err(|error| AiInferenceError::Io(error.to_string()))?;
        if read == 0 {
            return Err(AiInferenceError::InvalidRequest(
                "body truncated".to_owned(),
            ));
        }
        bytes.extend_from_slice(&chunk[..read]);
    }
    Ok(HttpRequest {
        method,
        path,
        headers,
        body: bytes[header_end..header_end + content_length].to_vec(),
    })
}

fn write_json_response(
    stream: &mut TcpStream,
    status: u16,
    value: Value,
) -> Result<(), AiInferenceError> {
    let body =
        serde_json::to_vec(&value).map_err(|error| AiInferenceError::Io(error.to_string()))?;
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        402 => "Payment Required",
        404 => "Not Found",
        429 => "Too Many Requests",
        413 => "Payload Too Large",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    };
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(header.as_bytes())
        .and_then(|_| stream.write_all(&body))
        .map_err(|error| AiInferenceError::Io(error.to_string()))
}

fn models_json(registry: &ModelRegistry) -> Value {
    let data: Vec<Value> = registry
        .get_available_models()
        .into_iter()
        .map(|info| model_json(&info))
        .collect();
    json!({"object":"list","data":data})
}

fn model_json(info: &ModelInfo) -> Value {
    json!({
        "id": info.model.model_name,
        "object": "model",
        "owned_by": info.provider_address.to_string(),
        "family": info.model.model_family,
        "backend_mode": match info.model.backend_mode {
            BackendMode::SelfHosted => "self_hosted",
            BackendMode::Relay => "relay",
        },
        "engine": format!("{:?}", info.model.engine),
        "endpoint": info.model.endpoint,
        "capabilities": info.model.capabilities.iter().map(|value| format!("{value:?}")).collect::<Vec<_>>(),
    })
}

struct EnergyReservation {
    controller: Arc<dyn InferenceEnergyController>,
    address: Address,
    request_id: [u8; 32],
    reserved: u64,
    settled: bool,
    /// Served/possibly served work or a failed durable settlement must retain
    /// its hold until a trusted usage receipt resolves the outcome.
    retain_on_error: bool,
}

#[derive(Debug, Clone)]
struct AuthenticatedInferenceRequest {
    address: Address,
    nonce: String,
}

/// Verify the per-request proof before any model selection, connection, or
/// energy reservation.  The signed bytes are deliberately binary and length
/// prefixed, so fields cannot be reinterpreted through concatenation.
fn authenticate_inference_request(
    runtime: &InferenceRuntime,
    request: &HttpRequest,
    payload: &Value,
) -> Result<AuthenticatedInferenceRequest, AiInferenceError> {
    let address_text = request
        .headers
        .get("x-nuls-address")
        .ok_or(AiInferenceError::Unauthorized)?;
    let address =
        Address::from_string_address(address_text).map_err(|_| AiInferenceError::Unauthorized)?;
    let chain_id =
        ChainId::new(runtime.config.chain_id).map_err(|_| AiInferenceError::Unauthorized)?;
    if address.chain_id() != chain_id {
        return Err(AiInferenceError::Unauthorized);
    }

    let nonce = request
        .headers
        .get("x-nuls-request-nonce")
        .ok_or(AiInferenceError::Unauthorized)?;
    if !valid_inference_nonce(nonce) {
        return Err(AiInferenceError::Unauthorized);
    }
    let expiry_unix_seconds = request
        .headers
        .get("x-nuls-request-expiry")
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or(AiInferenceError::Unauthorized)?;
    let now = unix_seconds();
    if expiry_unix_seconds < now
        || expiry_unix_seconds.saturating_sub(now) > MAX_SIGNED_REQUEST_LIFETIME_SECS
    {
        return Err(AiInferenceError::Unauthorized);
    }

    let model = payload
        .get("model")
        .and_then(Value::as_str)
        .filter(|model| !model.is_empty())
        .ok_or(AiInferenceError::Unauthorized)?;
    let signature_bytes = hex::decode(
        request
            .headers
            .get("x-nuls-request-signature")
            .ok_or(AiInferenceError::Unauthorized)?,
    )
    .map_err(|_| AiInferenceError::Unauthorized)?;
    let mut reader = NulsReader::new(&signature_bytes);
    let signature =
        SignatureBundle::decode(&mut reader).map_err(|_| AiInferenceError::Unauthorized)?;
    if !reader.is_finished() || signature.suite != address.crypto_suite() {
        return Err(AiInferenceError::Unauthorized);
    }
    let derived_address = Address::from_public_key(
        chain_id,
        address.address_type(),
        signature.suite,
        &signature.public_key,
    );
    if derived_address != address {
        return Err(AiInferenceError::Unauthorized);
    }
    let signed = inference_auth_preimage(
        runtime.config.chain_id,
        &request.method,
        &request.path,
        model,
        nonce,
        expiry_unix_seconds,
        &request.body,
    );
    CryptoRegistry::new()
        .verify(&signed, &signature)
        .map_err(|_| AiInferenceError::Unauthorized)?;

    // Include the identity in the replay key.  A nonce is scoped to the
    // signer, while an expiry cap bounds loss on process restart (the durable
    // service keeps the billing ledger, but this gateway deliberately has no
    // anonymous request path).
    let replay_key = format!("{}:{nonce}", address);
    if !runtime.request_nonces.check_and_record(&replay_key) {
        return Err(AiInferenceError::Unauthorized);
    }
    Ok(AuthenticatedInferenceRequest {
        address,
        nonce: nonce.clone(),
    })
}

fn valid_inference_nonce(nonce: &str) -> bool {
    let bytes = nonce.as_bytes();
    (MIN_INFERENCE_NONCE_BYTES..=MAX_INFERENCE_NONCE_BYTES).contains(&bytes.len())
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'_'))
}

fn inference_auth_preimage(
    chain_id: u16,
    method: &str,
    path: &str,
    model: &str,
    nonce: &str,
    expiry_unix_seconds: u64,
    body: &[u8],
) -> Vec<u8> {
    fn append_field(out: &mut Vec<u8>, field: &[u8]) {
        out.extend_from_slice(&(field.len() as u32).to_be_bytes());
        out.extend_from_slice(field);
    }

    let body_digest = Sha3_256::digest(body);
    let mut out = Vec::with_capacity(
        INFERENCE_AUTH_DOMAIN.len()
            + 2
            + method.len()
            + path.len()
            + model.len()
            + nonce.len()
            + 8
            + body_digest.len()
            + 24,
    );
    append_field(&mut out, INFERENCE_AUTH_DOMAIN);
    out.extend_from_slice(&chain_id.to_be_bytes());
    append_field(&mut out, method.as_bytes());
    append_field(&mut out, path.as_bytes());
    append_field(&mut out, model.as_bytes());
    append_field(&mut out, nonce.as_bytes());
    out.extend_from_slice(&expiry_unix_seconds.to_be_bytes());
    append_field(&mut out, &body_digest);
    out
}

impl EnergyReservation {
    fn settle(
        &mut self,
        response_body: &[u8],
        config: &InferenceGatewayConfig,
    ) -> Result<(), AiInferenceError> {
        let used = response_energy(response_body, config.energy_per_1k_tokens);
        self.settle_with_usage(used)
    }

    fn settle_stream(
        &mut self,
        response_body: &[u8],
        config: &InferenceGatewayConfig,
    ) -> Result<(), AiInferenceError> {
        let Some(used) = stream_response_energy(response_body, config.energy_per_1k_tokens) else {
            self.retain_on_error = true;
            return Err(AiInferenceError::Energy(
                "stream ended without trusted usage; reservation retained for recovery".to_owned(),
            ));
        };
        self.settle_with_usage(Some(used))
    }

    fn stream_failed(
        &mut self,
        captured: &[u8],
        config: &InferenceGatewayConfig,
    ) -> Result<(), AiInferenceError> {
        if let Some(used) = stream_response_energy(captured, config.energy_per_1k_tokens) {
            self.settle_with_usage(Some(used))
        } else {
            self.release()
        }
    }

    fn settle_with_usage(&mut self, used: Option<u64>) -> Result<(), AiInferenceError> {
        let used = used.unwrap_or(self.reserved).max(1);
        self.retain_on_error = true;
        // A provider-reported amount above the server-authorized reservation
        // must never be silently truncated.  Consume the full preauthorized
        // ceiling, then fail the request: accepting the oversized response
        // would undercharge it, while releasing the hold would make an
        // over-delivering backend free to the caller.
        if used > self.reserved {
            self.controller
                .settle_energy(&self.address, self.request_id, self.reserved, self.reserved)
                .map_err(AiInferenceError::Energy)?;
            self.settled = true;
            return Err(AiInferenceError::Energy(
                "backend usage exceeds the server-authorized reservation".to_owned(),
            ));
        }
        self.controller
            .settle_energy(&self.address, self.request_id, self.reserved, used)
            .map_err(AiInferenceError::Energy)?;
        self.settled = true;
        Ok(())
    }

    fn release(&mut self) -> Result<(), AiInferenceError> {
        if !self.settled && !self.retain_on_error {
            self.controller
                .release_energy(&self.address, self.request_id, self.reserved)
                .map_err(AiInferenceError::Energy)?;
            self.settled = true;
        }
        Ok(())
    }
}

impl Drop for EnergyReservation {
    fn drop(&mut self) {
        let _ = self.release();
    }
}

fn handle_inference_request(
    stream: &mut TcpStream,
    runtime: &InferenceRuntime,
    request: &HttpRequest,
) -> Result<(), AiInferenceError> {
    let payload: Value = serde_json::from_slice(&request.body)
        .map_err(|error| AiInferenceError::InvalidRequest(error.to_string()))?;
    let authenticated = authenticate_inference_request(runtime, request, &payload)?;
    let stream_requested = payload
        .get("stream")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let model_name = payload
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if model_name.is_empty() {
        return Err(AiInferenceError::InvalidRequest(
            "a model selector is required for signed inference".to_owned(),
        ));
    }
    let mut candidates: Vec<ModelInfo> = runtime
        .registry
        .get_available_models()
        .into_iter()
        .filter(|info| {
            model_name.is_empty()
                || info.model.model_name == model_name
                || info.model.model_family == model_name
        })
        .filter(|info| backend_mode_allowed(info.model.backend_mode, runtime, request))
        .collect();
    candidates.sort_by_key(|info| {
        (
            backend_mode_rank(info.model.backend_mode, runtime.config.routing_policy),
            info.model.model_id,
        )
    });
    if candidates.is_empty() {
        return write_json_response(stream, 503, json!({"error":"no_online_model"}));
    }
    let request_id = inference_request_id(runtime.config.chain_id, &authenticated);
    let mut reservation = reserve_request_energy(runtime, &authenticated, &payload, request_id)?;
    let mut last_error = None;
    for (index, selected) in candidates.iter().enumerate() {
        if index > 0 {
            runtime.fallback_count.fetch_add(1, Ordering::Relaxed);
        }
        if stream_requested {
            match forward_stream(selected, &request.path, &request.body, runtime) {
                Ok(ForwardedStreamResponse::Streaming(response)) => {
                    return write_stream_response(
                        stream,
                        response,
                        Some(&mut reservation),
                        &runtime.config,
                    );
                }
                Ok(ForwardedStreamResponse::Buffered(response))
                    if !retryable_backend_status(response.status) =>
                {
                    reservation.release()?;
                    return write_raw_response(stream, response);
                }
                Ok(ForwardedStreamResponse::Buffered(response)) => {
                    last_error = Some(AiInferenceError::Backend(format!(
                        "backend returned HTTP {}",
                        response.status
                    )));
                }
                Err(error) => last_error = Some(error),
            }
        } else {
            match forward_json(selected, &request.path, &request.body, runtime) {
                Ok(response) if (200..300).contains(&response.status) => {
                    reservation.settle(&response.body, &runtime.config)?;
                    return write_raw_response(stream, response);
                }
                Ok(response) if !retryable_backend_status(response.status) => {
                    reservation.release()?;
                    return write_raw_response(stream, response);
                }
                Ok(response) => {
                    last_error = Some(AiInferenceError::Backend(format!(
                        "backend returned HTTP {}",
                        response.status
                    )));
                }
                Err(error) => last_error = Some(error),
            }
        }
    }
    reservation.release()?;
    Err(last_error.unwrap_or_else(|| AiInferenceError::Backend("all backends failed".to_owned())))
}

fn reserve_request_energy(
    runtime: &InferenceRuntime,
    authenticated: &AuthenticatedInferenceRequest,
    payload: &Value,
    request_id: [u8; 32],
) -> Result<EnergyReservation, AiInferenceError> {
    let amount = requested_energy(payload, &runtime.config)?;
    runtime
        .energy_controller
        .reserve_energy(&authenticated.address, request_id, amount)
        .map_err(AiInferenceError::Energy)?;
    Ok(EnergyReservation {
        controller: runtime.energy_controller.clone(),
        address: authenticated.address,
        request_id,
        reserved: amount,
        settled: false,
        retain_on_error: false,
    })
}

fn requested_energy(
    payload: &Value,
    config: &InferenceGatewayConfig,
) -> Result<u64, AiInferenceError> {
    let max_tokens = payload
        .get("max_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(4_096);
    if max_tokens > 1_000_000 {
        return Err(AiInferenceError::InvalidRequest(
            "max_tokens must not exceed 1000000".to_owned(),
        ));
    }
    // The gateway must reserve from server-derived request bounds. Do not
    // honor a caller-provided `energy` field: it cannot safely price a larger
    // prompt or completion. JSON bytes are a deliberately conservative upper
    // bound for prompt tokens, while `max_tokens` bounds completion output.
    let mut pricing_payload = payload.clone();
    if let Some(object) = pricing_payload.as_object_mut() {
        object.remove("energy");
    }
    let prompt_upper_bound = serde_json::to_vec(&pricing_payload)
        .map_err(|error| AiInferenceError::InvalidRequest(error.to_string()))?
        .len() as u64;
    max_tokens
        .checked_add(prompt_upper_bound)
        .ok_or_else(|| AiInferenceError::Energy("estimated token amount overflow".to_owned()))?
        .saturating_add(999)
        .checked_div(1_000)
        .unwrap_or(1)
        .max(1)
        .checked_mul(config.energy_per_1k_tokens)
        .ok_or_else(|| AiInferenceError::Energy("estimated energy amount overflow".to_owned()))
}

fn response_energy(body: &[u8], energy_per_1k_tokens: u64) -> Option<u64> {
    let value: Value = serde_json::from_slice(body).ok()?;
    usage_energy(&value, energy_per_1k_tokens)
}

fn stream_response_energy(body: &[u8], energy_per_1k_tokens: u64) -> Option<u64> {
    let mut measured = None;
    for line in body.split(|byte| *byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let Some(data) = line.strip_prefix(b"data:") else {
            continue;
        };
        let data = data.strip_prefix(b" ").unwrap_or(data);
        if data == b"[DONE]" {
            continue;
        }
        if let Ok(value) = serde_json::from_slice::<Value>(data) {
            if let Some(energy) = usage_energy(&value, energy_per_1k_tokens) {
                measured = Some(measured.map_or(energy, |previous: u64| previous.max(energy)));
            }
        }
    }
    measured.or_else(|| response_energy(body, energy_per_1k_tokens))
}

fn usage_energy(value: &Value, energy_per_1k_tokens: u64) -> Option<u64> {
    let usage = value.get("usage")?;
    let total_tokens = usage
        .get("total_tokens")
        .and_then(Value::as_u64)
        .or_else(|| {
            usage
                .get("prompt_tokens")
                .and_then(Value::as_u64)
                .zip(usage.get("completion_tokens").and_then(Value::as_u64))
                .map(|(prompt, completion)| prompt.saturating_add(completion))
        })?;
    total_tokens
        .saturating_add(999)
        .checked_div(1_000)
        .unwrap_or(1)
        .max(1)
        .checked_mul(energy_per_1k_tokens)
}

fn write_stream_response(
    stream: &mut impl Write,
    mut response: BackendStreamResponse,
    mut reservation: Option<&mut EnergyReservation>,
    config: &InferenceGatewayConfig,
) -> Result<(), AiInferenceError> {
    let reason = http_reason(response.status);
    let header = format!(
        "HTTP/1.1 {} {reason}\r\nContent-Type: {}\r\nCache-Control: no-cache\r\nX-Accel-Buffering: no\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        response.status, response.content_type
    );
    if let Err(error) = stream.write_all(header.as_bytes()) {
        if let Some(reservation) = reservation.as_mut() {
            let _ = reservation.release();
        }
        return Err(AiInferenceError::StreamTerminated(error.to_string()));
    }

    let mut captured = Vec::new();
    let mut buffer = [0u8; 8 * 1024];
    loop {
        let read = match response.response.read(&mut buffer) {
            Ok(read) => read,
            Err(error) => {
                if let Some(reservation) = reservation.as_mut() {
                    let _ = reservation.stream_failed(&captured, config);
                }
                finish_stream_with_error(stream, &error.to_string());
                return Err(AiInferenceError::StreamTerminated(error.to_string()));
            }
        };
        if read == 0 {
            break;
        }
        let Some(next_size) = captured.len().checked_add(read) else {
            let message = "backend stream response size overflow";
            if let Some(reservation) = reservation.as_mut() {
                let _ = reservation.stream_failed(&captured, config);
            }
            finish_stream_with_error(stream, message);
            return Err(AiInferenceError::StreamTerminated(message.to_owned()));
        };
        if next_size > MAX_RESPONSE_BYTES {
            let message = "backend stream response too large";
            if let Some(reservation) = reservation.as_mut() {
                let _ = reservation.stream_failed(&captured, config);
            }
            finish_stream_with_error(stream, message);
            return Err(AiInferenceError::StreamTerminated(message.to_owned()));
        }
        captured.extend_from_slice(&buffer[..read]);
        if let Some(reservation) = reservation.as_mut() {
            // A failing write_all cannot prove zero body bytes were delivered.
            // Mark before attempting the write, not only after it succeeds.
            reservation.retain_on_error = true;
        }
        if let Err(error) = write_chunked_part(stream, &buffer[..read]) {
            if let Some(reservation) = reservation.as_mut() {
                let _ = reservation.stream_failed(&captured, config);
            }
            return Err(AiInferenceError::StreamTerminated(error.to_string()));
        }
    }

    if let Some(reservation) = reservation.as_mut() {
        if let Err(error) = reservation.settle_stream(&captured, config) {
            let message = error.to_string();
            let _ = reservation.release();
            finish_stream_with_error(stream, &message);
            return Err(AiInferenceError::StreamTerminated(message));
        }
    }
    stream
        .write_all(b"0\r\n\r\n")
        .map_err(|error| AiInferenceError::StreamTerminated(error.to_string()))
}

fn write_chunked_part(stream: &mut impl Write, body: &[u8]) -> std::io::Result<()> {
    if body.is_empty() {
        return Ok(());
    }
    write!(stream, "{:X}\r\n", body.len())?;
    stream.write_all(body)?;
    stream.write_all(b"\r\n")?;
    stream.flush()
}

fn finish_stream_with_error(stream: &mut impl Write, message: &str) {
    let body = serde_json::to_vec(&json!({"error": message}))
        .unwrap_or_else(|_| b"{\"error\":\"stream terminated\"}".to_vec());
    let mut event = b"event: error\ndata: ".to_vec();
    event.extend_from_slice(&body);
    event.extend_from_slice(b"\n\ndata: [DONE]\n\n");
    let _ = write_chunked_part(stream, &event);
    let _ = stream.write_all(b"0\r\n\r\n");
}

fn inference_request_id(chain_id: u16, authenticated: &AuthenticatedInferenceRequest) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(b"NULS-MARS:AI-INFERENCE-REQUEST:v1");
    hasher.update(chain_id.to_be_bytes());
    hasher.update(authenticated.address.as_bytes());
    hasher.update((authenticated.nonce.len() as u32).to_be_bytes());
    hasher.update(authenticated.nonce.as_bytes());
    // Nonces are one-use per owner for the life of the durable journal. Time,
    // process sequence, re-signing expiry or a different body cannot renew one.
    hasher.finalize().into()
}

fn backend_mode_allowed(
    mode: BackendMode,
    runtime: &InferenceRuntime,
    request: &HttpRequest,
) -> bool {
    if mode.is_relay() {
        match runtime.config.external_relay_policy {
            ExternalRelayPolicy::Allow => {}
            ExternalRelayPolicy::Deny => return false,
            ExternalRelayPolicy::RequireOptIn => {
                let opted_in = request
                    .headers
                    .get("x-nuls-allow-relay")
                    .is_some_and(|value| {
                        matches!(value.to_ascii_lowercase().as_str(), "1" | "true" | "yes")
                    });
                if !opted_in {
                    return false;
                }
            }
        }
    }
    match runtime.config.routing_policy {
        BackendRoutingPolicy::OnlySelfHosted => !mode.is_relay(),
        BackendRoutingPolicy::OnlyRelay => mode.is_relay(),
        _ => true,
    }
}

fn backend_mode_rank(mode: BackendMode, policy: BackendRoutingPolicy) -> u8 {
    match policy {
        BackendRoutingPolicy::PreferRelay => u8::from(!mode.is_relay()),
        _ => u8::from(mode.is_relay()),
    }
}

fn handle_json_rpc(
    stream: &mut TcpStream,
    runtime: &InferenceRuntime,
    request: &HttpRequest,
) -> Result<(), AiInferenceError> {
    let call: Value = serde_json::from_slice(&request.body)
        .map_err(|error| AiInferenceError::InvalidJsonRpc(error.to_string()))?;
    let id = call.get("id").cloned().unwrap_or(Value::Null);
    let method = call
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let params = call.get("params").cloned().unwrap_or_else(|| json!([]));
    let result = match method {
        "ai_getModels" => models_json(&runtime.registry),
        "ai_getHealth" => json!({
            "running": true,
            "bind_addr": runtime.config.bind_addr,
            "models": runtime.registry.get_available_models().len(),
        }),
        "ai_getEnergy" => {
            let address_text = params
                .as_array()
                .and_then(|values| values.first())
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    AiInferenceError::InvalidJsonRpc("ai_getEnergy expects an address".to_owned())
                })?;
            let address = Address::from_string_address(address_text)
                .map_err(|error| AiInferenceError::InvalidAddress(error.to_string()))?;
            let energy = runtime.energy_controller.available_energy(&address);
            json!({"address": address.to_string(), "available": energy})
        }
        "ai_selectProvider" => {
            let family = params
                .as_array()
                .and_then(|values| values.first())
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    AiInferenceError::InvalidJsonRpc(
                        "ai_selectProvider expects a model family".to_owned(),
                    )
                })?;
            match runtime
                .registry
                .get_models_by_family(family)
                .into_iter()
                .next()
            {
                Some(info) => model_json(&info),
                None => Value::Null,
            }
        }
        _ => {
            return write_json_response(
                stream,
                200,
                json!({"jsonrpc":"2.0","error":{"code":-32601,"message":"method not found"},"id":id}),
            )
        }
    };
    write_json_response(
        stream,
        200,
        json!({"jsonrpc":"2.0","result":result,"id":id}),
    )
}

struct RawHttpResponse {
    status: u16,
    content_type: String,
    body: Vec<u8>,
}

struct BackendStreamResponse {
    status: u16,
    content_type: String,
    response: Box<dyn Read + Send>,
}

/// A backend URL paired with the already policy-checked addresses it may use.
/// The URL deliberately retains its hostname so HTTPS keeps normal SNI and
/// certificate validation while reqwest connects only to the approved IP set.
struct ResolvedBackendEndpoint {
    url: reqwest::Url,
    host: String,
    addresses: Vec<SocketAddr>,
}

enum ForwardedStreamResponse {
    Streaming(BackendStreamResponse),
    Buffered(RawHttpResponse),
}

fn backend_client(
    endpoint: &ResolvedBackendEndpoint,
    timeout: Duration,
) -> Result<Client, AiInferenceError> {
    Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .resolve_to_addrs(&endpoint.host, &endpoint.addresses)
        .build()
        .map_err(|error| AiInferenceError::Backend(error.to_string()))
}

fn forward_json(
    model: &ModelInfo,
    request_path: &str,
    body: &[u8],
    runtime: &InferenceRuntime,
) -> Result<RawHttpResponse, AiInferenceError> {
    if let Some(path) = local_backend_socket(model, &runtime.config)? {
        let mut response = local_backend::request(
            std::path::Path::new(path),
            "POST",
            request_path,
            body,
            Duration::from_millis(runtime.config.request_timeout_ms),
        )
        .map_err(|error| AiInferenceError::Backend(error.to_string()))?;
        let mut body = Vec::new();
        response
            .body
            .read_to_end(&mut body)
            .map_err(|error| AiInferenceError::Backend(error.to_string()))?;
        return Ok(RawHttpResponse {
            status: response.status,
            content_type: response.content_type,
            body,
        });
    }
    let endpoint = backend_endpoint_with_runtime(model, request_path, runtime)?;
    let client = backend_client(
        &endpoint,
        Duration::from_millis(runtime.config.request_timeout_ms),
    )?;
    let token = backend_auth_token(model, &runtime.config);
    let attempts = runtime.config.backend_max_retries.saturating_add(1);
    let mut last_error = None;
    for attempt in 0..attempts {
        let mut request = client
            .post(endpoint.url.clone())
            .header("content-type", "application/json")
            .body(body.to_vec());
        if let Some(token) = token.as_deref() {
            request = request.bearer_auth(token);
        }
        match request.send() {
            Ok(response) => {
                let status = response.status().as_u16();
                let content_type = response
                    .headers()
                    .get(reqwest::header::CONTENT_TYPE)
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or("application/json")
                    .to_owned();
                if response
                    .content_length()
                    .is_some_and(|length| length > MAX_RESPONSE_BYTES as u64)
                {
                    return Err(AiInferenceError::Backend(
                        "backend response too large".to_owned(),
                    ));
                }
                let body = response
                    .bytes()
                    .map_err(|error| AiInferenceError::Backend(error.to_string()))?
                    .to_vec();
                if body.len() > MAX_RESPONSE_BYTES {
                    return Err(AiInferenceError::Backend(
                        "backend response too large".to_owned(),
                    ));
                }
                if retryable_backend_status(status) && attempt + 1 < attempts {
                    thread::sleep(retry_delay(
                        runtime.config.backend_retry_backoff_ms,
                        attempt,
                    ));
                    continue;
                }
                return Ok(RawHttpResponse {
                    status,
                    content_type,
                    body,
                });
            }
            Err(error) => {
                last_error = Some(AiInferenceError::Backend(error.to_string()));
                if attempt + 1 < attempts {
                    thread::sleep(retry_delay(
                        runtime.config.backend_retry_backoff_ms,
                        attempt,
                    ));
                }
            }
        }
    }
    Err(last_error
        .unwrap_or_else(|| AiInferenceError::Backend("backend request failed".to_owned())))
}

fn forward_stream(
    model: &ModelInfo,
    request_path: &str,
    body: &[u8],
    runtime: &InferenceRuntime,
) -> Result<ForwardedStreamResponse, AiInferenceError> {
    if let Some(path) = local_backend_socket(model, &runtime.config)? {
        let mut response = local_backend::request(
            std::path::Path::new(path),
            "POST",
            request_path,
            body,
            Duration::from_millis(runtime.config.request_timeout_ms),
        )
        .map_err(|error| AiInferenceError::Backend(error.to_string()))?;
        if (200..300).contains(&response.status) {
            return Ok(ForwardedStreamResponse::Streaming(BackendStreamResponse {
                status: response.status,
                content_type: response.content_type,
                response: response.body,
            }));
        }
        let mut body = Vec::new();
        response
            .body
            .read_to_end(&mut body)
            .map_err(|error| AiInferenceError::Backend(error.to_string()))?;
        return Ok(ForwardedStreamResponse::Buffered(RawHttpResponse {
            status: response.status,
            content_type: response.content_type,
            body,
        }));
    }
    let endpoint = backend_endpoint_with_runtime(model, request_path, runtime)?;
    let client = backend_client(
        &endpoint,
        Duration::from_millis(runtime.config.request_timeout_ms),
    )?;
    let token = backend_auth_token(model, &runtime.config);
    let attempts = runtime.config.backend_max_retries.saturating_add(1);
    let mut last_error = None;
    for attempt in 0..attempts {
        let mut request = client
            .post(endpoint.url.clone())
            .header("content-type", "application/json")
            .header("accept", "text/event-stream")
            .body(body.to_vec());
        if let Some(token) = token.as_deref() {
            request = request.bearer_auth(token);
        }
        match request.send() {
            Ok(response) => {
                let status = response.status().as_u16();
                let content_type = response
                    .headers()
                    .get(reqwest::header::CONTENT_TYPE)
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or("text/event-stream")
                    .to_owned();
                if response
                    .content_length()
                    .is_some_and(|length| length > MAX_RESPONSE_BYTES as u64)
                {
                    return Err(AiInferenceError::Backend(
                        "backend response too large".to_owned(),
                    ));
                }
                if (200..300).contains(&status) {
                    return Ok(ForwardedStreamResponse::Streaming(BackendStreamResponse {
                        status,
                        content_type,
                        response: Box::new(response),
                    }));
                }
                if retryable_backend_status(status) && attempt + 1 < attempts {
                    drop(response);
                    thread::sleep(retry_delay(
                        runtime.config.backend_retry_backoff_ms,
                        attempt,
                    ));
                    continue;
                }
                let body = response
                    .bytes()
                    .map_err(|error| AiInferenceError::Backend(error.to_string()))?
                    .to_vec();
                if body.len() > MAX_RESPONSE_BYTES {
                    return Err(AiInferenceError::Backend(
                        "backend response too large".to_owned(),
                    ));
                }
                return Ok(ForwardedStreamResponse::Buffered(RawHttpResponse {
                    status,
                    content_type,
                    body,
                }));
            }
            Err(error) => {
                last_error = Some(AiInferenceError::Backend(error.to_string()));
                if attempt + 1 < attempts {
                    thread::sleep(retry_delay(
                        runtime.config.backend_retry_backoff_ms,
                        attempt,
                    ));
                }
            }
        }
    }
    Err(last_error
        .unwrap_or_else(|| AiInferenceError::Backend("backend stream request failed".to_owned())))
}

#[cfg(test)]
fn backend_url(
    model: &ModelInfo,
    request_path: &str,
    config: &InferenceGatewayConfig,
) -> Result<reqwest::Url, AiInferenceError> {
    backend_endpoint_with_cache(model, request_path, config, None).map(|endpoint| endpoint.url)
}

fn backend_endpoint_with_runtime(
    model: &ModelInfo,
    request_path: &str,
    runtime: &InferenceRuntime,
) -> Result<ResolvedBackendEndpoint, AiInferenceError> {
    backend_endpoint_with_cache(
        model,
        request_path,
        &runtime.config,
        Some(&runtime.backend_addr_cache),
    )
}

fn backend_endpoint_with_cache(
    model: &ModelInfo,
    request_path: &str,
    config: &InferenceGatewayConfig,
    cache: Option<&Arc<RwLock<BackendAddrCache>>>,
) -> Result<ResolvedBackendEndpoint, AiInferenceError> {
    let approved_origin = approved_backend_origin(model, config)?;
    let mut url = reqwest::Url::parse(&model.model.endpoint)
        .map_err(|_| AiInferenceError::InvalidEndpoint(model.model.endpoint.clone()))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(AiInferenceError::InvalidEndpoint(
            "backend endpoint must use http or https".to_owned(),
        ));
    }
    if model.model.backend_mode.is_relay() && config.require_relay_tls && url.scheme() != "https" {
        return Err(AiInferenceError::InvalidEndpoint(
            "relay backend must use https".to_owned(),
        ));
    }
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return Err(AiInferenceError::InvalidEndpoint(
            "backend endpoint must not contain credentials or a fragment".to_owned(),
        ));
    }
    if canonical_backend_origin(&model.model.endpoint).as_deref() != Some(approved_origin.as_str())
    {
        return Err(AiInferenceError::InvalidEndpoint(
            "on-chain backend endpoint does not match the local model-origin allowlist".to_owned(),
        ));
    }
    let host = url
        .host_str()
        .ok_or_else(|| {
            AiInferenceError::InvalidEndpoint("backend endpoint must include a host".to_owned())
        })?
        .to_owned();
    let port = url.port_or_known_default().ok_or_else(|| {
        AiInferenceError::InvalidEndpoint("backend endpoint must include a known port".to_owned())
    })?;
    let addresses = resolve_backend_addresses(model, config, &host, port, cache)?;
    if url.path().is_empty() || url.path() == "/" {
        url.set_path(request_path);
    }
    Ok(ResolvedBackendEndpoint {
        url,
        host,
        addresses,
    })
}

fn local_backend_socket<'a>(
    model: &ModelInfo,
    config: &'a InferenceGatewayConfig,
) -> Result<Option<&'a str>, AiInferenceError> {
    let Some(path) = config.local_backend_sockets.get(&model_id_hex(model)) else {
        return Ok(None);
    };
    if model.model.backend_mode != BackendMode::SelfHosted {
        return Err(AiInferenceError::InvalidEndpoint(
            "local sockets require a self-hosted model".to_owned(),
        ));
    }
    Ok(Some(path.as_str()))
}

fn resolve_backend_addresses(
    _model: &ModelInfo,
    _config: &InferenceGatewayConfig,
    host: &str,
    port: u16,
    cache: Option<&Arc<RwLock<BackendAddrCache>>>,
) -> Result<Vec<SocketAddr>, AiInferenceError> {
    let cache_key = format!("{host}:{port}");
    if let Some(cache) = cache {
        if let Ok(cached) = cache.read() {
            if let Some(addresses) = cached.get(&cache_key) {
                return Ok(addresses.clone());
            }
        }
    }
    let addresses = (host, port)
        .to_socket_addrs()
        .map_err(|_| {
            AiInferenceError::InvalidEndpoint("backend host cannot be resolved".to_owned())
        })?
        .collect::<Vec<_>>();
    if addresses.is_empty() {
        return Err(AiInferenceError::InvalidEndpoint(
            "backend host resolved to no addresses".to_owned(),
        ));
    }
    for address in &addresses {
        if is_non_public_address(address.ip()) {
            return Err(AiInferenceError::InvalidEndpoint(
                "backend endpoint resolves to a private or reserved address".to_owned(),
            ));
        }
    }
    if let Some(cache) = cache {
        if let Ok(mut cached) = cache.write() {
            cached.insert(cache_key, addresses.clone());
        }
    }
    Ok(addresses)
}

fn is_non_public_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let octets = ip.octets();
            ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_broadcast()
                || ip.is_documentation()
                || ip.is_unspecified()
                || ip.is_multicast()
                // IANA special-purpose blocks that are not globally reachable
                // and are not covered by the stable std predicates above.
                || octets[0] == 0
                || (octets[0] == 100 && (64..=127).contains(&octets[1]))
                || (octets[0] == 198 && matches!(octets[1], 18 | 19))
                || octets[0] >= 240
        }
        IpAddr::V6(ip) => {
            let segments = ip.segments();
            let embedded_v4 = if segments[..6] == [0x0064, 0xff9b, 0, 0, 0, 0] {
                // RFC 6052 well-known NAT64 /96 prefix.
                Some(std::net::Ipv4Addr::from(
                    ((segments[6] as u32) << 16) | segments[7] as u32,
                ))
            } else if segments[0] == 0x2002 {
                // RFC 3056 6to4 embeds IPv4 directly after its /16 prefix.
                Some(std::net::Ipv4Addr::from(
                    ((segments[1] as u32) << 16) | segments[2] as u32,
                ))
            } else {
                None
            };
            ip.to_ipv4_mapped().is_some_and(|mapped| is_non_public_address(IpAddr::V4(mapped)))
                || embedded_v4.is_some_and(|embedded| is_non_public_address(IpAddr::V4(embedded)))
                || ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_unicast_link_local()
                || (segments[0] & 0xfe00) == 0xfc00
                // 2001:db8::/32 is documentation-only and must not become a
                // routeable backend after an address-family conversion.
                || (segments[0] == 0x2001 && segments[1] == 0x0db8)
                // Local-use NAT64 may use several embedding layouts; deny the
                // whole non-global /48 instead of guessing its operator format.
                || segments[..3] == [0x0064, 0xff9b, 1]
                || (segments[0] == 0x3fff && (segments[1] & 0xf000) == 0)
        }
    }
}

fn backend_auth_token(model: &ModelInfo, config: &InferenceGatewayConfig) -> Option<String> {
    let origin = canonical_backend_origin(&model.model.endpoint)?;
    config
        .backend_auth_tokens
        .get(&format!("{}@{origin}", model_id_hex(model)))
        .cloned()
}

fn model_id_hex(model: &ModelInfo) -> String {
    hex::encode(model.model.model_id)
}

fn is_lowercase_model_id(model_id: &str) -> bool {
    model_id.len() == 64
        && model_id.bytes().all(|byte| {
            byte.is_ascii_digit() || (byte.is_ascii_lowercase() && byte.is_ascii_hexdigit())
        })
}

fn canonical_backend_origin(endpoint: &str) -> Option<String> {
    let url = reqwest::Url::parse(endpoint).ok()?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    let host = url.host_str()?.to_ascii_lowercase();
    let printable_host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host
    };
    let port = url.port_or_known_default()?;
    let default_port = match url.scheme() {
        "http" => 80,
        "https" => 443,
        _ => return None,
    };
    if port == default_port {
        Some(format!("{}://{printable_host}", url.scheme()))
    } else {
        Some(format!("{}://{printable_host}:{port}", url.scheme()))
    }
}

fn parse_model_origin_binding(binding: &str) -> Option<(&str, &str)> {
    let (model_id, origin) = binding.split_once('@')?;
    (is_lowercase_model_id(model_id) && canonical_backend_origin(origin).as_deref() == Some(origin))
        .then_some((model_id, origin))
}

fn approved_backend_origin(
    model: &ModelInfo,
    config: &InferenceGatewayConfig,
) -> Result<String, AiInferenceError> {
    config
        .approved_backend_origins
        .get(&model_id_hex(model))
        .and_then(|origin| canonical_backend_origin(origin))
        .ok_or_else(|| {
            AiInferenceError::InvalidEndpoint(
                "model endpoint is not present in the node-local allowlist".to_owned(),
            )
        })
}

fn retryable_backend_status(status: u16) -> bool {
    status == 408 || status == 425 || status == 429 || (500..=599).contains(&status)
}

fn retry_delay(base_ms: u64, attempt: u8) -> Duration {
    let multiplier = 1u64 << attempt.min(6);
    Duration::from_millis(base_ms.saturating_mul(multiplier).min(60_000))
}

#[allow(dead_code)]
fn parse_backend_endpoint(
    endpoint: &str,
) -> Result<(String, String, String, u16), AiInferenceError> {
    let endpoint_without_scheme = endpoint
        .strip_prefix("http://")
        .ok_or_else(|| AiInferenceError::InvalidEndpoint(endpoint.to_owned()))?;
    let (authority, path) = endpoint_without_scheme
        .split_once('/')
        .unwrap_or((endpoint_without_scheme, ""));
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let end = bracketed.find(']').ok_or_else(|| {
            AiInferenceError::InvalidEndpoint("invalid bracketed backend host".to_owned())
        })?;
        let host = &bracketed[..end];
        let port = bracketed
            .get(end + 1..)
            .and_then(|value| value.strip_prefix(':'))
            .ok_or_else(|| {
                AiInferenceError::InvalidEndpoint("backend must include a port".to_owned())
            })?;
        (host, port)
    } else {
        authority.rsplit_once(':').ok_or_else(|| {
            AiInferenceError::InvalidEndpoint("backend must include a port".to_owned())
        })?
    };
    let port = port
        .parse::<u16>()
        .map_err(|_| AiInferenceError::InvalidEndpoint(endpoint.to_owned()))?;
    let normalized_path = if path.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", path.trim_start_matches('/'))
    };
    Ok((host.to_owned(), authority.to_owned(), normalized_path, port))
}

#[allow(dead_code)]
fn read_http_response(stream: &mut TcpStream) -> Result<RawHttpResponse, AiInferenceError> {
    let mut bytes = Vec::new();
    let mut header_end = None;
    while header_end.is_none() {
        let mut chunk = [0u8; 8192];
        let read = stream
            .read(&mut chunk)
            .map_err(|error| AiInferenceError::Backend(error.to_string()))?;
        if read == 0 {
            return Err(AiInferenceError::Backend(
                "backend closed before headers".to_owned(),
            ));
        }
        bytes.extend_from_slice(&chunk[..read]);
        if bytes.len() > MAX_RESPONSE_BYTES {
            return Err(AiInferenceError::Backend(
                "backend response headers too large".to_owned(),
            ));
        }
        header_end = bytes
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .map(|index| index + 4);
    }
    let header_end = header_end.expect("header end checked");
    let text = std::str::from_utf8(&bytes[..header_end])
        .map_err(|_| AiInferenceError::Backend("backend headers are not UTF-8".to_owned()))?;
    let mut lines = text.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or_else(|| AiInferenceError::Backend("invalid backend status".to_owned()))?;
    let mut content_type = "application/json".to_owned();
    let mut content_length = None;
    let mut transfer_chunked = false;
    for line in lines.filter(|line| !line.is_empty()) {
        if let Some((key, value)) = line.split_once(':') {
            match key.trim().to_ascii_lowercase().as_str() {
                "content-type" => content_type = value.trim().to_owned(),
                "content-length" => content_length = value.trim().parse::<usize>().ok(),
                "transfer-encoding" => {
                    transfer_chunked = value
                        .split(',')
                        .any(|encoding| encoding.trim().eq_ignore_ascii_case("chunked"));
                }
                _ => {}
            }
        }
    }
    let mut body = bytes[header_end..].to_vec();
    if transfer_chunked {
        body = read_chunked_body(stream, body)?;
    } else if let Some(length) = content_length {
        if length > MAX_RESPONSE_BYTES {
            return Err(AiInferenceError::Backend(
                "backend response too large".to_owned(),
            ));
        }
        while body.len() < length {
            let mut chunk = [0u8; 8192];
            let read = stream
                .read(&mut chunk)
                .map_err(|error| AiInferenceError::Backend(error.to_string()))?;
            if read == 0 {
                return Err(AiInferenceError::Backend(
                    "backend body truncated".to_owned(),
                ));
            }
            body.extend_from_slice(&chunk[..read]);
        }
        body.truncate(length);
    } else {
        while body.len() < MAX_RESPONSE_BYTES {
            let mut chunk = [0u8; 8192];
            let read = stream
                .read(&mut chunk)
                .map_err(|error| AiInferenceError::Backend(error.to_string()))?;
            if read == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..read]);
        }
        if body.len() >= MAX_RESPONSE_BYTES {
            return Err(AiInferenceError::Backend(
                "backend response too large".to_owned(),
            ));
        }
    }
    Ok(RawHttpResponse {
        status,
        content_type,
        body,
    })
}

#[allow(dead_code)]
fn read_chunked_body(
    stream: &mut TcpStream,
    mut buffered: Vec<u8>,
) -> Result<Vec<u8>, AiInferenceError> {
    let mut body = Vec::new();
    loop {
        let line_end = loop {
            if let Some(index) = buffered.windows(2).position(|window| window == b"\r\n") {
                break index;
            }
            read_backend_bytes(stream, &mut buffered)?;
        };
        let size_text = std::str::from_utf8(&buffered[..line_end])
            .map_err(|_| AiInferenceError::Backend("invalid chunk size".to_owned()))?;
        let size_text = size_text.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| AiInferenceError::Backend("invalid chunk size".to_owned()))?;
        let data_start = line_end + 2;
        if size == 0 {
            return Ok(body);
        }
        let data_end = data_start
            .checked_add(size)
            .and_then(|value| value.checked_add(2))
            .ok_or_else(|| AiInferenceError::Backend("chunk size overflow".to_owned()))?;
        while buffered.len() < data_end {
            read_backend_bytes(stream, &mut buffered)?;
        }
        if &buffered[data_start + size..data_end] != b"\r\n" {
            return Err(AiInferenceError::Backend(
                "chunk is missing its terminating CRLF".to_owned(),
            ));
        }
        body.extend_from_slice(&buffered[data_start..data_start + size]);
        if body.len() > MAX_RESPONSE_BYTES {
            return Err(AiInferenceError::Backend(
                "backend response too large".to_owned(),
            ));
        }
        buffered.drain(..data_end);
    }
}

#[allow(dead_code)]
fn read_backend_bytes(
    stream: &mut TcpStream,
    buffered: &mut Vec<u8>,
) -> Result<(), AiInferenceError> {
    let mut chunk = [0u8; 8192];
    let read = stream
        .read(&mut chunk)
        .map_err(|error| AiInferenceError::Backend(error.to_string()))?;
    if read == 0 {
        return Err(AiInferenceError::Backend(
            "backend closed before response body completed".to_owned(),
        ));
    }
    buffered.extend_from_slice(&chunk[..read]);
    if buffered.len() > MAX_RESPONSE_BYTES {
        return Err(AiInferenceError::Backend(
            "backend response too large".to_owned(),
        ));
    }
    Ok(())
}

fn write_raw_response(
    stream: &mut TcpStream,
    response: RawHttpResponse,
) -> Result<(), AiInferenceError> {
    let reason = http_reason(response.status);
    let header = format!(
        "HTTP/1.1 {} {reason}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        response.status,
        response.content_type,
        response.body.len()
    );
    stream
        .write_all(header.as_bytes())
        .and_then(|_| stream.write_all(&response.body))
        .map_err(|error| AiInferenceError::Io(error.to_string()))
}

fn http_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        402 => "Payment Required",
        403 => "Forbidden",
        404 => "Not Found",
        408 => "Request Timeout",
        409 => "Conflict",
        425 => "Too Early",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Backend Response",
    }
}

fn probe_models(runtime: &InferenceRuntime) -> usize {
    let mut healthy = 0usize;
    for info in runtime.registry.get_all_models() {
        if probe_endpoint(&info, runtime) {
            let _ = runtime
                .registry
                .update_model_status(&info.model.model_id, ModelStatus::Online);
            healthy += 1;
        } else {
            let _ = runtime
                .registry
                .update_model_status(&info.model.model_id, ModelStatus::Offline);
        }
    }
    healthy
}

fn probe_endpoint(info: &ModelInfo, runtime: &InferenceRuntime) -> bool {
    match local_backend_socket(info, &runtime.config) {
        Ok(Some(path)) => {
            return ["/v1/models", "/health"].iter().any(|route| {
                local_backend::request(
                    std::path::Path::new(path),
                    "GET",
                    route,
                    &[],
                    Duration::from_millis(runtime.config.request_timeout_ms.min(5_000)),
                )
                .is_ok_and(|response| {
                    (200..300).contains(&response.status) || response.status == 405
                })
            })
        }
        Err(_) => return false,
        Ok(None) => {}
    }
    let Ok(endpoint) = backend_endpoint_with_runtime(info, "/v1/models", runtime) else {
        return false;
    };
    let Ok(client) = backend_client(
        &endpoint,
        Duration::from_millis(runtime.config.request_timeout_ms.min(5_000)),
    ) else {
        return false;
    };
    let token = backend_auth_token(info, &runtime.config);
    for path in [endpoint.url.clone(), {
        let mut health = endpoint.url.clone();
        health.set_path("/health");
        health
    }] {
        let mut request = client.get(path);
        if let Some(token) = token.as_deref() {
            request = request.bearer_auth(token);
        }
        if let Ok(response) = request.send() {
            if (200..300).contains(&response.status().as_u16()) || response.status().as_u16() == 405
            {
                return true;
            }
        }
    }
    false
}

fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{InferenceEngineType, ModelCapability, ModelRegistration, NA_PER_NULS};
    use nuls_core::{Address, AddressType, ChainId, CryptoSuite, NulsEncode};
    use nuls_crypto::{CryptoEngine, Ed25519Engine, KeyPair};
    use std::io::{Read, Write};
    use std::net::TcpListener;

    fn address(seed: u8) -> Address {
        Address::from_public_key(
            ChainId::new(2).unwrap(),
            AddressType::External,
            CryptoSuite::Ed25519,
            [seed; 32],
        )
    }

    #[test]
    fn config_rejects_unsafe_values() {
        let mut config = InferenceGatewayConfig::default();
        config.bind_addr = "not-an-address".to_owned();
        assert!(config.validate().is_err());
    }

    #[test]
    fn requested_energy_is_server_derived_and_ignores_caller_energy() {
        let config = InferenceGatewayConfig::default();
        let low_claim = json!({
            "model": "test",
            "max_tokens": 4_096,
            "energy": 1,
            "messages": [{"role":"user","content":"bounded by the serialized body"}],
        });
        let high_claim = json!({
            "model": "test",
            "max_tokens": 4_096,
            "energy": u64::MAX,
            "messages": [{"role":"user","content":"bounded by the serialized body"}],
        });
        assert_eq!(
            requested_energy(&low_claim, &config).unwrap(),
            requested_energy(&high_claim, &config).unwrap(),
        );
        assert!(requested_energy(&low_claim, &config).unwrap() > 1);
    }

    #[test]
    fn durable_request_identity_is_stable_across_gateway_restart_and_resigning() {
        let first = AuthenticatedInferenceRequest {
            address: address(1),
            nonce: "owner-once-nonce-0123456".into(),
        };
        let mut resigned = first.clone();
        assert_ne!(
            inference_auth_preimage(
                1,
                "POST",
                "/v1/chat/completions",
                "model",
                &first.nonce,
                100,
                b"first body"
            ),
            inference_auth_preimage(
                1,
                "POST",
                "/v1/chat/completions",
                "model",
                &resigned.nonce,
                200,
                b"different body"
            )
        );
        assert_eq!(
            inference_request_id(1, &first),
            inference_request_id(1, &resigned)
        );
        assert_ne!(
            inference_request_id(1, &first),
            inference_request_id(2, &resigned)
        );
        resigned.address = address(2);
        assert_ne!(
            inference_request_id(1, &first),
            inference_request_id(1, &resigned)
        );
    }

    #[test]
    fn stream_faults_refund_only_unserved_work_and_keep_partial_holds() {
        #[derive(Default)]
        struct Controller {
            held: AtomicU64,
            used: AtomicU64,
            releases: AtomicU64,
        }
        impl InferenceEnergyController for Controller {
            fn available_energy(&self, _: &Address) -> u64 {
                0
            }
            fn reserve_energy(&self, _: &Address, _: [u8; 32], _: u64) -> Result<(), String> {
                Ok(())
            }
            fn settle_energy(
                &self,
                _: &Address,
                _: [u8; 32],
                _: u64,
                used: u64,
            ) -> Result<(), String> {
                self.held.store(0, Ordering::SeqCst);
                self.used.store(used, Ordering::SeqCst);
                Ok(())
            }
            fn release_energy(&self, _: &Address, _: [u8; 32], _: u64) -> Result<(), String> {
                self.held.store(0, Ordering::SeqCst);
                self.releases.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        }
        struct Reader {
            body: std::io::Cursor<Vec<u8>>,
            fail: bool,
        }
        impl Read for Reader {
            fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
                let read = self.body.read(output)?;
                if read == 0 && self.fail {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionReset,
                        "fixture backend reset",
                    ))
                } else {
                    Ok(read)
                }
            }
        }
        struct PartialWriter {
            writes: usize,
        }
        impl Write for PartialWriter {
            fn write(&mut self, input: &[u8]) -> std::io::Result<usize> {
                self.writes += 1;
                match self.writes {
                    1 | 2 => Ok(input.len()),
                    3 => Ok(1.min(input.len())),
                    _ => Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "fixture client cancelled",
                    )),
                }
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let usage = b"data: {\"usage\":{\"total_tokens\":1500}}\n\n";
        let partial = b"data: {\"choices\":[{\"delta\":{\"content\":\"partial\"}}]}\n\n";
        // kind: 0 read error before body; 1 read error after body; 2 read
        // error after known usage; 3 normal EOF with missing usage; 4 size cap;
        // 5 client partial write; 6 partial write after known usage; 7 headers
        // fail before any body could be forwarded.
        for kind in 0..8 {
            let controller = Arc::new(Controller {
                held: AtomicU64::new(5000),
                ..Controller::default()
            });
            let mut reservation = EnergyReservation {
                controller: controller.clone(),
                address: address(1),
                request_id: [kind; 32],
                reserved: 5000,
                settled: false,
                retain_on_error: false,
            };
            let body = match kind {
                0 => Vec::new(),
                2 | 6 => usage.to_vec(),
                4 => vec![b'x'; MAX_RESPONSE_BYTES + 1],
                _ => partial.to_vec(),
            };
            let response = BackendStreamResponse {
                status: 200,
                content_type: "text/event-stream".into(),
                response: Box::new(Reader {
                    body: std::io::Cursor::new(body),
                    fail: kind <= 2,
                }),
            };
            let result = if kind >= 5 {
                write_stream_response(
                    &mut PartialWriter {
                        writes: if kind == 7 { 3 } else { 0 },
                    },
                    response,
                    Some(&mut reservation),
                    &InferenceGatewayConfig::default(),
                )
            } else {
                write_stream_response(
                    &mut std::io::sink(),
                    response,
                    Some(&mut reservation),
                    &InferenceGatewayConfig::default(),
                )
            };
            assert!(result.is_err());
            drop(reservation);
            if kind == 0 || kind == 7 {
                assert_eq!(controller.held.load(Ordering::SeqCst), 0);
                assert_eq!(controller.releases.load(Ordering::SeqCst), 1);
            } else if kind == 2 || kind == 6 {
                assert_eq!(controller.held.load(Ordering::SeqCst), 0);
                assert_eq!(controller.used.load(Ordering::SeqCst), 2000);
                assert_eq!(controller.releases.load(Ordering::SeqCst), 0);
            } else {
                assert_eq!(controller.held.load(Ordering::SeqCst), 5000);
                assert_eq!(controller.used.load(Ordering::SeqCst), 0);
                assert_eq!(controller.releases.load(Ordering::SeqCst), 0);
            }
        }
    }

    #[test]
    fn failed_durable_settlement_keeps_hold_even_when_release_would_succeed() {
        struct Controller {
            held: AtomicU64,
            releases: AtomicU64,
        }
        impl InferenceEnergyController for Controller {
            fn available_energy(&self, _: &Address) -> u64 {
                0
            }
            fn reserve_energy(&self, _: &Address, _: [u8; 32], amount: u64) -> Result<(), String> {
                self.held.store(amount, Ordering::SeqCst);
                Ok(())
            }
            fn settle_energy(
                &self,
                _: &Address,
                _: [u8; 32],
                _: u64,
                _: u64,
            ) -> Result<(), String> {
                Err("durable settlement result is unknown".into())
            }
            fn release_energy(&self, _: &Address, _: [u8; 32], _: u64) -> Result<(), String> {
                self.held.store(0, Ordering::SeqCst);
                self.releases.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        }
        for used in [Some(1000), Some(6000), None] {
            let controller = Arc::new(Controller {
                held: AtomicU64::new(5000),
                releases: AtomicU64::new(0),
            });
            let mut reservation = EnergyReservation {
                controller: controller.clone(),
                address: address(1),
                request_id: [1; 32],
                reserved: 5000,
                settled: false,
                retain_on_error: false,
            };
            assert!(reservation.settle_with_usage(used).is_err());
            reservation.release().unwrap();
            drop(reservation);
            assert_eq!(controller.held.load(Ordering::SeqCst), 5000);
            assert_eq!(controller.releases.load(Ordering::SeqCst), 0);
        }
        let controller = Arc::new(Controller {
            held: AtomicU64::new(5000),
            releases: AtomicU64::new(0),
        });
        let reservation = EnergyReservation {
            controller: controller.clone(),
            address: address(1),
            request_id: [2; 32],
            reserved: 5000,
            settled: false,
            retain_on_error: false,
        };
        drop(reservation);
        assert_eq!(controller.held.load(Ordering::SeqCst), 0);
        assert_eq!(controller.releases.load(Ordering::SeqCst), 1);
    }

    fn endpoint_model(endpoint: &str, mode: BackendMode) -> ModelInfo {
        let provider = address(77);
        ModelInfo {
            provider_address: provider,
            model: ModelRegistration::new(
                &provider,
                "endpoint-test",
                "test",
                "7b",
                vec![ModelCapability::ChatCompletion],
                InferenceEngineType::Other("test".to_owned()),
                endpoint,
                1,
            )
            .with_backend_mode(mode)
            .online(),
            current_load_bps: 0,
        }
    }

    fn allow_model_origin(config: &mut InferenceGatewayConfig, model: &ModelInfo) {
        let origin = canonical_backend_origin(&model.model.endpoint)
            .expect("test backend endpoint must have an origin");
        config
            .approved_backend_origins
            .insert(model_id_hex(model), origin);
    }

    #[cfg(unix)]
    fn unix_fixture() -> (std::os::unix::net::UnixListener, String, std::path::PathBuf) {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        static SEQUENCE: AtomicU64 = AtomicU64::new(0);
        // Short, unique operational IPC path, removed by its owning test.
        let root = if cfg!(target_os = "macos") {
            "/private/tmp"
        } else {
            "/tmp"
        };
        let directory = std::path::PathBuf::from(format!(
            "{root}/nuls-ai-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        let path = directory.join("model.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        (listener, path.to_string_lossy().into_owned(), directory)
    }

    #[cfg(unix)]
    fn drain_unix_fixture_request(stream: &mut std::os::unix::net::UnixStream) {
        let mut data = Vec::new();
        loop {
            let mut chunk = [0; 4096];
            let read = stream.read(&mut chunk).unwrap();
            assert!(read != 0);
            data.extend_from_slice(&chunk[..read]);
            if let Some(offset) = data.windows(4).position(|part| part == b"\r\n\r\n") {
                let header = String::from_utf8_lossy(&data[..offset]);
                let length = header
                    .lines()
                    .find_map(|line| line.strip_prefix("Content-Length: "))
                    .unwrap_or("0")
                    .parse::<usize>()
                    .unwrap();
                if data.len() >= offset + 4 + length {
                    break;
                }
            }
        }
    }

    fn signed_inference_headers(
        keypair: &KeyPair,
        method: &str,
        path: &str,
        model: &str,
        body: &[u8],
    ) -> String {
        let nonce = "test-nonce-0123456789";
        let expiry = unix_seconds() + 60;
        let signature = Ed25519Engine
            .sign(
                keypair,
                &inference_auth_preimage(1, method, path, model, nonce, expiry, body),
            )
            .unwrap();
        format!(
            "x-nuls-address: {}\r\nx-nuls-request-nonce: {nonce}\r\nx-nuls-request-expiry: {expiry}\r\nx-nuls-request-signature: {}\r\n",
            keypair.address(ChainId::new(1).unwrap()),
            hex::encode(signature.to_bytes()),
        )
    }

    fn funded_energy_controller(keypair: &KeyPair) -> Arc<DirectEnergyController> {
        let manager = Arc::new(RwLock::new(EnergyManager::default()));
        manager
            .write()
            .unwrap()
            .stake_for_energy(&keypair.address(ChainId::new(1).unwrap()), 20 * NA_PER_NULS)
            .unwrap();
        Arc::new(DirectEnergyController::new(manager))
    }

    #[test]
    fn backend_url_requires_an_explicit_local_origin_allowlist() {
        let mut config = InferenceGatewayConfig::default();
        let local = endpoint_model(
            "http://localhost:18191/provider?deployment=local",
            BackendMode::SelfHosted,
        );
        assert!(backend_url(&local, "/v1/models", &config).is_err());
        allow_model_origin(&mut config, &local);
        // Even an approved HTTP origin never grants access to loopback.
        assert!(backend_url(&local, "/v1/models", &config).is_err());

        let relay = endpoint_model("https://169.254.169.254/latest", BackendMode::Relay);
        assert!(matches!(
            backend_url(&relay, "/v1/models", &config),
            Err(AiInferenceError::InvalidEndpoint(_))
        ));
        assert!(is_non_public_address("::ffff:127.0.0.1".parse().unwrap()));
    }

    #[test]
    fn http_backend_special_ranges_and_embedded_addresses_are_rejected() {
        for address in [
            "0.1.2.3",
            "0.255.255.255",
            "100.64.0.0",
            "100.127.255.255",
            "198.18.0.0",
            "198.19.255.255",
            "240.0.0.1",
            "255.255.255.254",
        ] {
            let ip: std::net::Ipv4Addr = address.parse().unwrap();
            assert!(is_non_public_address(IpAddr::V4(ip)), "{address}");
            assert!(
                is_non_public_address(IpAddr::V6(ip.to_ipv6_mapped())),
                "mapped {address}"
            );
            let [a, b, c, d] = ip.octets();
            let high = u16::from_be_bytes([a, b]);
            let low = u16::from_be_bytes([c, d]);
            assert!(
                is_non_public_address(format!("64:ff9b::{high:x}:{low:x}").parse().unwrap()),
                "NAT64 {address}"
            );
            assert!(
                is_non_public_address(format!("2002:{high:x}:{low:x}::").parse().unwrap()),
                "6to4 {address}"
            );
        }
        for address in [
            "64:ff9b::7f00:1",
            "64:ff9b::a00:1",
            "2002:7f00:1::",
            "2002:a00:1::",
            "3fff::1",
            "3fff:fff:ffff::1",
            "64:ff9b:1::808:808",
        ] {
            assert!(is_non_public_address(address.parse().unwrap()), "{address}");
        }
        for address in [
            "1.1.1.1",
            "8.8.8.8",
            "100.63.255.255",
            "100.128.0.0",
            "198.17.255.255",
            "198.20.0.0",
            "2001:4860:4860::8888",
            "2606:4700:4700::1111",
            "::ffff:8.8.8.8",
            "64:ff9b::808:808",
            "2002:808:808::1",
            "3fff:1000::1",
        ] {
            assert!(
                !is_non_public_address(address.parse().unwrap()),
                "public {address}"
            );
        }
    }

    #[test]
    fn backend_url_rejects_credentials_fragments_and_redirectable_private_hosts() {
        let config = InferenceGatewayConfig::default();
        for endpoint in [
            "http://:@127.0.0.1:18191",
            "http://127.0.0.1:18191/v1#fragment",
            "http://10.0.0.1:18191/v1",
        ] {
            let model = endpoint_model(endpoint, BackendMode::SelfHosted);
            assert!(
                backend_url(&model, "/v1/models", &config).is_err(),
                "{endpoint}"
            );
        }
    }

    #[test]
    fn models_json_is_openai_shaped() {
        let registry = Arc::new(ModelRegistry::new());
        registry
            .register_model(
                &address(1),
                ModelRegistration::new(
                    &address(1),
                    "m1",
                    "family",
                    "7b",
                    vec![ModelCapability::ChatCompletion],
                    InferenceEngineType::Ollama,
                    "http://127.0.0.1:9999/v1/chat/completions",
                    10,
                )
                .online(),
            )
            .unwrap();
        let value = models_json(&registry);
        assert_eq!(value["object"], "list");
        assert_eq!(value["data"][0]["id"], "m1");
    }

    #[test]
    #[cfg(unix)]
    fn gateway_forwards_self_hosted_backend_and_preserves_usage() {
        let (backend, backend_path, backend_directory) = unix_fixture();
        let backend_thread = thread::spawn(move || {
            let body = br#"{"id":"chat-1","object":"chat.completion","usage":{"prompt_tokens":2,"completion_tokens":3,"total_tokens":5}}"#;
            for _ in 0..2 {
                let (mut stream, _) = backend.accept().unwrap();
                // Drain the complete request before closing the fixture
                // connection. Unread POST bytes can cause a TCP reset that
                // races the otherwise-valid response under parallel tests.
                drain_unix_fixture_request(&mut stream);
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                stream.write_all(response.as_bytes()).unwrap();
                stream.write_all(body).unwrap();
            }
        });

        let registry = Arc::new(ModelRegistry::new());
        let provider = address(1);
        registry
            .register_model(
                &provider,
                ModelRegistration::new(
                    &provider,
                    "local-chat",
                    "chat",
                    "7b",
                    vec![ModelCapability::ChatCompletion],
                    InferenceEngineType::VLlm,
                    "https://operator-local.invalid",
                    100,
                )
                .online(),
            )
            .unwrap();
        let reservation = TcpListener::bind("127.0.0.1:0").unwrap();
        let bind_addr = reservation.local_addr().unwrap();
        drop(reservation);
        let model = registry.get_available_models().into_iter().next().unwrap();
        let mut gateway_config = InferenceGatewayConfig {
            enabled: true,
            bind_addr: bind_addr.to_string(),
            request_timeout_ms: 2_000,
            health_interval_secs: 60,
            max_body_bytes: 64 * 1024,
            auth_token: None,
            ..InferenceGatewayConfig::default()
        };
        allow_model_origin(&mut gateway_config, &model);
        gateway_config
            .local_backend_sockets
            .insert(model_id_hex(&model), backend_path);
        let signing_key = Ed25519Engine.generate_keypair();
        let service = InferenceService::new(
            gateway_config,
            registry,
            funded_energy_controller(&signing_key),
        );
        service.start().unwrap();
        let mut stream = TcpStream::connect(bind_addr).unwrap();
        let body = br#"{"model":"local-chat","messages":[{"role":"user","content":"hi"}],"max_tokens":1000}"#;
        let request = format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n",
            signed_inference_headers(
                &signing_key,
                "POST",
                "/v1/chat/completions",
                "local-chat",
                body,
            ),
            body.len()
        );
        stream.write_all(request.as_bytes()).unwrap();
        stream.write_all(body).unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).unwrap();
        assert!(
            response.starts_with(b"HTTP/1.1 200 OK"),
            "{}",
            String::from_utf8_lossy(&response)
        );
        assert!(String::from_utf8_lossy(&response).contains("\"total_tokens\":5"));
        service.stop().unwrap();
        backend_thread.join().unwrap();
        std::fs::remove_dir_all(backend_directory).unwrap();
    }

    #[test]
    fn request_reader_handles_nonblocking_accepted_socket_and_split_delivery() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        server.set_nonblocking(true).unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let writer = thread::spawn(move || {
            thread::sleep(Duration::from_millis(20));
            client.write_all(b"POST /v1/chat/completions HTTP/1.1\r\nHost: local\r\nContent-Length: 2\r\n\r\n").unwrap();
            thread::sleep(Duration::from_millis(20));
            client.write_all(b"{}").unwrap();
        });
        let request = read_http_request(&mut server, 1024).unwrap();
        assert_eq!(request.method, "POST");
        assert_eq!(request.body, b"{}");
        writer.join().unwrap();
    }

    #[test]
    #[cfg(unix)]
    fn gateway_forwards_streaming_sse_chunks_before_backend_finishes() {
        let (backend, backend_path, backend_directory) = unix_fixture();
        let (health_ready_tx, health_ready_rx) = std::sync::mpsc::channel();
        let (allow_second_tx, allow_second_rx) = std::sync::mpsc::channel();
        let backend_thread = thread::spawn(move || {
            let (mut health, _) = backend.accept().unwrap();
            let mut request = [0u8; 4096];
            let _ = health.read(&mut request);
            health
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                )
                .unwrap();
            health_ready_tx.send(()).unwrap();

            let (mut inference, _) = backend.accept().unwrap();
            let _ = inference.read(&mut request);
            inference
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
                )
                .unwrap();
            inference
                .write_all(b"data: {\"choices\":[{\"delta\":{\"content\":\"hello\"}}]}\n\n")
                .unwrap();
            inference.flush().unwrap();
            allow_second_rx.recv().unwrap();
            inference
                .write_all(
                    b"data: {\"choices\":[],\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":2,\"total_tokens\":3}}\n\ndata: [DONE]\n\n",
                )
                .unwrap();
        });
        let registry = Arc::new(ModelRegistry::new());
        let provider = address(3);
        registry
            .register_model(
                &provider,
                ModelRegistration::new(
                    &provider,
                    "stream-chat",
                    "chat",
                    "7b",
                    vec![ModelCapability::ChatCompletion],
                    InferenceEngineType::VLlm,
                    "https://operator-local.invalid",
                    100,
                )
                .online(),
            )
            .unwrap();
        let reservation = TcpListener::bind("127.0.0.1:0").unwrap();
        let bind_addr = reservation.local_addr().unwrap();
        drop(reservation);
        let model = registry.get_available_models().into_iter().next().unwrap();
        let mut gateway_config = InferenceGatewayConfig {
            enabled: true,
            bind_addr: bind_addr.to_string(),
            request_timeout_ms: 2_000,
            health_interval_secs: 60,
            max_body_bytes: 64 * 1024,
            auth_token: None,
            ..InferenceGatewayConfig::default()
        };
        allow_model_origin(&mut gateway_config, &model);
        gateway_config
            .local_backend_sockets
            .insert(model_id_hex(&model), backend_path);
        let signing_key = Ed25519Engine.generate_keypair();
        let service = InferenceService::new(
            gateway_config,
            registry,
            funded_energy_controller(&signing_key),
        );
        service.start().unwrap();
        health_ready_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("health probe did not reach backend");
        let mut stream = TcpStream::connect(bind_addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let body =
            br#"{"model":"stream-chat","stream":true,"messages":[{"role":"user","content":"hi"}]}"#;
        let request = format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n",
            signed_inference_headers(
                &signing_key,
                "POST",
                "/v1/chat/completions",
                "stream-chat",
                body,
            ),
            body.len()
        );
        stream.write_all(request.as_bytes()).unwrap();
        stream.write_all(body).unwrap();

        let mut response = Vec::new();
        loop {
            let mut chunk = [0u8; 1024];
            let read = stream.read(&mut chunk).unwrap();
            assert!(read > 0, "gateway closed before first SSE event");
            response.extend_from_slice(&chunk[..read]);
            if response
                .windows(b"hello".len())
                .any(|window| window == b"hello")
            {
                break;
            }
        }
        assert!(String::from_utf8_lossy(&response).contains("Transfer-Encoding: chunked"));
        assert!(String::from_utf8_lossy(&response).contains("Content-Type: text/event-stream"));
        allow_second_tx.send(()).unwrap();
        stream.read_to_end(&mut response).unwrap();
        let response_text = String::from_utf8_lossy(&response);
        assert!(response_text.contains("total_tokens"));
        assert!(response_text.contains("[DONE]"));
        service.stop().unwrap();
        backend_thread.join().unwrap();
        std::fs::remove_dir_all(backend_directory).unwrap();
    }

    #[test]
    fn relay_requires_tls_and_private_targets_even_in_dev() {
        let provider = address(2);
        let info = ModelInfo {
            provider_address: provider,
            model: ModelRegistration::new(
                &provider,
                "relay",
                "chat",
                "remote",
                vec![ModelCapability::ChatCompletion],
                InferenceEngineType::Other("relay".to_owned()),
                "http://127.0.0.1:8000",
                10,
            )
            .with_backend_mode(BackendMode::Relay)
            .online(),
            current_load_bps: 0,
        };
        assert!(backend_url(&info, "/v1/models", &InferenceGatewayConfig::default()).is_err());
        let mut config = InferenceGatewayConfig::default();
        config.require_relay_tls = false;
        assert!(backend_url(&info, "/v1/models", &config).is_err());
    }

    #[test]
    fn gateway_accepts_normal_http_requests_and_stops() {
        let reservation = TcpListener::bind("127.0.0.1:0").unwrap();
        let bind_addr = reservation.local_addr().unwrap();
        drop(reservation);
        let service = InferenceService::new(
            InferenceGatewayConfig {
                enabled: true,
                bind_addr: bind_addr.to_string(),
                request_timeout_ms: 1_000,
                health_interval_secs: 1,
                max_body_bytes: 4 * 1024,
                auth_token: None,
                ..InferenceGatewayConfig::default()
            },
            Arc::new(ModelRegistry::new()),
            Arc::new(DirectEnergyController::new(Arc::new(RwLock::new(
                EnergyManager::default(),
            )))),
        );
        service.start().unwrap();
        let mut stream = None;
        for _ in 0..20 {
            if let Ok(connection) = TcpStream::connect(bind_addr) {
                stream = Some(connection);
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        let mut stream = stream.expect("gateway listener did not start");
        stream
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).unwrap();
        assert!(
            response.starts_with(b"HTTP/1.1 200 OK"),
            "{}",
            String::from_utf8_lossy(&response)
        );
        service.stop().unwrap();
    }
}
