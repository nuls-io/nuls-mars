//! Independent, storage-blind public API process for NULS Mars.
//! It communicates with authoritative nodes only through bounded HTTP contracts.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tungstenite::protocol::WebSocketConfig;
use tungstenite::{accept_with_config, Error as WebSocketError, Message};

pub const NATIVE_RPC_PATH: &str = "/v1/native/jsonrpc";
pub const EVM_RPC_PATH: &str = "/v1/evm/jsonrpc";
pub const HEALTH_PATH: &str = "/v1/health";
pub const OPENAPI_PATH: &str = "/openapi.json";
pub const WEBSOCKET_PATH: &str = "/v1/ws";
pub const DEFAULT_EVENT_CAPACITY: usize = 256;
pub const MAX_WEBSOCKET_MESSAGE_BYTES: usize = 16 * 1024;
/// Fixed worker count for the loopback API boundary. WebSocket sessions are
/// intentionally included here so slow clients cannot create unbounded OS
/// threads while holding a connection open.
pub const DEFAULT_CONNECTION_WORKERS: usize = 32;
/// Accepted sockets awaiting workers. Excess sockets receive a small 503
/// response without allocating a request buffer or spawning another thread.
pub const DEFAULT_CONNECTION_QUEUE: usize = 64;

#[derive(Clone)]
pub struct SecurityPolicy {
    token: Option<Arc<Vec<u8>>>,
    rate_limit: u32,
    window: Duration,
    state: Arc<Mutex<SecurityState>>,
}

#[derive(Default)]
struct SecurityState {
    clients: HashMap<std::net::IpAddr, (Instant, u32)>,
    auth_rejections: u64,
    rate_rejections: u64,
}

impl std::fmt::Debug for SecurityPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecurityPolicy")
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .field("rate_limit", &self.rate_limit)
            .field("window", &self.window)
            .finish()
    }
}

impl SecurityPolicy {
    pub fn new(token: Option<Vec<u8>>, rate_limit: u32, window: Duration) -> Result<Self, String> {
        if token
            .as_ref()
            .is_some_and(|token| token.len() < 16 || token.len() > 4096)
        {
            return Err("API token must contain 16 to 4096 bytes".to_owned());
        }
        if rate_limit == 0 || window.is_zero() {
            return Err("rate limit and window must be nonzero".to_owned());
        }
        Ok(Self {
            token: token.map(Arc::new),
            rate_limit,
            window,
            state: Arc::new(Mutex::new(SecurityState::default())),
        })
    }

    fn authorize(&self, ip: std::net::IpAddr, bearer: Option<&str>) -> Result<(), u16> {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        let entry = state.clients.entry(ip).or_insert((now, 0));
        if now.duration_since(entry.0) >= self.window {
            *entry = (now, 0);
        }
        if entry.1 >= self.rate_limit {
            state.rate_rejections = state.rate_rejections.saturating_add(1);
            return Err(429);
        }
        entry.1 += 1;
        if let Some(expected) = &self.token {
            let supplied = bearer
                .and_then(|value| value.strip_prefix("Bearer "))
                .unwrap_or("")
                .as_bytes();
            if !constant_time_equal(expected.as_slice(), supplied) {
                state.auth_rejections = state.auth_rejections.saturating_add(1);
                return Err(401);
            }
        }
        Ok(())
    }

    pub fn counters(&self) -> (u64, u64) {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        (state.auth_rejections, state.rate_rejections)
    }
}

fn constant_time_equal(expected: &[u8], supplied: &[u8]) -> bool {
    let mut difference = expected.len() ^ supplied.len();
    for (index, expected_byte) in expected.iter().copied().enumerate() {
        difference |= usize::from(expected_byte ^ supplied.get(index).copied().unwrap_or(0));
    }
    difference == 0
}
pub const DEFAULT_MAX_BODY_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamEndpoint {
    pub host: String,
    pub port: u16,
}

impl UpstreamEndpoint {
    pub fn parse(value: &str) -> Result<Self, String> {
        let authority = value
            .strip_prefix("http://")
            .ok_or_else(|| {
                "node upstream must use http:// inside the trusted sidecar boundary".to_owned()
            })?
            .trim_end_matches('/');
        if authority.contains('/') {
            return Err("node upstream must not include a path".to_owned());
        }
        let (host, port) = authority
            .rsplit_once(':')
            .ok_or_else(|| "node upstream must include an explicit port".to_owned())?;
        if host.is_empty() {
            return Err("node upstream host is empty".to_owned());
        }
        let port = port
            .parse::<u16>()
            .map_err(|_| "node upstream port is invalid".to_owned())?;
        Ok(Self {
            host: host.to_owned(),
            port,
        })
    }

    fn authority(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ApiHealth {
    pub ready: bool,
    pub upstream_count: usize,
    pub active_upstream_index: usize,
    pub failover_count: u64,
    pub last_error: Option<String>,
}

#[derive(Debug, Default)]
struct PoolState {
    active: usize,
    failover_count: u64,
    last_error: Option<String>,
    ready: bool,
}

#[derive(Debug, Clone)]
pub struct UpstreamPool {
    endpoints: Arc<Vec<UpstreamEndpoint>>,
    state: Arc<Mutex<PoolState>>,
    timeout: Duration,
    max_response_bytes: usize,
}

#[derive(Debug)]
pub struct UpstreamResponse {
    pub status: u16,
    pub content_type: String,
    pub body: Vec<u8>,
    pub upstream_index: usize,
}

impl UpstreamPool {
    pub fn new(
        endpoints: Vec<UpstreamEndpoint>,
        timeout: Duration,
        max_response_bytes: usize,
    ) -> Result<Self, String> {
        if endpoints.is_empty() {
            return Err("at least one node upstream is required".to_owned());
        }
        if timeout.is_zero() {
            return Err("upstream timeout must be nonzero".to_owned());
        }
        if max_response_bytes == 0 {
            return Err("upstream response bound must be nonzero".to_owned());
        }
        Ok(Self {
            endpoints: Arc::new(endpoints),
            state: Arc::new(Mutex::new(PoolState::default())),
            timeout,
            max_response_bytes,
        })
    }

    pub fn request(&self, path: &str, body: &[u8]) -> Result<UpstreamResponse, String> {
        if path != NATIVE_RPC_PATH && path != EVM_RPC_PATH {
            return Err("unsupported upstream path".to_owned());
        }
        if body.len() > DEFAULT_MAX_BODY_BYTES {
            return Err("request body exceeds configured limit".to_owned());
        }
        let start = self
            .state
            .lock()
            .map_err(|_| "upstream state lock poisoned".to_owned())?
            .active;
        let mut final_error = "no upstream attempted".to_owned();
        for offset in 0..self.endpoints.len() {
            let index = (start + offset) % self.endpoints.len();
            let endpoint = &self.endpoints[index];
            match request_endpoint(endpoint, path, body, self.timeout, self.max_response_bytes) {
                Ok(response) if response.status < 500 => {
                    let mut state = self
                        .state
                        .lock()
                        .map_err(|_| "upstream state lock poisoned".to_owned())?;
                    state.active = index;
                    state.ready = true;
                    state.last_error = None;
                    return Ok(UpstreamResponse {
                        upstream_index: index,
                        ..response
                    });
                }
                Ok(response) => {
                    final_error = format!("upstream {index} returned HTTP {}", response.status);
                }
                Err(error) => {
                    final_error = format!("upstream {index} unavailable: {error}");
                }
            }
            let mut state = self
                .state
                .lock()
                .map_err(|_| "upstream state lock poisoned".to_owned())?;
            state.failover_count = state.failover_count.saturating_add(1);
            state.last_error = Some(final_error.clone());
        }
        let mut state = self
            .state
            .lock()
            .map_err(|_| "upstream state lock poisoned".to_owned())?;
        state.ready = false;
        Err(final_error)
    }

    pub fn health(&self) -> ApiHealth {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        ApiHealth {
            ready: state.ready,
            upstream_count: self.endpoints.len(),
            active_upstream_index: state.active,
            failover_count: state.failover_count,
            last_error: state.last_error.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubscriptionEvent {
    pub cursor: u64,
    pub block_height: u64,
    pub topic: String,
    pub data: Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct SubscriptionHealth {
    pub latest_cursor: u64,
    pub oldest_cursor: Option<u64>,
    pub retained_events: usize,
    pub subscriber_count: usize,
    pub lagged_subscribers: u64,
    pub disconnected_subscribers: u64,
    pub last_poll_error: Option<String>,
}

#[derive(Debug)]
struct EventState {
    events: VecDeque<SubscriptionEvent>,
    next_cursor: u64,
    last_height: Option<u64>,
    subscriber_count: usize,
    lagged_subscribers: u64,
    disconnected_subscribers: u64,
    last_poll_error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct EventHub {
    state: Arc<Mutex<EventState>>,
    capacity: usize,
}

pub enum ReplayResult {
    Events {
        events: Vec<SubscriptionEvent>,
        latest_cursor: u64,
    },
    Lagged {
        oldest_cursor: u64,
        latest_cursor: u64,
    },
}

impl EventHub {
    pub fn new(capacity: usize) -> Result<Self, String> {
        if capacity == 0 || capacity > 65_536 {
            return Err("event capacity must be between 1 and 65536".to_owned());
        }
        Ok(Self {
            state: Arc::new(Mutex::new(EventState {
                events: VecDeque::with_capacity(capacity),
                next_cursor: 1,
                last_height: None,
                subscriber_count: 0,
                lagged_subscribers: 0,
                disconnected_subscribers: 0,
                last_poll_error: None,
            })),
            capacity,
        })
    }

    pub fn push(&self, block_height: u64, topic: &str, data: Value) -> u64 {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let cursor = state.next_cursor;
        state.next_cursor = state.next_cursor.saturating_add(1);
        if state.events.len() == self.capacity {
            state.events.pop_front();
        }
        state.events.push_back(SubscriptionEvent {
            cursor,
            block_height,
            topic: topic.to_owned(),
            data,
        });
        cursor
    }

    pub fn replay(&self, cursor: u64, topics: &HashSet<String>) -> ReplayResult {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let latest = state.next_cursor.saturating_sub(1);
        let oldest = state
            .events
            .front()
            .map(|event| event.cursor)
            .unwrap_or(state.next_cursor);
        if cursor.saturating_add(1) < oldest {
            state.lagged_subscribers = state.lagged_subscribers.saturating_add(1);
            return ReplayResult::Lagged {
                oldest_cursor: oldest,
                latest_cursor: latest,
            };
        }
        ReplayResult::Events {
            events: state
                .events
                .iter()
                .filter(|event| event.cursor > cursor && topics.contains(&event.topic))
                .cloned()
                .collect(),
            latest_cursor: latest,
        }
    }

    pub fn health(&self) -> SubscriptionHealth {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        SubscriptionHealth {
            latest_cursor: state.next_cursor.saturating_sub(1),
            oldest_cursor: state.events.front().map(|event| event.cursor),
            retained_events: state.events.len(),
            subscriber_count: state.subscriber_count,
            lagged_subscribers: state.lagged_subscribers,
            disconnected_subscribers: state.disconnected_subscribers,
            last_poll_error: state.last_poll_error.clone(),
        }
    }

    fn subscriber_opened(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.subscriber_count = state.subscriber_count.saturating_add(1);
    }

    fn subscriber_closed(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.subscriber_count = state.subscriber_count.saturating_sub(1);
        state.disconnected_subscribers = state.disconnected_subscribers.saturating_add(1);
    }

    fn poll_once(&self, pool: &UpstreamPool) -> Result<(), String> {
        let chain = native_result(pool, "nuls_v1_chainInfo", json!([]))?;
        let best = chain
            .get("best_height")
            .and_then(Value::as_u64)
            .ok_or_else(|| "chainInfo omitted best_height".to_owned())?;
        let start = {
            let state = self
                .state
                .lock()
                .map_err(|_| "event state lock poisoned".to_owned())?;
            state
                .last_height
                .map(|height| height.saturating_add(1))
                .unwrap_or(best)
        };
        for height in start..=best {
            match native_result(pool, "nuls_v1_blockByHeight", json!([height, true])) {
                Ok(block) => self.push_block(height, block, pool),
                Err(error) if error.contains("-32001") || error.contains("HistoryPruned") => {
                    self.push(
                        height,
                        "errors",
                        json!({"code":"HistoryPruned","message":error}),
                    );
                }
                Err(error) => return Err(error),
            }
            let mut state = self
                .state
                .lock()
                .map_err(|_| "event state lock poisoned".to_owned())?;
            state.last_height = Some(height);
        }
        Ok(())
    }

    fn push_block(&self, height: u64, block: Value, pool: &UpstreamPool) {
        if let Some(header) = block.get("header") {
            self.push(height, "newHeads", header.clone());
        }
        if let Some(transactions) = block.get("transactions").and_then(Value::as_array) {
            for transaction in transactions {
                let Some(hash) = transaction.get("hash").and_then(Value::as_str) else {
                    continue;
                };
                let receipt = native_result(pool, "nuls_v1_receiptByHash", json!([hash])).ok();
                self.push(
                    height,
                    "transactions",
                    json!({"transaction":transaction,"receipt":receipt}),
                );
                if let Some(logs) = receipt
                    .as_ref()
                    .and_then(|value| value.get("logs"))
                    .and_then(Value::as_array)
                {
                    for log in logs {
                        self.push(height, "logs", json!({"transaction_hash":hash,"log":log}));
                    }
                }
            }
        }
    }

    fn set_poll_result(&self, result: &Result<(), String>) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.last_poll_error = result.as_ref().err().cloned();
    }
}

fn native_result(pool: &UpstreamPool, method: &str, params: Value) -> Result<Value, String> {
    let request = json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}).to_string();
    let response = pool.request(NATIVE_RPC_PATH, request.as_bytes())?;
    let value: Value = serde_json::from_slice(&response.body)
        .map_err(|error| format!("decode native RPC: {error}"))?;
    if let Some(error) = value.get("error") {
        return Err(format!(
            "RPC {}: {}",
            error.get("code").and_then(Value::as_i64).unwrap_or(-32603),
            error
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("unknown error")
        ));
    }
    value
        .get("result")
        .cloned()
        .ok_or_else(|| "native RPC response omitted result".to_owned())
}

fn request_endpoint(
    endpoint: &UpstreamEndpoint,
    path: &str,
    body: &[u8],
    timeout: Duration,
    max_response_bytes: usize,
) -> Result<UpstreamResponse, String> {
    let addresses = endpoint
        .authority()
        .to_socket_addrs()
        .map_err(|error| format!("resolve failed: {error}"))?
        .collect::<Vec<_>>();
    let mut stream = addresses
        .iter()
        .find_map(|address| TcpStream::connect_timeout(address, timeout).ok())
        .ok_or_else(|| "connect failed".to_owned())?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|error| error.to_string())?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|error| error.to_string())?;
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        endpoint.authority(),
        body.len()
    );
    stream
        .write_all(request.as_bytes())
        .and_then(|_| stream.write_all(body))
        .map_err(|error| format!("write failed: {error}"))?;
    let mut bytes = Vec::new();
    stream
        .take((max_response_bytes + 16 * 1024 + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("read failed: {error}"))?;
    let header_end = find_header_end(&bytes).ok_or_else(|| "malformed HTTP response".to_owned())?;
    let headers = std::str::from_utf8(&bytes[..header_end])
        .map_err(|_| "non-UTF8 HTTP headers".to_owned())?;
    let status = headers
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or_else(|| "missing HTTP status".to_owned())?;
    let body = bytes[header_end + 4..].to_vec();
    if body.len() > max_response_bytes {
        return Err("upstream response exceeds configured limit".to_owned());
    }
    let content_type = headers
        .lines()
        .find_map(|line| {
            line.split_once(':')
                .filter(|(name, _)| name.eq_ignore_ascii_case("content-type"))
                .map(|(_, value)| value.trim().to_owned())
        })
        .unwrap_or_else(|| "application/json; charset=utf-8".to_owned());
    Ok(UpstreamResponse {
        status,
        content_type,
        body,
        upstream_index: 0,
    })
}

pub struct ApiServer {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
    worker_joins: Vec<JoinHandle<()>>,
    poll_join: Option<JoinHandle<()>>,
    hub: EventHub,
}

impl ApiServer {
    pub fn start(
        bind: SocketAddr,
        pool: UpstreamPool,
        max_body_bytes: usize,
    ) -> Result<Self, String> {
        Self::start_secured(
            bind,
            pool,
            max_body_bytes,
            DEFAULT_EVENT_CAPACITY,
            SecurityPolicy::new(None, u32::MAX, Duration::from_secs(60))?,
        )
    }

    pub fn start_with_subscription_capacity(
        bind: SocketAddr,
        pool: UpstreamPool,
        max_body_bytes: usize,
        event_capacity: usize,
    ) -> Result<Self, String> {
        Self::start_secured(
            bind,
            pool,
            max_body_bytes,
            event_capacity,
            SecurityPolicy::new(None, u32::MAX, Duration::from_secs(60))?,
        )
    }

    pub fn start_secured(
        bind: SocketAddr,
        pool: UpstreamPool,
        max_body_bytes: usize,
        event_capacity: usize,
        security: SecurityPolicy,
    ) -> Result<Self, String> {
        Self::start_secured_with_connection_limits(
            bind,
            pool,
            max_body_bytes,
            event_capacity,
            security,
            DEFAULT_CONNECTION_WORKERS,
            DEFAULT_CONNECTION_QUEUE,
        )
    }

    fn start_secured_with_connection_limits(
        bind: SocketAddr,
        pool: UpstreamPool,
        max_body_bytes: usize,
        event_capacity: usize,
        security: SecurityPolicy,
        connection_workers: usize,
        connection_queue: usize,
    ) -> Result<Self, String> {
        if !bind.ip().is_loopback() {
            return Err("nuls-api must bind loopback behind an authenticated TLS edge".to_owned());
        }
        if max_body_bytes == 0 || max_body_bytes > DEFAULT_MAX_BODY_BYTES {
            return Err("API body limit must be between 1 byte and 1 MiB".to_owned());
        }
        if connection_workers == 0 || connection_queue == 0 {
            return Err("API connection worker and queue limits must be nonzero".to_owned());
        }
        let listener =
            TcpListener::bind(bind).map_err(|error| format!("bind nuls-api: {error}"))?;
        let address = listener.local_addr().map_err(|error| error.to_string())?;
        listener
            .set_nonblocking(true)
            .map_err(|error| error.to_string())?;
        let stop = Arc::new(AtomicBool::new(false));
        let hub = EventHub::new(event_capacity)?;
        let poll_stop = Arc::clone(&stop);
        let poll_hub = hub.clone();
        let poll_pool = pool.clone();
        let poll_join = thread::Builder::new()
            .name("nuls-api-events".to_owned())
            .spawn(move || {
                while !poll_stop.load(Ordering::Relaxed) {
                    let result = poll_hub.poll_once(&poll_pool);
                    poll_hub.set_poll_result(&result);
                    thread::sleep(Duration::from_millis(200));
                }
            })
            .map_err(|error| error.to_string())?;
        let thread_stop = Arc::clone(&stop);
        let (connection_sender, connection_receiver) =
            sync_channel::<(TcpStream, SocketAddr)>(connection_queue);
        let connection_receiver = Arc::new(Mutex::new(connection_receiver));
        let mut worker_joins = Vec::with_capacity(connection_workers);
        for worker_index in 0..connection_workers {
            let worker_stop = Arc::clone(&stop);
            let worker_pool = pool.clone();
            let worker_hub = hub.clone();
            let worker_security = security.clone();
            let worker_receiver = Arc::clone(&connection_receiver);
            let worker_join = thread::Builder::new()
                .name(format!("nuls-api-worker-{worker_index}"))
                .spawn(move || loop {
                    if worker_stop.load(Ordering::Relaxed) {
                        return;
                    }
                    let connection =
                        match worker_receiver.lock().map_err(|_| ()).and_then(|receiver| {
                            receiver
                                .recv_timeout(Duration::from_millis(100))
                                .map_err(|_| ())
                        }) {
                            Ok(connection) => connection,
                            Err(()) if worker_stop.load(Ordering::Relaxed) => return,
                            Err(()) => continue,
                        };
                    let (stream, peer) = connection;
                    if let Err(error) = handle_connection(
                        stream,
                        peer,
                        &worker_pool,
                        &worker_hub,
                        &worker_security,
                        max_body_bytes,
                        &worker_stop,
                    ) {
                        eprintln!("nuls-api connection failed: {error}");
                    }
                })
                .map_err(|error| error.to_string())?;
            worker_joins.push(worker_join);
        }
        let join = thread::Builder::new()
            .name("nuls-api-http".to_owned())
            .spawn(move || {
                while !thread_stop.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, peer)) => match connection_sender.try_send((stream, peer)) {
                            Ok(()) => {}
                            Err(TrySendError::Full((mut stream, _))) => {
                                let _ = write_over_capacity_response(&mut stream);
                            }
                            Err(TrySendError::Disconnected(_)) => break,
                        },
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
                }
            })
            .map_err(|error| error.to_string())?;
        Ok(Self {
            address,
            stop,
            join: Some(join),
            worker_joins,
            poll_join: Some(poll_join),
            hub,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }

    pub fn subscription_health(&self) -> SubscriptionHealth {
        self.hub.health()
    }

    pub fn stop(mut self) -> Result<(), String> {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(self.address);
        if let Some(join) = self.join.take() {
            join.join()
                .map_err(|_| "nuls-api server thread panicked".to_owned())?;
        }
        for join in self.worker_joins.drain(..) {
            join.join()
                .map_err(|_| "nuls-api worker thread panicked".to_owned())?;
        }
        if let Some(join) = self.poll_join.take() {
            join.join()
                .map_err(|_| "nuls-api event poller thread panicked".to_owned())?;
        }
        Ok(())
    }
}

fn write_over_capacity_response(stream: &mut TcpStream) -> Result<(), String> {
    stream
        .set_write_timeout(Some(Duration::from_millis(100)))
        .map_err(|error| error.to_string())?;
    write_response(
        stream,
        503,
        "application/json; charset=utf-8",
        br#"{"error":"server_busy"}"#,
        None,
        false,
    )
}

fn handle_connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    pool: &UpstreamPool,
    hub: &EventHub,
    security: &SecurityPolicy,
    max_body_bytes: usize,
    stop: &AtomicBool,
) -> Result<(), String> {
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|error| error.to_string())?;
    let mut preview = [0u8; 4096];
    let deadline = Instant::now() + Duration::from_secs(5);
    let preview_len = loop {
        if stop.load(Ordering::Relaxed) {
            return Err("server stopped before authentication preview".to_owned());
        }
        let length = match stream.peek(&mut preview) {
            Ok(length) => length,
            // macOS can report an expired socket read timeout as WouldBlock.
            // Keep the worker occupied until this bounded preview deadline,
            // otherwise slow sockets would drain the admission queue.
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) && Instant::now() < deadline =>
            {
                thread::sleep(Duration::from_millis(1));
                continue;
            }
            Err(error) => return Err(error.to_string()),
        };
        if length == 0 {
            return Err("connection closed before authentication preview".to_owned());
        }
        if find_header_end(&preview[..length]).is_some() {
            break length;
        }
        if length == preview.len() {
            return Err("request headers exceed authentication preview limit".to_owned());
        }
        if Instant::now() >= deadline {
            return Err("request headers did not complete before timeout".to_owned());
        }
        thread::sleep(Duration::from_millis(1));
    };
    let preview_text = String::from_utf8_lossy(&preview[..preview_len]);
    let authorization = header_value(&preview_text, "authorization");
    let websocket_upgrade = preview_text.starts_with(&format!("GET {WEBSOCKET_PATH} "))
        && preview_text
            .to_ascii_lowercase()
            .contains("upgrade: websocket");
    if websocket_upgrade {
        if !enforce_security(&mut stream, security, peer.ip(), authorization)? {
            return Ok(());
        }
        return handle_websocket(stream, hub, stop);
    }
    // Authenticate and charge the rate bucket from the bounded header preview
    // before allocating or reading a request body. Invalid and rate-limited
    // callers therefore cannot consume up to `max_body_bytes` on every
    // rejected request.
    if !enforce_security(&mut stream, security, peer.ip(), authorization)? {
        return Ok(());
    }
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|error| error.to_string())?;
    let request = read_request(&mut stream, max_body_bytes)?;
    let path = request.target.split('?').next().unwrap_or(&request.target);
    match (request.method.as_str(), path) {
        ("GET" | "HEAD", HEALTH_PATH) => {
            let health = pool.health();
            let status = if health.ready { 200 } else { 503 };
            let body = serde_json::to_vec(&json!({
                "ready": health.ready,
                "upstream_count": health.upstream_count,
                "active_upstream_index": health.active_upstream_index,
                "failover_count": health.failover_count,
                "last_error": health.last_error,
                "subscriptions": hub.health(),
                "security": {"auth_rejections": security.counters().0, "rate_rejections": security.counters().1},
            }))
            .map_err(|error| error.to_string())?;
            write_response(
                &mut stream,
                status,
                "application/json; charset=utf-8",
                &body,
                None,
                request.method == "HEAD",
            )
        }
        ("GET" | "HEAD", OPENAPI_PATH) => write_response(
            &mut stream,
            200,
            "application/json; charset=utf-8",
            openapi_json().as_bytes(),
            None,
            request.method == "HEAD",
        ),
        ("POST", NATIVE_RPC_PATH | EVM_RPC_PATH) => match pool.request(path, &request.body) {
            Ok(response) => write_response(
                &mut stream,
                response.status,
                &response.content_type,
                &response.body,
                Some(response.upstream_index),
                false,
            ),
            Err(error) => {
                let body = serde_json::json!({"jsonrpc":"2.0","error":{"code":-32002,"message":error},"id":null}).to_string();
                write_response(
                    &mut stream,
                    503,
                    "application/json; charset=utf-8",
                    body.as_bytes(),
                    None,
                    false,
                )
            }
        },
        ("GET", _) => handle_rest_request(&mut stream, &request.target, pool),
        _ => write_response(
            &mut stream,
            404,
            "application/json; charset=utf-8",
            br#"{"error":"not_found"}"#,
            None,
            false,
        ),
    }
}

fn enforce_security(
    stream: &mut TcpStream,
    security: &SecurityPolicy,
    ip: std::net::IpAddr,
    authorization: Option<&str>,
) -> Result<bool, String> {
    let Err(status) = security.authorize(ip, authorization) else {
        return Ok(true);
    };
    let body = if status == 401 {
        br#"{"error":"unauthorized"}"#.as_slice()
    } else {
        br#"{"error":"rate_limited"}"#.as_slice()
    };
    write_response(
        stream,
        status,
        "application/json; charset=utf-8",
        body,
        None,
        false,
    )?;
    Ok(false)
}

fn poc_query_value(value: &str) -> Result<String, String> {
    let max = nuls_api_bridge::MAX_CURSOR_BYTES;
    if value.len() > max * 3 {
        return Err("PoC query value is oversized".to_owned());
    }
    let digit = |byte: u8| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    };
    let bytes = value.as_bytes();
    let mut output = Vec::with_capacity(value.len().min(max));
    let mut index = 0;
    while index < bytes.len() {
        let byte = if bytes[index] == b'%' {
            let a = bytes
                .get(index + 1)
                .copied()
                .and_then(digit)
                .ok_or("invalid PoC query escape")?;
            let b = bytes
                .get(index + 2)
                .copied()
                .and_then(digit)
                .ok_or("invalid PoC query escape")?;
            index += 3;
            a * 16 + b
        } else {
            let byte = if bytes[index] == b'+' {
                b' '
            } else {
                bytes[index]
            };
            index += 1;
            byte
        };
        if output.len() >= max {
            return Err("PoC query value is oversized".to_owned());
        }
        output.push(byte);
    }
    String::from_utf8(output).map_err(|_| "PoC query is not UTF-8".to_owned())
}

fn poc_rest_request(
    segments: &[&str],
    query: &str,
) -> Result<Option<(&'static str, Value)>, String> {
    use nuls_api_bridge::{method, PageRequest};
    let action = match segments {
        ["v1", "poc", action @ ("agents" | "delegations" | "round")] => *action,
        _ => return Ok(None),
    };
    let mut page = PageRequest::default();
    let mut agent: Option<String> = None;
    let mut seen = HashSet::new();
    for part in query.split('&').filter(|part| !part.is_empty()) {
        let (name, value) = part.split_once('=').ok_or("PoC query requires key=value")?;
        if !seen.insert(name) {
            return Err(format!("duplicate PoC query parameter: {name}"));
        }
        let value = poc_query_value(value)?;
        match name {
            "limit" if action != "round" => {
                page.limit = value.parse().map_err(|_| "invalid PoC page limit")?;
            }
            "cursor" if action != "round" => page.cursor = Some(value),
            "agent_hash" if action == "delegations" => agent = Some(value),
            _ => return Err(format!("unsupported PoC query parameter: {name}")),
        }
    }
    let valid_hash =
        |value: &str| value.len() == 128 && value.bytes().all(|byte| byte.is_ascii_hexdigit());
    if agent.as_deref().is_some_and(|value| !valid_hash(value)) {
        return Err("PoC agent_hash must be a 64-byte hexadecimal hash".to_owned());
    }
    page.validate_poc().map_err(|error| error.to_string())?;
    Ok(Some(match action {
        "agents" => (method::POC_AGENTS, json!([page])),
        "delegations" => (method::POC_DELEGATIONS, json!([agent, page])),
        "round" => (method::POC_ROUND, json!([])),
        _ => unreachable!(),
    }))
}

fn handle_rest_request(
    stream: &mut TcpStream,
    target: &str,
    pool: &UpstreamPool,
) -> Result<(), String> {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let segments = path.trim_matches('/').split('/').collect::<Vec<_>>();
    let poc = match poc_rest_request(&segments, query) {
        Ok(request) => request,
        Err(error) => {
            return write_response(
                stream,
                400,
                "application/json; charset=utf-8",
                &serde_json::to_vec(&json!({"error":error}))
                    .map_err(|failure| failure.to_string())?,
                None,
                false,
            )
        }
    };
    let request = poc.or_else(|| match segments.as_slice() {
        ["v1", "chain"] => Some(("nuls_v1_chainInfo", json!([]))),
        ["v1", "privacy", "asset-total"] => Some(("nuls_v1_privacyShieldedTotal", json!([]))),
        ["v1", "blocks", height] => height.parse::<u64>().ok().map(|height| {
            let include = query.split('&').any(|part| part == "transactions=true");
            ("nuls_v1_blockByHeight", json!([height, include]))
        }),
        ["v1", "transactions", hash] => Some(("nuls_v1_transactionByHash", json!([hash]))),
        ["v1", "receipts", hash] => Some(("nuls_v1_receiptByHash", json!([hash]))),
        ["v1", "accounts", address, "balance"] => Some(("nuls_v1_balance", json!([address]))),
        ["v1", "contracts", address, "code"] => Some(("nuls_v1_contractCode", json!([address]))),
        ["v1", "contracts", address, "storage", slot] => {
            Some(("nuls_v1_contractStorage", json!([address, slot])))
        }
        _ => None,
    });
    let Some((method, params)) = request else {
        return write_response(
            stream,
            404,
            "application/json; charset=utf-8",
            br#"{"error":"not_found"}"#,
            None,
            false,
        );
    };
    match native_result(pool, method, params) {
        Ok(result) => write_response(
            stream,
            200,
            "application/json; charset=utf-8",
            &serde_json::to_vec(&result).map_err(|error| error.to_string())?,
            Some(pool.health().active_upstream_index),
            false,
        ),
        Err(error) => {
            let status = if error.contains("-32001") {
                410
            } else if error.contains("-32004") {
                404
            } else if error.contains("-32602") {
                400
            } else {
                503
            };
            write_response(
                stream,
                status,
                "application/json; charset=utf-8",
                &serde_json::to_vec(&json!({"error":error}))
                    .map_err(|failure| failure.to_string())?,
                None,
                false,
            )
        }
    }
}

#[derive(Debug, Deserialize)]
struct SubscribeRequest {
    action: String,
    topics: Vec<String>,
    #[serde(default)]
    cursor: Option<u64>,
}

fn handle_websocket(stream: TcpStream, hub: &EventHub, stop: &AtomicBool) -> Result<(), String> {
    let mut config = WebSocketConfig::default();
    config.max_message_size = Some(MAX_WEBSOCKET_MESSAGE_BYTES);
    config.max_frame_size = Some(MAX_WEBSOCKET_MESSAGE_BYTES);
    let mut websocket = accept_with_config(stream, Some(config))
        .map_err(|error| format!("websocket handshake: {error}"))?;
    websocket
        .get_mut()
        .set_read_timeout(Some(Duration::from_millis(100)))
        .map_err(|error| error.to_string())?;
    let deadline = Instant::now() + Duration::from_secs(5);
    let initial = loop {
        if stop.load(Ordering::Relaxed) {
            return Err("server stopped during websocket handshake".to_owned());
        }
        match websocket.read() {
            Ok(message) => break message,
            Err(WebSocketError::Io(error))
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) && Instant::now() < deadline => {}
            Err(error) => return Err(format!("read subscription: {error}")),
        }
    };
    let text = initial
        .to_text()
        .map_err(|_| "subscription request must be text JSON".to_owned())?;
    if text.len() > MAX_WEBSOCKET_MESSAGE_BYTES {
        return Err("subscription request is too large".to_owned());
    }
    let request: SubscribeRequest = serde_json::from_str(text)
        .map_err(|error| format!("invalid subscription request: {error}"))?;
    if request.action != "subscribe" {
        return Err("subscription action must be subscribe".to_owned());
    }
    if request.topics.is_empty() || request.topics.len() > 4 {
        return Err("subscription requires between one and four topics".to_owned());
    }
    let allowed = ["newHeads", "transactions", "logs", "errors"];
    let topics = request.topics.into_iter().collect::<HashSet<_>>();
    if topics
        .iter()
        .any(|topic| !allowed.contains(&topic.as_str()))
    {
        return Err("unsupported subscription topic".to_owned());
    }
    let mut cursor = request.cursor.unwrap_or_else(|| hub.health().latest_cursor);
    websocket
        .send(Message::Text(
            json!({"type":"subscribed","topics":topics,"cursor":cursor})
                .to_string()
                .into(),
        ))
        .map_err(|error| format!("send subscription acknowledgement: {error}"))?;
    hub.subscriber_opened();
    struct SubscriberGuard<'a>(&'a EventHub);
    impl Drop for SubscriberGuard<'_> {
        fn drop(&mut self) {
            self.0.subscriber_closed();
        }
    }
    let _guard = SubscriberGuard(hub);
    websocket
        .get_mut()
        .set_read_timeout(Some(Duration::from_millis(100)))
        .map_err(|error| error.to_string())?;
    loop {
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        match hub.replay(cursor, &topics) {
            ReplayResult::Events {
                events,
                latest_cursor,
            } => {
                for event in events {
                    cursor = event.cursor;
                    websocket
                        .send(Message::Text(
                            serde_json::to_string(&event)
                                .map_err(|error| error.to_string())?
                                .into(),
                        ))
                        .map_err(|error| format!("send subscription event: {error}"))?;
                }
                cursor = cursor.max(latest_cursor);
            }
            ReplayResult::Lagged {
                oldest_cursor,
                latest_cursor,
            } => {
                let message = json!({"type":"error","code":"Lagged","requested_cursor":cursor,"oldest_cursor":oldest_cursor,"latest_cursor":latest_cursor});
                let _ = websocket.send(Message::Text(message.to_string().into()));
                let _ = websocket.close(None);
                return Ok(());
            }
        }
        match websocket.read() {
            Ok(Message::Ping(payload)) => websocket
                .send(Message::Pong(payload))
                .map_err(|error| format!("send pong: {error}"))?,
            Ok(Message::Close(_))
            | Err(WebSocketError::ConnectionClosed | WebSocketError::AlreadyClosed) => {
                return Ok(())
            }
            Ok(_) => {}
            Err(WebSocketError::Io(error))
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(error) => return Err(format!("websocket read: {error}")),
        }
    }
}

struct HttpRequest {
    method: String,
    target: String,
    body: Vec<u8>,
}

fn read_request(stream: &mut TcpStream, max_body_bytes: usize) -> Result<HttpRequest, String> {
    let mut bytes = Vec::new();
    let mut buffer = [0u8; 4096];
    let header_end = loop {
        let read = stream
            .read(&mut buffer)
            .map_err(|error| error.to_string())?;
        if read == 0 {
            return Err("connection closed before headers".to_owned());
        }
        bytes.extend_from_slice(&buffer[..read]);
        if bytes.len() > 16 * 1024 + max_body_bytes {
            return Err("request exceeds configured limit".to_owned());
        }
        if let Some(end) = find_header_end(&bytes) {
            break end;
        }
        if bytes.len() > 16 * 1024 {
            return Err("request headers exceed 16 KiB".to_owned());
        }
    };
    let headers = std::str::from_utf8(&bytes[..header_end])
        .map_err(|_| "request headers must be UTF-8".to_owned())?;
    let mut lines = headers.lines();
    let mut request_line = lines.next().unwrap_or_default().split_whitespace();
    let method = request_line
        .next()
        .ok_or_else(|| "missing HTTP method".to_owned())?
        .to_owned();
    let target = request_line
        .next()
        .ok_or_else(|| "missing HTTP target".to_owned())?
        .to_owned();
    let content_length = lines
        .find_map(|line| {
            line.split_once(':')
                .filter(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                .and_then(|(_, value)| value.trim().parse::<usize>().ok())
        })
        .unwrap_or(0);
    if content_length > max_body_bytes {
        return Err("request body exceeds configured limit".to_owned());
    }
    let body_start = header_end + 4;
    while bytes.len() < body_start + content_length {
        let read = stream
            .read(&mut buffer)
            .map_err(|error| error.to_string())?;
        if read == 0 {
            return Err("connection closed before request body".to_owned());
        }
        bytes.extend_from_slice(&buffer[..read]);
    }
    Ok(HttpRequest {
        method,
        target,
        body: bytes[body_start..body_start + content_length].to_vec(),
    })
}

fn header_value<'a>(headers: &'a str, name: &str) -> Option<&'a str> {
    headers.lines().find_map(|line| {
        line.split_once(':')
            .filter(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.trim())
    })
}

fn find_header_end(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|window| window == b"\r\n\r\n")
}

fn write_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
    upstream_index: Option<usize>,
    head: bool,
) -> Result<(), String> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        429 => "Too Many Requests",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        503 => "Service Unavailable",
        _ => "Upstream Response",
    };
    let upstream = upstream_index
        .map(|index| format!("X-Nuls-Upstream-Index: {index}\r\n"))
        .unwrap_or_default();
    let headers = format!("HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n{upstream}Connection: close\r\n\r\n", body.len());
    stream
        .write_all(headers.as_bytes())
        .and_then(|_| if head { Ok(()) } else { stream.write_all(body) })
        .map_err(|error| error.to_string())
}

pub fn openapi_json() -> &'static str {
    r#"{"openapi":"3.1.0","info":{"title":"NULS Mars API","version":"v1"},"paths":{"/v1/health":{"get":{"summary":"API, upstream, and subscription readiness"}},"/v1/chain":{"get":{"summary":"Native chain status"}},"/v1/poc/agents":{"get":{"summary":"Bounded PoC agent registry"}},"/v1/poc/delegations":{"get":{"summary":"Bounded PoC delegations"}},"/v1/poc/round":{"get":{"summary":"Committed PoC round snapshot"}},"/v1/privacy/asset-total":{"get":{"summary":"ZK-validated shielded native asset total"}},"/v1/blocks/{height}":{"get":{"summary":"Block by height"}},"/v1/transactions/{hash}":{"get":{"summary":"Transaction by hash"}},"/v1/receipts/{hash}":{"get":{"summary":"Receipt and logs by transaction hash"}},"/v1/accounts/{address}/balance":{"get":{"summary":"Native account balance"}},"/v1/contracts/{address}/code":{"get":{"summary":"Contract code"}},"/v1/contracts/{address}/storage/{slot}":{"get":{"summary":"Contract storage slot"}},"/v1/native/jsonrpc":{"post":{"summary":"Versioned native JSON-RPC"}},"/v1/evm/jsonrpc":{"post":{"summary":"EVM JSON-RPC"}},"/v1/ws":{"get":{"summary":"Bounded cursor-based WebSocket subscriptions"}}}}"#
}

pub fn validate_dependency_boundary(manifest: &str) -> Result<(), String> {
    if manifest.contains("nuls-storage") || manifest.contains("nuls-node") {
        return Err("nuls-api must not depend on node or storage crates".to_owned());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poc_rest_pagination_is_bounded_and_maps_to_the_native_contract() {
        let hash = "ab".repeat(64);
        let (_, params) = poc_rest_request(
            &["v1", "poc", "agents"],
            &format!("limit=200&cursor=7%3A{hash}"),
        )
        .unwrap()
        .unwrap();
        assert_eq!(params[0]["limit"], 200);
        assert_eq!(params[0]["cursor"], format!("7:{hash}"));
        let (method, params) =
            poc_rest_request(&["v1", "poc", "delegations"], &format!("agent_hash={hash}"))
                .unwrap()
                .unwrap();
        assert_eq!(method, nuls_api_bridge::method::POC_DELEGATIONS);
        assert_eq!(params[0], hash);
        for query in [
            "limit=0",
            "limit=201",
            "limit=-1",
            "limit=1&limit=2",
            "cursor=bad",
            "agent_hash=bad",
            "unknown=1",
        ] {
            assert!(
                poc_rest_request(&["v1", "poc", "delegations"], query).is_err(),
                "{query}"
            );
        }
        assert!(poc_rest_request(&["v1", "poc", "round"], "limit=1").is_err());
        assert_eq!(
            poc_rest_request(&["v1", "poc", "round"], "")
                .unwrap()
                .unwrap()
                .1,
            json!([])
        );
        assert!(poc_rest_request(&["v1", "chain"], "").unwrap().is_none());
        assert!(poc_query_value("%xx").is_err());
        assert!(poc_query_value(&"a".repeat(nuls_api_bridge::MAX_CURSOR_BYTES + 1)).is_err());
    }

    fn fake_upstream(status: u16, body: &'static str) -> (SocketAddr, JoinHandle<()>) {
        fake_upstream_count(status, body, 1)
    }

    fn fake_upstream_count(
        status: u16,
        body: &'static str,
        count: usize,
    ) -> (SocketAddr, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let join = thread::spawn(move || {
            for _ in 0..count {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = read_request(&mut stream, DEFAULT_MAX_BODY_BYTES);
                write_response(
                    &mut stream,
                    status,
                    "application/json",
                    body.as_bytes(),
                    None,
                    false,
                )
                .unwrap();
            }
        });
        (address, join)
    }

    fn running_fake_upstream(
        status: u16,
        body: &'static str,
    ) -> (SocketAddr, Arc<AtomicBool>, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let join = thread::spawn(move || {
            while !thread_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = read_request(&mut stream, DEFAULT_MAX_BODY_BYTES);
                        write_response(
                            &mut stream,
                            status,
                            "application/json",
                            body.as_bytes(),
                            None,
                            false,
                        )
                        .unwrap();
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1));
                    }
                    Err(_) => break,
                }
            }
        });
        (address, stop, join)
    }

    fn http(address: SocketAddr, method: &str, path: &str, body: &str) -> String {
        let mut stream = TcpStream::connect(address).unwrap();
        write!(stream, "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
        let mut response = String::new();
        match stream.read_to_string(&mut response) {
            Ok(_) => {}
            // Closing a socket with an intentionally incomplete declared body
            // may surface as a reset on Darwin after the response is read.
            Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
            Err(error) => panic!("read early rejection response: {error}"),
        }
        response
    }

    #[test]
    fn upstream_failover_selects_live_node_and_records_diagnostics() {
        let dead_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead = dead_listener.local_addr().unwrap();
        let (live, join) =
            fake_upstream(200, r#"{"jsonrpc":"2.0","result":{"chain_id":2},"id":1}"#);
        drop(dead_listener);
        let pool = UpstreamPool::new(
            vec![
                UpstreamEndpoint::parse(&format!("http://{dead}")).unwrap(),
                UpstreamEndpoint::parse(&format!("http://{live}")).unwrap(),
            ],
            Duration::from_millis(200),
            4096,
        )
        .unwrap();
        let response = pool
            .request(NATIVE_RPC_PATH, br#"{"jsonrpc":"2.0"}"#)
            .unwrap();
        assert_eq!(response.upstream_index, 1);
        assert!(String::from_utf8(response.body)
            .unwrap()
            .contains("chain_id"));
        let health = pool.health();
        assert!(health.ready);
        assert_eq!(health.active_upstream_index, 1);
        assert_eq!(health.failover_count, 1);
        join.join().unwrap();
    }

    #[test]
    fn server_exposes_health_openapi_and_native_rpc() {
        let (upstream, upstream_stop, join) =
            running_fake_upstream(200, r#"{"jsonrpc":"2.0","result":{"chain_id":2},"id":1}"#);
        let pool = UpstreamPool::new(
            vec![UpstreamEndpoint::parse(&format!("http://{upstream}")).unwrap()],
            Duration::from_secs(1),
            4096,
        )
        .unwrap();
        let server = ApiServer::start("127.0.0.1:0".parse().unwrap(), pool, 4096).unwrap();
        let rpc = http(
            server.local_addr(),
            "POST",
            NATIVE_RPC_PATH,
            r#"{"jsonrpc":"2.0"}"#,
        );
        assert!(rpc.contains("200 OK"), "{rpc}");
        assert!(rpc.contains("X-Nuls-Upstream-Index: 0"));
        let health = http(server.local_addr(), "GET", HEALTH_PATH, "");
        assert!(health.contains("\"ready\":true"));
        let openapi = http(server.local_addr(), "GET", OPENAPI_PATH, "");
        assert!(openapi.contains(NATIVE_RPC_PATH));
        assert!(openapi.contains("/v1/blocks/{height}"));
        assert!(openapi.contains("/v1/privacy/asset-total"));
        let rest = http(server.local_addr(), "GET", "/v1/chain", "");
        assert!(rest.contains("\"chain_id\":2"), "{rest}");
        server.stop().unwrap();
        upstream_stop.store(true, Ordering::Relaxed);
        join.join().unwrap();
    }

    #[test]
    fn bounded_worker_pool_rejects_connections_after_queue_is_full() {
        let (upstream, upstream_stop, join) =
            running_fake_upstream(200, r#"{"jsonrpc":"2.0","result":{},"id":1}"#);
        let pool = UpstreamPool::new(
            vec![UpstreamEndpoint::parse(&format!("http://{upstream}")).unwrap()],
            Duration::from_secs(1),
            4096,
        )
        .unwrap();
        let server = ApiServer::start_secured_with_connection_limits(
            "127.0.0.1:0".parse().unwrap(),
            pool,
            4096,
            8,
            SecurityPolicy::new(None, u32::MAX, Duration::from_secs(60)).unwrap(),
            1,
            1,
        )
        .unwrap();

        let first = TcpStream::connect(server.local_addr()).unwrap();
        thread::sleep(Duration::from_millis(30));
        let second = TcpStream::connect(server.local_addr()).unwrap();
        thread::sleep(Duration::from_millis(30));
        let mut rejected = TcpStream::connect(server.local_addr()).unwrap();
        rejected
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let mut response = String::new();
        rejected.read_to_string(&mut response).unwrap();
        assert!(response.contains("503 Service Unavailable"), "{response}");
        assert!(response.contains("server_busy"), "{response}");

        drop(first);
        drop(second);
        server.stop().unwrap();
        upstream_stop.store(true, Ordering::Relaxed);
        join.join().unwrap();
    }

    #[test]
    fn event_hub_replays_retained_events_and_reports_expired_cursor() {
        let hub = EventHub::new(2).unwrap();
        let topics = HashSet::from(["newHeads".to_owned()]);
        hub.push(1, "newHeads", json!({"height":1}));
        hub.push(2, "newHeads", json!({"height":2}));
        match hub.replay(0, &topics) {
            ReplayResult::Events { events, .. } => assert_eq!(events.len(), 2),
            ReplayResult::Lagged { .. } => panic!("retained cursor unexpectedly lagged"),
        }
        hub.push(3, "newHeads", json!({"height":3}));
        match hub.replay(0, &topics) {
            ReplayResult::Lagged {
                oldest_cursor,
                latest_cursor,
            } => {
                assert_eq!(oldest_cursor, 2);
                assert_eq!(latest_cursor, 3);
            }
            ReplayResult::Events { .. } => panic!("expired cursor was not rejected"),
        }
        assert_eq!(hub.health().lagged_subscribers, 1);
    }

    #[test]
    fn websocket_replays_from_cursor_and_emits_lag_error() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let dead = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let pool = UpstreamPool::new(
            vec![UpstreamEndpoint::parse(&format!("http://{dead}")).unwrap()],
            Duration::from_millis(50),
            4096,
        )
        .unwrap();
        let hub = EventHub::new(2).unwrap();
        hub.push(1, "newHeads", json!({"height":1}));
        hub.push(2, "newHeads", json!({"height":2}));
        let server_hub = hub.clone();
        let server = thread::spawn(move || {
            let stop = AtomicBool::new(false);
            for _ in 0..2 {
                let (stream, _) = listener.accept().unwrap();
                handle_connection(
                    stream,
                    "127.0.0.1:1".parse().unwrap(),
                    &pool,
                    &server_hub,
                    &SecurityPolicy::new(None, 100, Duration::from_secs(60)).unwrap(),
                    4096,
                    &stop,
                )
                .unwrap();
            }
        });
        let (mut client, _) =
            tungstenite::connect(format!("ws://{address}{WEBSOCKET_PATH}")).unwrap();
        client
            .send(Message::Text(
                json!({"action":"subscribe","topics":["newHeads"],"cursor":0})
                    .to_string()
                    .into(),
            ))
            .unwrap();
        assert!(client
            .read()
            .unwrap()
            .to_text()
            .unwrap()
            .contains("subscribed"));
        let first: SubscriptionEvent =
            serde_json::from_str(client.read().unwrap().to_text().unwrap()).unwrap();
        let second: SubscriptionEvent =
            serde_json::from_str(client.read().unwrap().to_text().unwrap()).unwrap();
        assert_eq!((first.cursor, second.cursor), (1, 2));
        client.close(None).unwrap();

        hub.push(3, "newHeads", json!({"height":3}));
        let (mut lagged, _) =
            tungstenite::connect(format!("ws://{address}{WEBSOCKET_PATH}")).unwrap();
        lagged
            .send(Message::Text(
                json!({"action":"subscribe","topics":["newHeads"],"cursor":0})
                    .to_string()
                    .into(),
            ))
            .unwrap();
        let _ = lagged.read().unwrap();
        let error = lagged.read().unwrap();
        assert!(error.to_text().unwrap().contains("Lagged"));
        server.join().unwrap();
    }

    #[test]
    fn auth_and_rate_policy_rejects_invalid_and_excess_requests_without_leaking_token() {
        let policy = SecurityPolicy::new(
            Some(b"0123456789abcdef0123456789abcdef".to_vec()),
            2,
            Duration::from_secs(60),
        )
        .unwrap();
        let ip = "127.0.0.1".parse().unwrap();
        assert_eq!(policy.authorize(ip, None), Err(401));
        assert!(policy
            .authorize(ip, Some("Bearer 0123456789abcdef0123456789abcdef"))
            .is_ok());
        assert_eq!(
            policy.authorize(ip, Some("Bearer 0123456789abcdef0123456789abcdef")),
            Err(429)
        );
        assert!(!format!("{policy:?}").contains("0123456789abcdef"));
        assert_eq!(policy.counters(), (1, 1));
    }

    #[test]
    fn unauthorized_request_is_rejected_before_its_declared_body_arrives() {
        let dead = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let pool = UpstreamPool::new(
            vec![UpstreamEndpoint::parse(&format!("http://{dead}")).unwrap()],
            Duration::from_secs(1),
            4096,
        )
        .unwrap();
        let server = ApiServer::start_secured(
            "127.0.0.1:0".parse().unwrap(),
            pool,
            4096,
            8,
            SecurityPolicy::new(
                Some(b"0123456789abcdef0123456789abcdef".to_vec()),
                100,
                Duration::from_secs(60),
            )
            .unwrap(),
        )
        .unwrap();

        let mut stream = TcpStream::connect(server.local_addr()).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        write!(
            stream,
            "POST {NATIVE_RPC_PATH} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        // Do not send the declared body. With admission after body parsing,
        // this would be treated as an incomplete request rather than 401.
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        let mut response = String::new();
        let read_result = stream.read_to_string(&mut response);
        assert!(
            read_result.is_ok()
                || read_result
                    .as_ref()
                    .is_err_and(|error| error.kind() == io::ErrorKind::ConnectionReset),
            "read early rejection response: {read_result:?}"
        );
        assert!(response.contains("401 Unauthorized"), "{response}");
        // On Darwin, closing an unauthorised client immediately after its
        // headers can expose the status line while discarding the tiny JSON
        // body. The security contract is the pre-body 401 response; body
        // delivery is not a transport guarantee after this close.
        server.stop().unwrap();
    }

    #[test]
    fn upstream_contract_crate_has_no_node_storage_dependency() {
        validate_dependency_boundary(include_str!("../Cargo.toml")).unwrap();
    }
}
