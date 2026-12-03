//! Real-model gateway acceptance. Requires an actual OpenAI-compatible model
//! backend at an operator-owned Unix socket; no inference fixture is included.
use nuls_ai_service::{
    hmac_sha3_256, operation_args_digest, DurableAiServiceProvider, EnergyTierConfig,
    InferenceEnergyController, InferenceEngineType, InferenceGatewayConfig, InferenceService,
    ModelCapability, ModelRegistration, MutationAuthenticator, AI_SERVICE_AUTH_DOMAIN, NA_PER_NULS,
};
use nuls_core::{Address, ChainId, NulsEncode};
use nuls_crypto::{CryptoRegistry, KeyPair};
use nuls_storage::{RustDiskEngine, StorageBackend, StorageConfig, StorageEngine};
use serde_json::{json, Value};
use sha3::{Digest, Sha3_256};
use std::{
    collections::HashMap,
    error::Error,
    fs::{File, OpenOptions},
    io::Write,
    net::TcpListener,
    path::PathBuf,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

type AnyResult<T> = Result<T, Box<dyn Error>>;

/// Observe the real durable controller without replacing any billing decision.
struct AuditedController {
    provider: Arc<DurableAiServiceProvider>,
    file: Mutex<File>,
    last: Mutex<Option<[u8; 32]>>,
}
impl AuditedController {
    fn record(&self, event: &str, owner: &Address, id: [u8; 32]) -> Result<(), String> {
        let snapshot = self
            .provider
            .inference_billing_snapshot(owner)
            .map_err(|error| error.to_string())?;
        let request = self
            .provider
            .inference_billing_request(&id)
            .map_err(|error| error.to_string())?;
        let mut output = self
            .file
            .lock()
            .map_err(|_| "billing audit lock poisoned".to_owned())?;
        writeln!(
            output,
            "{}",
            json!({"event":event,"request":request,"snapshot":snapshot,"unix_time":now()})
        )
        .map_err(|error| error.to_string())?;
        output.flush().map_err(|error| error.to_string())
    }
}
impl InferenceEnergyController for AuditedController {
    fn available_energy(&self, owner: &Address) -> u64 {
        self.provider.available_energy(owner)
    }
    fn reserve_energy(&self, owner: &Address, id: [u8; 32], amount: u64) -> Result<(), String> {
        self.provider.reserve_energy(owner, id, amount)?;
        *self
            .last
            .lock()
            .map_err(|_| "billing audit lock poisoned".to_owned())? = Some(id);
        self.record("reserved", owner, id)
    }
    fn settle_energy(
        &self,
        owner: &Address,
        id: [u8; 32],
        reserved: u64,
        used: u64,
    ) -> Result<(), String> {
        self.provider.settle_energy(owner, id, reserved, used)?;
        self.record("settled", owner, id)
    }
    fn release_energy(&self, owner: &Address, id: [u8; 32], reserved: u64) -> Result<(), String> {
        self.provider.release_energy(owner, id, reserved)?;
        self.record("released", owner, id)
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn actual_progress_receipt(backend_id: &str) -> AnyResult<Value> {
    let journals: Vec<String> =
        serde_json::from_str(&std::env::var("NULS_ACCEPTANCE_BACKEND_JOURNALS")?)?;
    let mut receipt = None;
    for journal in journals {
        let path = PathBuf::from(journal);
        if !path.exists() {
            continue;
        }
        if path.metadata()?.len() > 64 * 1024 * 1024 {
            return Err("backend receipt journal exceeds limit".into());
        }
        for line in std::fs::read_to_string(path)?.lines() {
            let value: Value = serde_json::from_str(line)?;
            if value["event"] == "generation_progress" && value["request_id"] == backend_id {
                receipt = Some(value);
            }
        }
    }
    let receipt = receipt.ok_or("no actual GPU progress receipt for interrupted stream")?;
    assert_eq!(
        receipt["token_ids"]
            .as_array()
            .ok_or("missing actual token IDs")?
            .len() as u64,
        receipt["usage"]["completion_tokens"]
            .as_u64()
            .ok_or("missing actual completion count")?
    );
    Ok(receipt)
}
fn auth_tag(operation: &str, digest: &[u8; 32], secret: &[u8]) -> [u8; 32] {
    let mut input = AI_SERVICE_AUTH_DOMAIN.to_vec();
    input.extend(operation.as_bytes());
    input.extend(digest);
    hmac_sha3_256(secret, &input)
}
fn signature(keys: &KeyPair, body: &[u8], model: &str, nonce: &str, expiry: u64) -> String {
    fn field(out: &mut Vec<u8>, value: &[u8]) {
        out.extend((value.len() as u32).to_be_bytes());
        out.extend(value);
    }
    let mut input = Vec::new();
    field(&mut input, b"NULS-MARS:AI-INFERENCE-AUTH:v1");
    input.extend(1u16.to_be_bytes());
    for value in [
        b"POST".as_slice(),
        b"/v1/chat/completions",
        model.as_bytes(),
        nonce.as_bytes(),
    ] {
        field(&mut input, value);
    }
    input.extend(expiry.to_be_bytes());
    field(&mut input, &Sha3_256::digest(body));
    hex::encode(
        CryptoRegistry::default()
            .sign(keys, &input)
            .unwrap()
            .to_bytes(),
    )
}

fn make_provider(path: &PathBuf, secret: &[u8]) -> AnyResult<Arc<DurableAiServiceProvider>> {
    let storage = RustDiskEngine::open(
        path,
        &StorageConfig {
            backend: StorageBackend::RustDisk,
        },
    )?;
    Ok(Arc::new(DurableAiServiceProvider::new(
        Arc::new(storage),
        StorageBackend::RustDisk,
        Arc::new(MutationAuthenticator::new(secret.to_vec())?),
        EnergyTierConfig::default(),
        None,
    )?))
}

fn run() -> AnyResult<()> {
    let arguments: Vec<String> = std::env::args().collect();
    if arguments.len() != 4 {
        return Err("usage: real_model_acceptance SOCKET EVIDENCE_DIRECTORY SOAK_SECONDS".into());
    }
    let socket = PathBuf::from(&arguments[1]);
    let evidence = PathBuf::from(&arguments[2]);
    std::fs::create_dir_all(&evidence)?;
    let seconds = arguments[3].parse::<u64>()?;
    if seconds < 1 {
        return Err("positive soak duration required".into());
    }
    let mut report = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(evidence.join("gateway-acceptance.jsonl"))?;
    macro_rules! record {
        ($value:expr) => {{
            let value = $value;
            writeln!(report, "{}", value)?;
            report.flush()?;
            println!("{}", value);
        }};
    }
    let keys = CryptoRegistry::default().generate_default_keypair();
    let owner = keys.address(ChainId::new(1)?);
    let secret_keys = CryptoRegistry::default().generate_default_keypair();
    let secret: [u8; 32] = Sha3_256::digest(secret_keys.public_key()).into();
    let storage_path = evidence.join("gateway-durable-store");
    let provider = make_provider(&storage_path, &secret)?;
    let stake = 100_000 * NA_PER_NULS;
    let digest = operation_args_digest(
        "stake_for_energy",
        &[owner.as_bytes(), &stake.to_be_bytes()],
    );
    provider.durable_stake_for_energy(
        &owner,
        stake,
        &digest,
        &auth_tag("stake_for_energy", &digest, &secret),
    )?;
    let model = ModelRegistration::new(
        &owner,
        "smollm2-real-mps",
        "SmolLM2",
        "135M",
        vec![ModelCapability::ChatCompletion],
        InferenceEngineType::Other("transformers-mps".into()),
        "https://operator-local.invalid",
        5,
    )
    .online();
    let digest = nuls_ai_service::provider::model_registration_args_digest(&owner, &model);
    provider.durable_register_model(
        &owner,
        model.clone(),
        &digest,
        &auth_tag("register_model", &digest, &secret),
    )?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    drop(listener);
    let config = InferenceGatewayConfig {
        enabled: true,
        bind_addr: address.to_string(),
        request_timeout_ms: 90_000,
        health_interval_secs: 1,
        energy_per_1k_tokens: 1000,
        rate_limit_requests_per_minute: 10000,
        local_backend_sockets: HashMap::from([(
            hex::encode(model.model_id),
            socket.to_string_lossy().into_owned(),
        )]),
        ..InferenceGatewayConfig::default()
    };
    let audited = Arc::new(AuditedController {
        provider: provider.clone(),
        file: Mutex::new(
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(evidence.join("billing-events.jsonl"))?,
        ),
        last: Mutex::new(None),
    });
    let mut service =
        InferenceService::new(config.clone(), provider.model_registry(), audited.clone());
    service.start()?;
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(100))
        .no_proxy()
        .build()?;
    let endpoint = format!("http://{address}/v1/chat/completions");
    let initial = provider.available_energy(&owner);
    let unauthorized_body = serde_json::to_vec(
        &json!({"model": "smollm2-real-mps", "messages": [{"role":"user","content":"Unauthorized request must never run"}],"max_tokens":32}),
    )?;
    let unauthorized = client
        .post(&endpoint)
        .header("content-type", "application/json")
        .body(unauthorized_body.clone())
        .send()?;
    assert_eq!(unauthorized.status().as_u16(), 401);
    assert_eq!(provider.available_energy(&owner), initial);
    record!(
        json!({"event":"unauthorized_rejected", "status":401,"available_energy":initial, "signature_suite":"PqHigh","request_sha3_256":hex::encode(Sha3_256::digest(&unauthorized_body))})
    );
    // Same body with a valid shape but a signature over different bytes.
    let nonce = format!("acceptance-tampered-{}", now());
    let expiry = now() + 120;
    let signed = signature(&keys, &unauthorized_body, &model.model_name, &nonce, expiry);
    let mut altered = unauthorized_body.clone();
    altered.push(b' ');
    let tampered = client
        .post(&endpoint)
        .header("content-type", "application/json")
        .header("x-nuls-address", owner.to_string())
        .header("x-nuls-request-nonce", &nonce)
        .header("x-nuls-request-expiry", expiry.to_string())
        .header("x-nuls-request-signature", signed)
        .body(altered.clone())
        .send()?;
    assert_eq!(tampered.status().as_u16(), 401);
    assert_eq!(provider.available_energy(&owner), initial);
    record!(
        json!({"event":"tampered_signature_rejected","status":401,"request_sha3_256":hex::encode(Sha3_256::digest(&altered))})
    );
    let unfunded = CryptoRegistry::default().generate_default_keypair();
    let nonce = format!("acceptance-unfunded-{}", now());
    let expiry = now() + 120;
    let response = client
        .post(&endpoint)
        .header("content-type", "application/json")
        .header(
            "x-nuls-address",
            unfunded.address(ChainId::new(1)?).to_string(),
        )
        .header("x-nuls-request-nonce", &nonce)
        .header("x-nuls-request-expiry", expiry.to_string())
        .header(
            "x-nuls-request-signature",
            signature(
                &unfunded,
                &unauthorized_body,
                &model.model_name,
                &nonce,
                expiry,
            ),
        )
        .body(unauthorized_body.clone())
        .send()?;
    assert_eq!(response.status().as_u16(), 402);
    assert_eq!(
        provider
            .inference_billing_snapshot(&owner)?
            .recorded_requests,
        0
    );
    record!(
        json!({"event":"unfunded_signature_rejected","status":402,"request_sha3_256":hex::encode(Sha3_256::digest(&unauthorized_body))})
    );
    let started = Instant::now();
    let mut count = 0u64;
    let mut expected_charge = 0u64;
    let allow_outage = std::env::var("NULS_ACCEPTANCE_EXPECT_BACKEND_OUTAGE").as_deref() == Ok("1");
    let mut failures = 0u64;
    let mut recovered = false;
    let mut last_nonce = None;
    while started.elapsed().as_secs() < seconds {
        let streaming = count % 2 == 1;
        let body = serde_json::to_vec(
            &json!({"model":"smollm2-real-mps","messages":[{"role":"user","content":"Write one sentence about the moon."}],
            "max_tokens":32,"stream":streaming,"acceptance_padding":"p".repeat(1200)}),
        )?;
        let nonce = format!("acceptance-{}-{:016}", now(), started.elapsed().as_nanos());
        let request_digest = hex::encode(Sha3_256::digest(&body));
        let expiry = now() + 120;
        let before = provider.available_energy(&owner);
        let response = client
            .post(&endpoint)
            .header("content-type", "application/json")
            .header("x-nuls-address", owner.to_string())
            .header("x-nuls-request-nonce", &nonce)
            .header("x-nuls-request-expiry", expiry.to_string())
            .header(
                "x-nuls-request-signature",
                signature(&keys, &body, &model.model_name, &nonce, expiry),
            )
            .body(body.clone())
            .send()?;
        let status = response.status().as_u16();
        let bytes = response.bytes()?;
        if status != 200 {
            if allow_outage && status >= 400 {
                assert_eq!(provider.available_energy(&owner), before);
                assert_eq!(
                    provider.inference_billing_snapshot(&owner)?.reserved_energy,
                    0
                );
                failures += 1;
                record!(
                    json!({"event":"expected_backend_outage","status":status,"available_energy":before,"elapsed_seconds":started.elapsed().as_secs_f64()})
                );
                thread::sleep(Duration::from_millis(500));
                continue;
            }
            return Err(format!(
                "gateway status {status}: {}",
                String::from_utf8_lossy(&bytes)
            )
            .into());
        }
        let (usage, backend_id) = if streaming {
            let events: Vec<Value> = String::from_utf8_lossy(&bytes)
                .lines()
                .filter_map(|line| line.strip_prefix("data: "))
                .filter_map(|data| serde_json::from_str(data).ok())
                .collect();
            let stream_failed = !bytes.windows(6).any(|part| part == b"[DONE]")
                || events.iter().any(|event| event.get("error").is_some());
            if allow_outage && stream_failed {
                let snapshot = provider.inference_billing_snapshot(&owner)?;
                if snapshot.reserved_energy > 0 || snapshot.available_energy < before {
                    let backend_id = events
                        .iter()
                        .find_map(|event| event["id"].as_str())
                        .ok_or("interrupted served stream missing backend identity")?;
                    let receipt = actual_progress_receipt(backend_id)?;
                    let tokens = receipt["usage"]["total_tokens"]
                        .as_u64()
                        .ok_or("receipt missing real token count")?;
                    let measured = tokens.div_ceil(1000).max(1) * 1000;
                    let billing_id = audited
                        .last
                        .lock()
                        .unwrap()
                        .ok_or("missing interrupted billing id")?;
                    let bill = provider
                        .inference_billing_request(&billing_id)?
                        .ok_or("interrupted bill missing")?;
                    if snapshot.reserved_energy > 0 {
                        assert_eq!(bill.status, "reserved");
                        assert_eq!(snapshot.reserved_energy, bill.authorized_energy);
                        assert_eq!(before - snapshot.available_energy, bill.authorized_energy);
                        record!(
                            json!({"event":"interrupted_stream_hold_retained","backend_request_id":backend_id,"billing_request":bill,"snapshot":snapshot,"actual_progress_receipt":receipt})
                        );
                        let epoch = snapshot.epoch;
                        let digest = operation_args_digest(
                            "resolve_inference_request",
                            &[
                                owner.as_bytes(),
                                &billing_id,
                                &bill.authorized_energy.to_be_bytes(),
                                &measured.to_be_bytes(),
                                &epoch.to_be_bytes(),
                            ],
                        );
                        provider.durable_resolve_inference_request(
                            &owner,
                            billing_id,
                            bill.authorized_energy,
                            measured,
                            epoch,
                            &digest,
                            &auth_tag("resolve_inference_request", &digest, &secret),
                        )?;
                        audited
                            .record("settled", &owner, billing_id)
                            .map_err(|error| -> Box<dyn Error> { error.into() })?;
                    }
                    let bill = provider
                        .inference_billing_request(&billing_id)?
                        .ok_or("recovered bill missing")?;
                    assert_eq!(bill.status, "settled");
                    assert_eq!(bill.used_energy, measured);
                    assert_eq!(before - provider.available_energy(&owner), measured);
                    expected_charge += measured;
                    record!(
                        json!({"event":"interrupted_stream_reconciled","backend_request_id":backend_id,"billing_request":bill,"actual_progress_receipt":receipt,"request_sha3_256":request_digest,"usage":receipt["usage"],"charged_energy":measured,"refunded_energy":bill.authorized_energy-measured,"before_available":before,"after_available":provider.available_energy(&owner)})
                    );
                } else {
                    assert_eq!(snapshot.available_energy, before);
                }
                assert_eq!(
                    provider.inference_billing_snapshot(&owner)?.reserved_energy,
                    0
                );
                failures += 1;
                record!(
                    json!({"event":"expected_backend_outage","status":status,"stream_interrupted":true,"available_energy":before,"elapsed_seconds":started.elapsed().as_secs_f64()})
                );
                thread::sleep(Duration::from_millis(500));
                continue;
            }
            assert!(bytes.windows(6).any(|part| part == b"[DONE]"));
            assert!(
                !events.iter().any(|event| event.get("error").is_some()),
                "SSE transport ended with an error event"
            );
            let event = events
                .iter()
                .find(|event| event.get("usage").is_some())
                .ok_or("SSE missing actual model usage")?;
            (event["usage"].clone(), event["id"].clone())
        } else {
            let response: Value = serde_json::from_slice(&bytes)?;
            (response["usage"].clone(), response["id"].clone())
        };
        let tokens = usage["total_tokens"]
            .as_u64()
            .ok_or("missing total token count")?;
        let charged = tokens.div_ceil(1000).max(1) * 1000;
        expected_charge += charged;
        let after = provider.available_energy(&owner);
        assert_eq!(before - after, charged);
        assert_eq!(initial - after, expected_charge);
        last_nonce = Some(nonce.clone());
        if count == 0 {
            let recorded = provider
                .inference_billing_snapshot(&owner)?
                .recorded_requests;
            let replay = client
                .post(&endpoint)
                .header("content-type", "application/json")
                .header("x-nuls-address", owner.to_string())
                .header("x-nuls-request-nonce", &nonce)
                .header("x-nuls-request-expiry", expiry.to_string())
                .header(
                    "x-nuls-request-signature",
                    signature(&keys, &body, &model.model_name, &nonce, expiry),
                )
                .body(body.clone())
                .send()?;
            assert_eq!(replay.status().as_u16(), 401);
            assert_eq!(provider.available_energy(&owner), after);
            assert_eq!(
                provider
                    .inference_billing_snapshot(&owner)?
                    .recorded_requests,
                recorded
            );
            record!(json!({"event":"nonce_replay_rejected","status":401,"available_energy":after}));
            service.stop()?;
            service =
                InferenceService::new(config.clone(), provider.model_registry(), audited.clone());
            service.start()?;
            let replay = client
                .post(&endpoint)
                .header("content-type", "application/json")
                .header("x-nuls-address", owner.to_string())
                .header("x-nuls-request-nonce", &nonce)
                .header("x-nuls-request-expiry", expiry.to_string())
                .header(
                    "x-nuls-request-signature",
                    signature(&keys, &body, &model.model_name, &nonce, expiry),
                )
                .body(body)
                .send()?;
            assert_eq!(replay.status().as_u16(), 402);
            assert_eq!(provider.available_energy(&owner), after);
            assert_eq!(
                provider
                    .inference_billing_snapshot(&owner)?
                    .recorded_requests,
                recorded
            );
            record!(
                json!({"event":"gateway_restart_nonce_replay_rejected","status":402,"available_energy":after})
            );
        }
        let billing_id = audited.last.lock().unwrap().unwrap();
        let bill = provider
            .inference_billing_request(&billing_id)?
            .ok_or("missing durable billing request")?;
        assert_eq!(bill.status, "settled");
        assert_eq!(bill.used_energy, charged);
        assert!(bill.authorized_energy > charged);
        if failures > 0 {
            recovered = true;
        }
        count += 1;
        record!(
            json!({"event":"gateway_request_settled","sequence":count,"stream":streaming,"backend_request_id":backend_id,"usage":usage,"charged_energy":charged,
            "before_available":before,"after_available":after,"billing_request":bill,"request_sha3_256":request_digest,"refunded_energy":bill.authorized_energy-bill.used_energy,"elapsed_seconds":started.elapsed().as_secs_f64()})
        );
        thread::sleep(Duration::from_millis(100));
    }
    let available = provider.available_energy(&owner);
    assert!(count >= 2, "acceptance requires both JSON and SSE");
    if allow_outage {
        assert!(
            failures > 0 && recovered,
            "expected a backend outage followed by successful real generation"
        );
    }
    let before_snapshot = provider.inference_billing_snapshot(&owner)?;
    assert_eq!(before_snapshot.reserved_energy, 0);
    assert_eq!(before_snapshot.settled_energy, expected_charge);
    record!(
        json!({"event":"gateway_soak_completed","duration_seconds":started.elapsed().as_secs_f64(),"requests":count,"actual_usage_charge":expected_charge,
        "reserved_energy":before_snapshot.reserved_energy,"available_energy":available,"expected_failures":failures,"process_recovery_observed":recovered})
    );
    // Lose the route, exercise the actual gateway's backend failure path, then
    // restore the same running backend. No replacement inference response exists.
    let unavailable = socket.with_extension("outage");
    std::fs::rename(&socket, &unavailable)?;
    let outage_result = (|| -> AnyResult<u16> {
        let body = serde_json::to_vec(
            &json!({"model":model.model_name,"messages":[{"role":"user","content":"This route is unavailable"}],"max_tokens":32}),
        )?;
        let nonce = format!("acceptance-outage-{}", now());
        let expiry = now() + 60;
        let response = client
            .post(&endpoint)
            .header("content-type", "application/json")
            .header("x-nuls-address", owner.to_string())
            .header("x-nuls-request-nonce", &nonce)
            .header("x-nuls-request-expiry", expiry.to_string())
            .header(
                "x-nuls-request-signature",
                signature(&keys, &body, &model.model_name, &nonce, expiry),
            )
            .body(body)
            .send()?;
        Ok(response.status().as_u16())
    })();
    std::fs::rename(&unavailable, &socket)?;
    let outage_status = outage_result?;
    assert!(outage_status >= 400);
    assert_eq!(provider.available_energy(&owner), available);
    record!(
        json!({"event":"backend_socket_outage_refunded","status":outage_status,"available_energy":available})
    );
    service.stop()?;
    drop(service);
    drop(audited);
    drop(provider);
    let restarted = make_provider(&storage_path, &secret)?;
    let snapshot = restarted.inference_billing_snapshot(&owner)?;
    assert_eq!(snapshot.available_energy, available);
    assert_eq!(snapshot.reserved_energy, 0);
    assert_eq!(snapshot.settled_energy, expected_charge);
    let restarted_service =
        InferenceService::new(config, restarted.model_registry(), restarted.clone());
    restarted_service.start()?;
    let replay_body = serde_json::to_vec(
        &json!({"model":model.model_name,"messages":[{"role":"user","content":"Cross restart replay must not run"}],"max_tokens":32}),
    )?;
    let nonce = last_nonce.ok_or("no successful request nonce")?;
    let expiry = now() + 120;
    let replay = client
        .post(&endpoint)
        .header("content-type", "application/json")
        .header("x-nuls-address", owner.to_string())
        .header("x-nuls-request-nonce", &nonce)
        .header("x-nuls-request-expiry", expiry.to_string())
        .header(
            "x-nuls-request-signature",
            signature(&keys, &replay_body, &model.model_name, &nonce, expiry),
        )
        .body(replay_body.clone())
        .send()?;
    assert_eq!(replay.status().as_u16(), 402);
    assert_eq!(restarted.inference_billing_snapshot(&owner)?, snapshot);
    restarted_service.stop()?;
    record!(
        json!({"event":"durable_restart_nonce_replay_rejected","status":402,"available_energy":snapshot.available_energy,"request_sha3_256":hex::encode(Sha3_256::digest(&replay_body))})
    );
    record!(
        json!({"event":"durable_provider_restart_verified","available_energy":snapshot.available_energy,"settled_energy":snapshot.settled_energy,"reserved_energy":snapshot.reserved_energy,
        "recorded_requests":snapshot.recorded_requests,"limitations":["Socket route outage is not an OS process kill","No chain replay or ledger debit is asserted by this gateway harness"]})
    );
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("real model acceptance failed: {error}");
        std::process::exit(1);
    }
}
