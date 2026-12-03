use std::fs;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nuls_block::{Block, BlockExtension};
use nuls_core::{Address, AddressType, ChainId, CryptoSuite, NulsHash, NA_PER_NULS};
use nuls_crypto::{Ed25519Engine, KeyPair, PqHighEngine};
use nuls_ledger::{Ledger, LEDGER_STATE_CF};
use nuls_network::secure_transport::{NoiseStaticKeypair, TransportIdentity};
use nuls_network::{
    GetStateChunkMessage, NodeRuntime, NodeRuntimeConfig, PeerAddr, PeerId, TransportType,
    DEFAULT_MAGIC_NUMBER, DEFAULT_PROTOCOL_VERSION, MAX_ADDR_RESPONSE,
};
use nuls_node::{
    select_execution_light_anchor_height, ExecutionLightPhase, LightSyncAnchor,
    LightSyncAnchorSource, NodeConfig, NodeService, NODE_BLOCK_BY_HEIGHT_CF,
};
use nuls_storage::{
    DeterministicStateCommitment, RustDiskEngine, StorageBackend, StorageConfig, StorageEngine,
};
use nuls_transaction::{Transaction, TxType};

static PROCESS_CLUSTER_TEST_LOCK: Mutex<()> = Mutex::new(());
const TEST_MAGIC_NUMBER: u32 = DEFAULT_MAGIC_NUMBER ^ 0x0000_0001;
// Node startup includes disk-store recovery and module initialization. A cold
// debug build can exceed the historical three-second listener probe without a
// network failure, so listener probes use this minimum only.
const NODE_LISTEN_STARTUP_TIMEOUT: Duration = Duration::from_secs(8);

fn process_cluster_test_lock() -> std::sync::MutexGuard<'static, ()> {
    PROCESS_CLUSTER_TEST_LOCK
        .lock()
        .unwrap_or_else(|err| err.into_inner())
}

fn reserve_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn unique_temp_dir() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("nuls-node-process-cluster-{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_node_config(
    path: &Path,
    port: u16,
    seeds: &[String],
    snap_serve: bool,
    snapshot_height: u64,
    storage_data_path: &Path,
) {
    write_node_config_with_advertised(
        path,
        port,
        seeds,
        snap_serve,
        snapshot_height,
        storage_data_path,
        "8.8.8.8",
    );
}

fn write_node_config_with_advertised(
    path: &Path,
    port: u16,
    seeds: &[String],
    snap_serve: bool,
    snapshot_height: u64,
    storage_data_path: &Path,
    advertised_ip: &str,
) {
    let genesis_commitment = "11".repeat(NulsHash::LENGTH);
    let seed_ips = if seeds.is_empty() {
        "[]".to_owned()
    } else {
        let joined = seeds
            .iter()
            .map(|seed| format!("\"{seed}\""))
            .collect::<Vec<_>>()
            .join(", ");
        format!("[{joined}]")
    };
    let content = format!(
        r#"[global]
chain_id = 1
genesis_commitment = "{genesis_commitment}"

[storage]
engine = "rust_disk"
data_path = "{storage_data_path}"

[sync]
mode = "snap"
snap_serve = {snap_serve}
snap_parallel_chunks = 8
snapshot_height = {snapshot_height}

[network]
port = {port}
magic_number = {magic}
max_in_count = 100
seed_ips = {seed_ips}
bind_ip = "127.0.0.1"
advertised_ip = "{advertised_ip}"
"#,
        magic = TEST_MAGIC_NUMBER,
        storage_data_path = storage_data_path.display()
    );
    fs::write(path, content).unwrap();
}

#[allow(clippy::too_many_arguments)]
fn write_node_config_with_health_and_advertised(
    path: &Path,
    port: u16,
    seeds: &[String],
    snap_serve: bool,
    snapshot_height: u64,
    storage_data_path: &Path,
    health_port: u16,
    advertised_ip: &str,
) {
    write_node_config_with_advertised(
        path,
        port,
        seeds,
        snap_serve,
        snapshot_height,
        storage_data_path,
        advertised_ip,
    );
    let mut content = fs::read_to_string(path).unwrap();
    content.push_str(&format!(
        r#"
[observability]
health_enabled = true
health_bind_ip = "127.0.0.1"
health_port = {health_port}
"#
    ));
    fs::write(path, content).unwrap();
}

fn write_node_config_with_health(
    path: &Path,
    port: u16,
    seeds: &[String],
    snap_serve: bool,
    snapshot_height: u64,
    storage_data_path: &Path,
    health_port: u16,
) {
    write_node_config(
        path,
        port,
        seeds,
        snap_serve,
        snapshot_height,
        storage_data_path,
    );
    let mut content = fs::read_to_string(path).unwrap();
    content.push_str(&format!(
        r#"
[observability]
health_enabled = true
health_bind_ip = "127.0.0.1"
health_port = {health_port}
"#
    ));
    fs::write(path, content).unwrap();
}

fn write_node_config_with_health_and_production(
    path: &Path,
    port: u16,
    health_port: u16,
    storage_data_path: &Path,
) {
    write_node_config_with_health_aipow_network(
        path,
        port,
        &[],
        health_port,
        storage_data_path,
        Some((25, 2)),
        port,
    );
}

fn write_node_config_with_health_poc_and_optional_production(
    path: &Path,
    port: u16,
    seeds: &[String],
    health_port: u16,
    storage_data_path: &Path,
    production: Option<(u64, u64)>,
) {
    write_node_config_with_health(path, port, seeds, true, 0, storage_data_path, health_port);
    let mut content = fs::read_to_string(path).unwrap();
    content.push_str(
        r#"
[consensus]
consensus_type = "poc"
packing_interval_secs = 1
coinbase_unlock_height = 1000
initial_member_count = 1
"#,
    );
    if let Some((interval_millis, max_empty_blocks)) = production {
        content.push_str(&format!(
            r#"
[production]
enabled = true
interval_millis = {interval_millis}
max_empty_blocks = {max_empty_blocks}
testnet_allow_unapproved_work_algorithm = true
testnet_allow_experimental_ai_service = true
testnet_allow_experimental_p2p_transport = true
"#,
        ));
        content.push_str(&prepare_test_proposer_signer(path, port));
    }
    fs::write(path, content).unwrap();
}

fn write_node_config_with_health_aipow_and_optional_production(
    path: &Path,
    port: u16,
    seeds: &[String],
    health_port: u16,
    storage_data_path: &Path,
    production: Option<(u64, u64)>,
    include_local_genesis_miner: bool,
) {
    let genesis_miners = if include_local_genesis_miner {
        vec![(port, 1_000_000)]
    } else {
        Vec::new()
    };
    write_node_config_with_health_aipow_genesis_set_and_optional_production(
        path,
        port,
        seeds,
        health_port,
        storage_data_path,
        production,
        &genesis_miners,
        1,
        1,
    );
}

#[allow(clippy::too_many_arguments)]
fn write_node_config_with_health_aipow_genesis_set_and_optional_production(
    path: &Path,
    port: u16,
    seeds: &[String],
    health_port: u16,
    storage_data_path: &Path,
    production: Option<(u64, u64)>,
    genesis_miners: &[(u16, u64)],
    min_viable_miners: u16,
    safe_halt_miners: u16,
) {
    write_node_config_with_health(
        path,
        port,
        seeds,
        production.is_none(),
        0,
        storage_data_path,
        health_port,
    );
    let mut content = fs::read_to_string(path).unwrap();
    content.push_str(&format!(
        r#"
[consensus]
consensus_type = "aipow"
packing_interval_secs = 1
coinbase_unlock_height = 1000
initial_member_count = 1

[consensus.aipow]
min_viable_miners = {min_viable_miners}
safe_halt_miners = {safe_halt_miners}
ai_service_required = true
require_canonical_challenge = true
require_work_proof = true
work_difficulty_bits = 20
work_score_per_proof = 1
work_retarget_enabled = true
work_target_proofs_per_epoch = 10000
work_min_difficulty_bits = 20
work_max_difficulty_bits = 248
work_max_difficulty_step = 2
vrf_mode = "rfc9381-ed25519-ell2"
"#,
    ));
    for (index, (packing_port, compute_score)) in genesis_miners.iter().enumerate() {
        let miner_seed = format!("process-aipow-miner-{index}");
        let reward_seed = format!("process-aipow-reward-{index}");
        content.push_str(&format!(
            r#"
[[consensus.aipow.genesis_miners]]
miner_address = "{miner_address}"
packing_address = "{packing_address}"
reward_address = "{reward_address}"
deposit = "5_000_000_000_000_000"
compute_score = {compute_score}
gpu_model = "process-test-aipow-miner"
gpu_count = 1
vram_gb = 80
declared_tflops_fp16_x100 = 100_000
declared_tflops_fp32_x100 = 50_000
rpc_endpoint = "http://127.0.0.1:18090"
vrf_public_key = "{vrf_public_key}"
"#,
            miner_address = test_address_hex(miner_seed.as_bytes()),
            packing_address = if production.is_some() {
                test_proposer_packing_address_hex(*packing_port)
            } else {
                local_packing_address_hex(*packing_port)
            },
            reward_address = test_address_hex(reward_seed.as_bytes()),
            vrf_public_key = hex_lower(&[index as u8; 32].map(|byte| byte.wrapping_add(160))),
        ));
    }
    if let Some((interval_millis, max_empty_blocks)) = production {
        content.push_str(&format!(
            r#"
[production]
enabled = true
interval_millis = {interval_millis}
max_empty_blocks = {max_empty_blocks}
testnet_allow_unapproved_work_algorithm = true
testnet_allow_experimental_ai_service = true
testnet_allow_experimental_p2p_transport = true
"#,
        ));
        content.push_str(&prepare_test_proposer_signer(path, port));
    }
    fs::write(path, content).unwrap();
}

#[allow(clippy::too_many_arguments)]
fn write_node_config_with_health_aipow_network(
    path: &Path,
    port: u16,
    seeds: &[String],
    health_port: u16,
    storage_data_path: &Path,
    production: Option<(u64, u64)>,
    producer_port: u16,
) {
    write_node_config_with_health_aipow_genesis_set_and_optional_production(
        path,
        port,
        seeds,
        health_port,
        storage_data_path,
        production,
        &[(producer_port, 1_000_000)],
        1,
        1,
    );
}

fn test_address_hex(seed: &[u8]) -> String {
    hex_lower(test_address(seed).as_bytes())
}

fn test_address(seed: &[u8]) -> Address {
    let chain_id = ChainId::new(1).unwrap();
    Address::from_public_key(chain_id, AddressType::External, CryptoSuite::Ed25519, seed)
}

fn local_packing_address_hex(port: u16) -> String {
    let seed = format!("nuls-mars:local-packer:{}:{}:{}", 1, "127.0.0.1", port);
    test_address_hex(seed.as_bytes())
}

fn test_proposer_seed(port: u16) -> [u8; 32] {
    let digest = NulsHash::digest(format!("nuls-mars:process-test-proposer:{port}"));
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&digest.as_bytes()[..32]);
    seed
}

fn test_proposer_packing_address_hex(port: u16) -> String {
    let keypair = KeyPair::from_pq_high_seed(test_proposer_seed(port));
    hex_lower(keypair.address(ChainId::new(1).unwrap()).as_bytes())
}

fn test_proposer_signer_paths(_config_path: &Path, port: u16) -> (PathBuf, PathBuf, PathBuf) {
    let signer_dir = PathBuf::from(format!("/tmp/nmps-{}-{port}", std::process::id()));
    (
        signer_dir.join("p.sock"),
        signer_dir.join("k.seed"),
        signer_dir.join("journal"),
    )
}

fn prepare_test_proposer_signer(config_path: &Path, port: u16) -> String {
    let (socket_path, seed_path, journal_dir) = test_proposer_signer_paths(config_path, port);
    let signer_dir = socket_path.parent().unwrap();
    let _ = fs::remove_dir_all(signer_dir);
    fs::create_dir_all(signer_dir).unwrap();
    fs::set_permissions(signer_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let mut signer_seed = vec![CryptoSuite::PqHigh.id()];
    signer_seed.extend_from_slice(&test_proposer_seed(port));
    fs::write(&seed_path, signer_seed).unwrap();
    fs::set_permissions(&seed_path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::create_dir_all(&journal_dir).unwrap();
    fs::set_permissions(&journal_dir, fs::Permissions::from_mode(0o700)).unwrap();
    format!(
        r#"
[production.proposer_signer]
socket_path = "{}"
expected_packing_address = "{}"
connect_timeout_ms = 3000
request_timeout_ms = 3000
"#,
        socket_path.display(),
        test_proposer_packing_address_hex(port),
    )
}

fn append_network_confirmation_policy(
    path: &Path,
    required_matching_peers: usize,
    min_peer_score: i32,
    confirmation_depth: u64,
) {
    let mut content = fs::read_to_string(path).unwrap();
    content.push_str(&format!(
        r#"
[network_confirmation]
required_matching_peers = {required_matching_peers}
min_peer_score = {min_peer_score}
confirmation_depth = {confirmation_depth}
"#
    ));
    fs::write(path, content).unwrap();
}

struct ManagedNodeProcess {
    node: Child,
    signer: Option<Child>,
    signer_dir: Option<PathBuf>,
}

impl ManagedNodeProcess {
    fn id(&self) -> u32 {
        self.node.id()
    }

    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.node.try_wait()
    }

    fn kill(&mut self) -> io::Result<()> {
        let node_result = self.node.kill();
        if let Some(signer) = self.signer.as_mut() {
            let _ = signer.kill();
        }
        node_result
    }

    fn wait(&mut self) -> io::Result<ExitStatus> {
        let status = self.node.wait()?;
        if let Some(signer) = self.signer.as_mut() {
            let _ = signer.wait();
        }
        if let Some(signer_dir) = self.signer_dir.take() {
            let _ = fs::remove_dir_all(signer_dir);
        }
        Ok(status)
    }

    fn kill_and_wait(&mut self) {
        let _ = self.kill();
        let _ = self.wait();
    }
}

fn spawn_node_process(config_path: &Path) -> ManagedNodeProcess {
    let config = NodeConfig::from_toml_file(config_path).unwrap();
    let signer = config
        .production
        .proposer_signer
        .as_ref()
        .map(|signer_config| {
            let signer_bin = std::env::var("CARGO_BIN_EXE_nuls-proposer-signer")
                .expect("CARGO_BIN_EXE_nuls-proposer-signer is set");
            let (socket_path, seed_path, journal_dir) =
                test_proposer_signer_paths(config_path, config.network.port);
            assert_eq!(Path::new(&signer_config.socket_path), socket_path);
            let mut signer = Command::new(signer_bin)
                .arg("--socket")
                .arg(&socket_path)
                .arg("--seed-file")
                .arg(&seed_path)
                .arg("--journal-dir")
                .arg(&journal_dir)
                .arg("--chain-id")
                .arg(config.global.chain_id.to_string())
                .arg("--genesis")
                .arg(&config.global.genesis_commitment)
                .stdout(Stdio::null())
                .stderr(Stdio::inherit())
                .spawn()
                .unwrap();
            let deadline = Instant::now() + NODE_LISTEN_STARTUP_TIMEOUT;
            while !socket_path.exists() && Instant::now() < deadline {
                if let Some(status) = signer.try_wait().unwrap() {
                    panic!("proposer signer exited before creating socket: {status}");
                }
                thread::sleep(Duration::from_millis(10));
            }
            assert!(
                socket_path.exists(),
                "proposer signer socket was not created"
            );
            let signer_dir = socket_path.parent().unwrap().to_path_buf();
            (signer, signer_dir)
        });
    let (signer, signer_dir) = match signer {
        Some((signer, signer_dir)) => (Some(signer), Some(signer_dir)),
        None => (None, None),
    };

    let bin = std::env::var("CARGO_BIN_EXE_nuls-node").expect("CARGO_BIN_EXE_nuls-node is set");
    let node = Command::new(bin)
        .arg("--config")
        .arg(config_path)
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    ManagedNodeProcess {
        node,
        signer,
        signer_dir,
    }
}

fn run_node_health_check(config_path: &Path) -> std::process::Output {
    let bin = std::env::var("CARGO_BIN_EXE_nuls-node").expect("CARGO_BIN_EXE_nuls-node is set");
    Command::new(bin)
        .arg("--config")
        .arg(config_path)
        .arg("--health-check")
        .output()
        .unwrap()
}

fn seed_ledger_state(path: &Path, entries: &[(&[u8], &[u8])]) {
    let engine = RustDiskEngine::open(
        path,
        &StorageConfig {
            backend: StorageBackend::RustDisk,
        },
    )
    .unwrap();
    for (key, value) in entries {
        engine.put(LEDGER_STATE_CF, key, value).unwrap();
    }
}

fn seed_funded_transfer_accounts(path: &Path, alice: &KeyPair, bob: &KeyPair) {
    let chain_id = ChainId::new(1).unwrap();
    let engine = Arc::new(
        RustDiskEngine::open(
            path,
            &StorageConfig {
                backend: StorageBackend::RustDisk,
            },
        )
        .unwrap(),
    );
    let ledger = Ledger::new(
        engine,
        Arc::new(Mutex::new(DeterministicStateCommitment::new())),
    );
    ledger.create_account(alice.address(chain_id)).unwrap();
    ledger.create_account(bob.address(chain_id)).unwrap();
    ledger
        .credit(alice.address(chain_id), 5 * NA_PER_NULS)
        .unwrap();
}

fn wait_for_port_listening(port: u16, timeout: Duration) -> bool {
    let timeout = timeout.max(NODE_LISTEN_STARTUP_TIMEOUT);
    let start = Instant::now();
    while start.elapsed() < timeout {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return true;
        }
        thread::sleep(Duration::from_millis(30));
    }
    false
}

fn http_request(port: u16, method: &str, path: &str) -> String {
    http_request_with_body(port, method, path, "")
}

fn http_request_with_body(port: u16, method: &str, path: &str, body: &str) -> String {
    let start = Instant::now();
    let mut last_error = None;
    while start.elapsed() < Duration::from_secs(2) {
        match try_http_request_with_body(port, method, path, body) {
            Ok(response) => return response,
            Err(err) => last_error = Some(err),
        }
        thread::sleep(Duration::from_millis(30));
    }
    panic!(
        "HTTP request {method} {path} to 127.0.0.1:{port} failed: {}",
        last_error
            .map(|err| err.to_string())
            .unwrap_or_else(|| "timeout".to_owned())
    );
}

fn try_http_request(port: u16, method: &str, path: &str) -> io::Result<String> {
    try_http_request_with_body(port, method, path, "")
}

fn try_http_request_with_body(
    port: u16,
    method: &str,
    path: &str,
    body: &str,
) -> io::Result<String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes())?;
    let mut response = String::new();
    stream.read_to_string(&mut response)?;
    Ok(response)
}

fn key(seed: u8) -> KeyPair {
    KeyPair::from_ed25519_seed([seed; 32])
}

fn key_pq(seed: u8) -> KeyPair {
    KeyPair::from_pq_high_seed([seed; 32])
}

fn signed_transfer_hex(seed: u8) -> (String, String) {
    let (transaction, _, _) = signed_transfer(seed);
    (
        hex_lower(&transaction.to_bytes()),
        hex_lower(transaction.hash().as_bytes()),
    )
}

fn signed_transfer_hex_with_suite(seed: u8, suite: CryptoSuite) -> (String, String) {
    let (transaction, _, _) = signed_transfer_with_suite(seed, suite);
    (
        hex_lower(&transaction.to_bytes()),
        hex_lower(transaction.hash().as_bytes()),
    )
}

fn signed_transfer(seed: u8) -> (Transaction, KeyPair, KeyPair) {
    signed_transfer_with_suite(seed, CryptoSuite::Ed25519)
}

fn signed_transfer_with_suite(seed: u8, suite: CryptoSuite) -> (Transaction, KeyPair, KeyPair) {
    let (alice, bob) = match suite {
        CryptoSuite::PqHigh => (key_pq(seed), key_pq(seed.saturating_add(1))),
        CryptoSuite::Ed25519 | _ => (key(seed), key(seed.saturating_add(1))),
    };
    let chain_id = ChainId::new(1).unwrap();
    let mut transaction = Transaction::transfer(
        chain_id,
        alice.address(chain_id),
        bob.address(chain_id),
        NA_PER_NULS,
        0,
        42,
    );
    match suite {
        CryptoSuite::PqHigh => {
            transaction.sign(&PqHighEngine, &alice).unwrap();
        }
        CryptoSuite::Ed25519 | _ => {
            transaction.sign(&Ed25519Engine, &alice).unwrap();
        }
    }
    (transaction, alice, bob)
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn http_best_height(port: u16) -> Option<u64> {
    let response = try_http_request(port, "GET", "/v1/health").ok()?;
    response.lines().find_map(|line| {
        line.strip_prefix("best_height=")
            .and_then(|value| value.parse::<u64>().ok())
    })
}

fn http_pending_transaction_count(port: u16) -> Option<usize> {
    let response = try_http_request(port, "GET", "/v1/health").ok()?;
    response.lines().find_map(|line| {
        line.strip_prefix("pending_transaction_count=")
            .and_then(|value| value.parse::<usize>().ok())
    })
}

fn http_peer_count(port: u16) -> Option<usize> {
    let response = try_http_request(port, "GET", "/v1/health").ok()?;
    response.lines().find_map(|line| {
        line.strip_prefix("peer_count=")
            .and_then(|value| value.parse::<usize>().ok())
    })
}

fn http_health_u64(port: u16, field: &str) -> Option<u64> {
    let response = try_http_request(port, "GET", "/v1/health").ok()?;
    let prefix = format!("{field}=");
    response.lines().find_map(|line| {
        line.strip_prefix(&prefix)
            .and_then(|value| value.parse::<u64>().ok())
    })
}

fn wait_for_http_best_height(port: u16, minimum: u64, timeout: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if http_best_height(port).is_some_and(|height| height >= minimum) {
            return true;
        }
        thread::sleep(Duration::from_millis(50));
    }
    false
}

fn wait_for_http_health_u64(port: u16, field: &str, minimum: u64, timeout: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if http_health_u64(port, field).is_some_and(|value| value >= minimum) {
            return true;
        }
        thread::sleep(Duration::from_millis(50));
    }
    false
}

fn wait_for_http_pending_transaction_count(port: u16, minimum: usize, timeout: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if http_pending_transaction_count(port).is_some_and(|count| count >= minimum) {
            return true;
        }
        thread::sleep(Duration::from_millis(50));
    }
    false
}

fn wait_for_http_peer_count(port: u16, minimum: usize, timeout: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if http_peer_count(port).is_some_and(|count| count >= minimum) {
            return true;
        }
        thread::sleep(Duration::from_millis(50));
    }
    false
}

fn stored_blocks_contain_tx(path: &Path, tx_hash_hex: &str, max_height: u64) -> bool {
    let engine = RustDiskEngine::open(
        path,
        &StorageConfig {
            backend: StorageBackend::RustDisk,
        },
    )
    .unwrap();
    for height in 1..=max_height {
        let Some(bytes) = engine
            .get(NODE_BLOCK_BY_HEIGHT_CF, &height.to_be_bytes())
            .unwrap()
        else {
            continue;
        };
        let block = Block::from_bytes(&bytes).unwrap();
        if block
            .transactions
            .iter()
            .any(|tx| hex_lower(tx.hash().as_bytes()) == tx_hash_hex)
        {
            return true;
        }
    }
    false
}

fn stored_block_by_height(path: &Path, height: u64) -> Option<Block> {
    let engine = RustDiskEngine::open(
        path,
        &StorageConfig {
            backend: StorageBackend::RustDisk,
        },
    )
    .unwrap();
    engine
        .get(NODE_BLOCK_BY_HEIGHT_CF, &height.to_be_bytes())
        .unwrap()
        .map(|bytes| Block::from_bytes(&bytes).unwrap())
}

fn runtime_probe() -> NodeRuntime {
    let identity = Arc::new(
        TransportIdentity::new(
            KeyPair::from_pq_high_seed([77u8; 32]),
            NoiseStaticKeypair::from_private_key([78u8; 32]),
        )
        .unwrap(),
    );
    NodeRuntime::start_with_transport_identity(
        NodeRuntimeConfig {
            magic_number: TEST_MAGIC_NUMBER,
            chain_id: 1,
            genesis_hash: NulsHash::from_bytes([0x11; NulsHash::LENGTH]),
            node_id: identity.peer_id(),
            protocol_version: DEFAULT_PROTOCOL_VERSION,
            best_height: 0,
            best_hash: NulsHash::default(),
            advertised_addr: PeerAddr::new(TransportType::Tcp, "9.9.9.9", 29999).unwrap(),
            supports_consensus: false,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            max_addresses_per_source: MAX_ADDR_RESPONSE,
            snap_sync_provider: None,
            block_message_handler: None,
            transaction_message_handler: None,
            evidence_message_handler: None,
        },
        identity,
    )
    .unwrap()
}

fn shutdown_children(children: &mut [ManagedNodeProcess]) {
    for child in children {
        child.kill_and_wait();
    }
}

fn wait_for_child_exit(child: &mut ManagedNodeProcess, timeout: Duration) -> Option<ExitStatus> {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if let Some(status) = child.try_wait().unwrap() {
            return Some(status);
        }
        thread::sleep(Duration::from_millis(30));
    }
    None
}

struct ChildGuard {
    children: Vec<ManagedNodeProcess>,
}

impl ChildGuard {
    fn new(children: Vec<ManagedNodeProcess>) -> Self {
        Self { children }
    }

    fn children_mut(&mut self) -> &mut [ManagedNodeProcess] {
        &mut self.children
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        shutdown_children(&mut self.children);
    }
}

#[test]
fn node_binary_accepts_loopback_shutdown_request_and_exits() {
    let _test_lock = process_cluster_test_lock();
    let dir = unique_temp_dir();
    let port = reserve_port();
    let health_port = reserve_port();
    let cfg = dir.join("node-http-shutdown.toml");
    let db_path = dir.join("node-http-shutdown.db");

    write_node_config_with_health(&cfg, port, &[], true, 79, &db_path, health_port);

    let child = spawn_node_process(&cfg);
    let mut guard = ChildGuard::new(vec![child]);
    assert!(wait_for_port_listening(port, Duration::from_secs(3)));
    assert!(wait_for_port_listening(health_port, Duration::from_secs(3)));

    let wrong_method = http_request(health_port, "GET", "/v1/node:shutdown");
    assert!(
        wrong_method.starts_with("HTTP/1.1 405 Method Not Allowed"),
        "{wrong_method}"
    );
    assert!(wrong_method.contains("Allow: POST"));

    let response = http_request(health_port, "POST", "/v1/node:shutdown");
    assert!(response.starts_with("HTTP/1.1 202 Accepted"), "{response}");
    assert!(response.contains("shutdown.accepted=true"));

    let status = wait_for_child_exit(&mut guard.children_mut()[0], Duration::from_secs(3)).unwrap();
    assert!(status.success(), "node exited with {status}");
    assert!(
        TcpStream::connect(("127.0.0.1", port)).is_err(),
        "p2p listener should be closed after graceful shutdown"
    );
    assert!(
        TcpStream::connect(("127.0.0.1", health_port)).is_err(),
        "health listener should be closed after graceful shutdown"
    );
}

#[cfg(unix)]
#[test]
fn node_binary_accepts_sigterm_and_exits_gracefully() {
    let _test_lock = process_cluster_test_lock();
    let dir = unique_temp_dir();
    let port = reserve_port();
    let health_port = reserve_port();
    let config = dir.join("sigterm-node.toml");
    let database = dir.join("sigterm-node.db");
    write_node_config_with_health_poc_and_optional_production(
        &config,
        port,
        &[],
        health_port,
        &database,
        None,
    );

    let mut guard = ChildGuard::new(vec![spawn_node_process(&config)]);
    assert!(wait_for_port_listening(port, NODE_LISTEN_STARTUP_TIMEOUT));
    assert!(wait_for_port_listening(
        health_port,
        NODE_LISTEN_STARTUP_TIMEOUT
    ));

    let child = &mut guard.children_mut()[0];
    let child_id = child.id().to_string();
    let status = Command::new("kill")
        .args(["-TERM", child_id.as_str()])
        .status()
        .unwrap();
    assert!(status.success());
    let exit_status = wait_for_child_exit(child, Duration::from_secs(8)).unwrap();
    assert!(exit_status.success(), "node exited with {exit_status}");
}

#[test]
fn node_binary_accepts_signed_transaction_submit_http_endpoint() {
    let _test_lock = process_cluster_test_lock();
    let dir = unique_temp_dir();
    let port = reserve_port();
    let health_port = reserve_port();
    let cfg = dir.join("node-http-transaction-submit.toml");
    let db_path = dir.join("node-http-transaction-submit.db");

    write_node_config_with_health(&cfg, port, &[], false, 0, &db_path, health_port);

    let child = spawn_node_process(&cfg);
    let mut guard = ChildGuard::new(vec![child]);
    assert!(wait_for_port_listening(port, Duration::from_secs(3)));
    assert!(wait_for_port_listening(health_port, Duration::from_secs(3)));

    let wrong_method = http_request(health_port, "GET", "/v1/transactions");
    assert!(
        wrong_method.starts_with("HTTP/1.1 405 Method Not Allowed"),
        "{wrong_method}"
    );
    assert!(wrong_method.contains("Allow: POST"));

    let (tx_hex, tx_hash_hex) = signed_transfer_hex(91);
    let response = http_request_with_body(
        health_port,
        "POST",
        "/v1/transactions",
        &format!("tx_hex={tx_hex}\n"),
    );
    assert!(response.starts_with("HTTP/1.1 202 Accepted"), "{response}");
    assert!(response.contains("tx.accepted=true"));
    assert!(response.contains(&format!("tx_hash={tx_hash_hex}")));
    assert!(response.contains("pending_count=1"));

    let duplicate = http_request_with_body(
        health_port,
        "POST",
        "/v1/transactions",
        &format!("tx_hex={tx_hex}\n"),
    );
    assert!(
        duplicate.starts_with("HTTP/1.1 409 Conflict"),
        "{duplicate}"
    );
    assert!(duplicate.contains("error.code=duplicate_transaction"));

    let invalid_hex = http_request_with_body(health_port, "POST", "/v1/transactions", "zz");
    assert!(
        invalid_hex.starts_with("HTTP/1.1 400 Bad Request"),
        "{invalid_hex}"
    );
    assert!(invalid_hex.contains("error.code=invalid_tx_hex"));

    let shutdown = http_request(health_port, "POST", "/v1/node:shutdown");
    assert!(shutdown.starts_with("HTTP/1.1 202 Accepted"), "{shutdown}");
    let status = wait_for_child_exit(&mut guard.children_mut()[0], Duration::from_secs(3)).unwrap();
    assert!(status.success(), "node exited with {status}");
}

#[test]
fn node_binary_packs_http_submitted_transaction_into_produced_block() {
    let _test_lock = process_cluster_test_lock();
    let dir = unique_temp_dir();
    let port = reserve_port();
    let health_port = reserve_port();
    let cfg = dir.join("node-http-transaction-pack.toml");
    let db_path = dir.join("node-http-transaction-pack.db");
    let (transaction, alice, bob) = signed_transfer_with_suite(101, CryptoSuite::PqHigh);
    let tx_hex = hex_lower(&transaction.to_bytes());
    let tx_hash_hex = hex_lower(transaction.hash().as_bytes());
    seed_funded_transfer_accounts(&db_path, &alice, &bob);

    write_node_config_with_health_aipow_network(
        &cfg,
        port,
        &[],
        health_port,
        &db_path,
        Some((150, 0)),
        port,
    );

    let child = spawn_node_process(&cfg);
    let mut guard = ChildGuard::new(vec![child]);
    assert!(wait_for_port_listening(port, Duration::from_secs(3)));
    assert!(wait_for_port_listening(health_port, Duration::from_secs(3)));
    let before_submit_height = http_best_height(health_port).unwrap_or(0);

    let response = http_request_with_body(
        health_port,
        "POST",
        "/v1/transactions",
        &format!("tx_hex={tx_hex}\n"),
    );
    assert!(response.starts_with("HTTP/1.1 202 Accepted"), "{response}");
    assert!(response.contains(&format!("tx_hash={tx_hash_hex}")));
    assert!(wait_for_http_best_height(
        health_port,
        before_submit_height.saturating_add(2),
        Duration::from_secs(4)
    ));

    let shutdown = http_request(health_port, "POST", "/v1/node:shutdown");
    assert!(shutdown.starts_with("HTTP/1.1 202 Accepted"), "{shutdown}");
    let status = wait_for_child_exit(&mut guard.children_mut()[0], Duration::from_secs(3)).unwrap();
    assert!(status.success(), "node exited with {status}");
    assert!(
        stored_blocks_contain_tx(
            &db_path,
            &tx_hash_hex,
            before_submit_height.saturating_add(8)
        ),
        "submitted transaction {tx_hash_hex} was not found in stored produced blocks"
    );
}

#[test]
fn node_binary_gossips_http_submitted_transaction_to_seed_node() {
    let _test_lock = process_cluster_test_lock();
    let dir = unique_temp_dir();
    let seed_port = reserve_port();
    let client_port = reserve_port();
    let seed_health_port = reserve_port();
    let client_health_port = reserve_port();
    let seed_cfg = dir.join("seed-tx-gossip.toml");
    let client_cfg = dir.join("client-tx-gossip.toml");
    let seed_db = dir.join("seed-tx-gossip.db");
    let client_db = dir.join("client-tx-gossip.db");

    write_node_config_with_health(
        &seed_cfg,
        seed_port,
        &[],
        false,
        0,
        &seed_db,
        seed_health_port,
    );
    write_node_config_with_health(
        &client_cfg,
        client_port,
        &[format!("127.0.0.1:{seed_port}")],
        false,
        0,
        &client_db,
        client_health_port,
    );

    let mut guard = ChildGuard::new(vec![spawn_node_process(&seed_cfg)]);
    assert!(wait_for_port_listening(seed_port, Duration::from_secs(3)));
    assert!(wait_for_port_listening(
        seed_health_port,
        Duration::from_secs(3)
    ));
    guard.children.push(spawn_node_process(&client_cfg));
    assert!(wait_for_port_listening(client_port, Duration::from_secs(3)));
    assert!(wait_for_port_listening(
        client_health_port,
        Duration::from_secs(3)
    ));

    let (tx_hex, tx_hash_hex) = signed_transfer_hex(121);
    let response = http_request_with_body(
        client_health_port,
        "POST",
        "/v1/transactions",
        &format!("tx_hex={tx_hex}\n"),
    );
    assert!(response.starts_with("HTTP/1.1 202 Accepted"), "{response}");
    assert!(response.contains(&format!("tx_hash={tx_hash_hex}")));
    assert!(
        wait_for_http_pending_transaction_count(seed_health_port, 1, Duration::from_secs(4)),
        "seed node did not receive gossiped transaction {tx_hash_hex}"
    );

    let seed_shutdown = http_request(seed_health_port, "POST", "/v1/node:shutdown");
    assert!(
        seed_shutdown.starts_with("HTTP/1.1 202 Accepted"),
        "{seed_shutdown}"
    );
    let client_shutdown = http_request(client_health_port, "POST", "/v1/node:shutdown");
    assert!(
        client_shutdown.starts_with("HTTP/1.1 202 Accepted"),
        "{client_shutdown}"
    );
    for child in guard.children_mut() {
        let status = wait_for_child_exit(child, Duration::from_secs(3)).unwrap();
        assert!(status.success(), "node exited with {status}");
    }
}

#[test]
fn node_binary_relays_inbound_transaction_to_its_seed_node_once() {
    let _test_lock = process_cluster_test_lock();
    let dir = unique_temp_dir();
    let sink_port = reserve_port();
    let relay_port = reserve_port();
    let client_port = reserve_port();
    let sink_health_port = reserve_port();
    let relay_health_port = reserve_port();
    let client_health_port = reserve_port();
    let sink_cfg = dir.join("sink-tx-relay.toml");
    let relay_cfg = dir.join("relay-tx-relay.toml");
    let client_cfg = dir.join("client-tx-relay.toml");
    let sink_db = dir.join("sink-tx-relay.db");
    let relay_db = dir.join("relay-tx-relay.db");
    let client_db = dir.join("client-tx-relay.db");

    write_node_config_with_health(
        &sink_cfg,
        sink_port,
        &[],
        false,
        0,
        &sink_db,
        sink_health_port,
    );
    write_node_config_with_health(
        &relay_cfg,
        relay_port,
        &[format!("127.0.0.1:{sink_port}")],
        false,
        0,
        &relay_db,
        relay_health_port,
    );
    write_node_config_with_health(
        &client_cfg,
        client_port,
        &[format!("127.0.0.1:{relay_port}")],
        false,
        0,
        &client_db,
        client_health_port,
    );

    let mut guard = ChildGuard::new(vec![spawn_node_process(&sink_cfg)]);
    assert!(wait_for_port_listening(sink_port, Duration::from_secs(3)));
    assert!(wait_for_port_listening(
        sink_health_port,
        Duration::from_secs(3)
    ));
    guard.children.push(spawn_node_process(&relay_cfg));
    assert!(wait_for_port_listening(relay_port, Duration::from_secs(3)));
    assert!(wait_for_port_listening(
        relay_health_port,
        Duration::from_secs(3)
    ));
    guard.children.push(spawn_node_process(&client_cfg));
    assert!(wait_for_port_listening(client_port, Duration::from_secs(3)));
    assert!(wait_for_port_listening(
        client_health_port,
        Duration::from_secs(3)
    ));

    let (tx_hex, tx_hash_hex) = signed_transfer_hex(122);
    let response = http_request_with_body(
        client_health_port,
        "POST",
        "/v1/transactions",
        &format!("tx_hex={tx_hex}\n"),
    );
    assert!(response.starts_with("HTTP/1.1 202 Accepted"), "{response}");
    assert!(response.contains(&format!("tx_hash={tx_hash_hex}")));
    assert!(wait_for_http_pending_transaction_count(
        relay_health_port,
        1,
        Duration::from_secs(4)
    ));
    assert!(
        wait_for_http_pending_transaction_count(sink_health_port, 1, Duration::from_secs(4)),
        "sink node did not receive relayed transaction {tx_hash_hex}"
    );

    for health_port in [sink_health_port, relay_health_port, client_health_port] {
        let shutdown = http_request(health_port, "POST", "/v1/node:shutdown");
        assert!(shutdown.starts_with("HTTP/1.1 202 Accepted"), "{shutdown}");
    }
    for child in guard.children_mut() {
        let status = wait_for_child_exit(child, Duration::from_secs(3)).unwrap();
        assert!(status.success(), "node exited with {status}");
    }
}

#[test]
fn node_binary_relays_transaction_to_seed_discovered_peer() {
    let _test_lock = process_cluster_test_lock();
    let dir = unique_temp_dir();
    let seed_port = reserve_port();
    let discovered_port = reserve_port();
    let client_port = reserve_port();
    let seed_health_port = reserve_port();
    let discovered_health_port = reserve_port();
    let client_health_port = reserve_port();
    let seed_cfg = dir.join("seed-peer-discovery.toml");
    let discovered_cfg = dir.join("discovered-peer.toml");
    let client_cfg = dir.join("client-peer-discovery.toml");
    let seed_db = dir.join("seed-peer-discovery.db");
    let discovered_db = dir.join("discovered-peer.db");
    let client_db = dir.join("client-peer-discovery.db");

    write_node_config_with_health_and_advertised(
        &seed_cfg,
        seed_port,
        &[],
        false,
        0,
        &seed_db,
        seed_health_port,
        "127.0.0.1",
    );
    write_node_config_with_health_and_advertised(
        &discovered_cfg,
        discovered_port,
        &[format!("127.0.0.1:{seed_port}")],
        false,
        0,
        &discovered_db,
        discovered_health_port,
        "127.0.0.1",
    );
    write_node_config_with_health_and_advertised(
        &client_cfg,
        client_port,
        &[format!("127.0.0.1:{seed_port}")],
        false,
        0,
        &client_db,
        client_health_port,
        "127.0.0.1",
    );

    let mut guard = ChildGuard::new(vec![spawn_node_process(&seed_cfg)]);
    assert!(wait_for_port_listening(seed_port, Duration::from_secs(3)));
    assert!(wait_for_port_listening(
        seed_health_port,
        Duration::from_secs(3)
    ));
    guard.children.push(spawn_node_process(&client_cfg));
    assert!(wait_for_port_listening(client_port, Duration::from_secs(3)));
    assert!(wait_for_port_listening(
        client_health_port,
        Duration::from_secs(3)
    ));
    assert!(
        wait_for_http_peer_count(client_health_port, 1, Duration::from_secs(4)),
        "client did not connect to the seed before peer discovery"
    );

    guard.children.push(spawn_node_process(&discovered_cfg));
    assert!(wait_for_port_listening(
        discovered_port,
        Duration::from_secs(3)
    ));
    assert!(wait_for_port_listening(
        discovered_health_port,
        Duration::from_secs(3)
    ));
    if !wait_for_http_peer_count(client_health_port, 2, Duration::from_secs(6)) {
        let seed_health = http_request(seed_health_port, "GET", "/v1/health");
        let client_health = http_request(client_health_port, "GET", "/v1/health");
        let discovered_health = http_request(discovered_health_port, "GET", "/v1/health");
        panic!(
            "client did not connect to the seed-announced peer after startup\nseed:\n{seed_health}\nclient:\n{client_health}\ndiscovered:\n{discovered_health}"
        );
    }
    assert!(
        wait_for_http_health_u64(
            client_health_port,
            "peer_discovery_connect_success_count",
            1,
            Duration::from_secs(6),
        ),
        "client did not make an outbound peer-discovery connection"
    );

    let (tx_hex, tx_hash_hex) = signed_transfer_hex(123);
    let response = http_request_with_body(
        client_health_port,
        "POST",
        "/v1/transactions",
        &format!("tx_hex={tx_hex}\n"),
    );
    assert!(response.starts_with("HTTP/1.1 202 Accepted"), "{response}");
    assert!(response.contains(&format!("tx_hash={tx_hash_hex}")));
    if !wait_for_http_pending_transaction_count(discovered_health_port, 1, Duration::from_secs(20))
    {
        let client_health = http_request(client_health_port, "GET", "/v1/health");
        let discovered_health = http_request(discovered_health_port, "GET", "/v1/health");
        panic!(
            "seed-discovered peer did not receive runtime-peer relay for {tx_hash_hex}\nclient health:\n{client_health}\ndiscovered health:\n{discovered_health}"
        );
    }

    for health_port in [seed_health_port, discovered_health_port, client_health_port] {
        let shutdown = http_request(health_port, "POST", "/v1/node:shutdown");
        assert!(shutdown.starts_with("HTTP/1.1 202 Accepted"), "{shutdown}");
    }
    for child in guard.children_mut() {
        let status = wait_for_child_exit(child, Duration::from_secs(3)).unwrap();
        assert!(status.success(), "node exited with {status}");
    }
}

#[test]
fn node_binary_produces_local_empty_blocks_when_enabled() {
    let _test_lock = process_cluster_test_lock();
    let dir = unique_temp_dir();
    let port = reserve_port();
    let health_port = reserve_port();
    let cfg = dir.join("node-empty-block-production.toml");
    let db_path = dir.join("node-empty-block-production.db");

    write_node_config_with_health_and_production(&cfg, port, health_port, &db_path);

    let child = spawn_node_process(&cfg);
    let mut guard = ChildGuard::new(vec![child]);
    assert!(wait_for_port_listening(port, Duration::from_secs(3)));
    assert!(wait_for_port_listening(health_port, Duration::from_secs(3)));

    let start = Instant::now();
    let mut response = String::new();
    while start.elapsed() < Duration::from_secs(3) {
        response = http_request(health_port, "GET", "/v1/health");
        if response.contains("best_height=2") && response.contains("produced_block_count=2") {
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }

    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
    assert!(
        response.contains("block_production_enabled=true"),
        "{response}"
    );
    assert!(response.contains("best_height=2"), "{response}");
    assert!(
        http_health_u64(health_port, "consensus_confirmed_height")
            .is_some_and(|height| height >= 1),
        "{response}"
    );
    assert!(
        response.contains("network_confirmed_height=0"),
        "{response}"
    );
    assert!(
        response.contains("network_observed_confirmed_height=0"),
        "{response}"
    );
    assert!(response.contains("produced_block_count=2"), "{response}");
    assert!(response.contains("consensus_type=aipow"), "{response}");

    let shutdown = http_request(health_port, "POST", "/v1/node:shutdown");
    assert!(shutdown.starts_with("HTTP/1.1 202 Accepted"), "{shutdown}");
    let status = wait_for_child_exit(&mut guard.children_mut()[0], Duration::from_secs(3)).unwrap();
    assert!(status.success(), "node exited with {status}");
}

#[test]
fn node_binary_produces_local_empty_blocks_with_aipow_genesis_miner() {
    let _test_lock = process_cluster_test_lock();
    let dir = unique_temp_dir();
    let port = reserve_port();
    let health_port = reserve_port();
    let cfg = dir.join("node-aipow-empty-block-production.toml");
    let db_path = dir.join("node-aipow-empty-block-production.db");

    write_node_config_with_health_aipow_and_optional_production(
        &cfg,
        port,
        &[],
        health_port,
        &db_path,
        Some((25, 2)),
        true,
    );

    let child = spawn_node_process(&cfg);
    let mut guard = ChildGuard::new(vec![child]);
    assert!(wait_for_port_listening(port, Duration::from_secs(3)));
    assert!(wait_for_port_listening(health_port, Duration::from_secs(3)));

    let start = Instant::now();
    let mut response = String::new();
    while start.elapsed() < Duration::from_secs(3) {
        response = http_request(health_port, "GET", "/v1/health");
        if response.contains("best_height=2") && response.contains("produced_block_count=2") {
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }

    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
    assert!(
        response.contains("block_production_enabled=true"),
        "{response}"
    );
    assert!(response.contains("best_height=2"), "{response}");
    assert!(
        http_health_u64(health_port, "consensus_confirmed_height")
            .is_some_and(|height| height >= 1),
        "{response}"
    );
    assert!(response.contains("produced_block_count=2"), "{response}");
    assert!(response.contains("consensus_type=aipow"), "{response}");

    let shutdown = http_request(health_port, "POST", "/v1/node:shutdown");
    assert!(shutdown.starts_with("HTTP/1.1 202 Accepted"), "{shutdown}");
    let status = wait_for_child_exit(&mut guard.children_mut()[0], Duration::from_secs(3)).unwrap();
    assert!(status.success(), "node exited with {status}");

    let block = stored_block_by_height(&db_path, 2).expect("height 2 block should be stored");
    let coinbase = block
        .transactions
        .first()
        .expect("AIPOW production block should contain coinbase");
    let expected_reward = nuls_consensus::calculate_block_reward_na(
        &nuls_consensus::InflationConfig::default_aipow(),
        1,
        2,
    );
    assert_eq!(coinbase.tx_type, TxType::CoinBase);
    assert_eq!(coinbase.coin_data.to.len(), 3);
    let reward_address = test_address(b"process-aipow-reward-0");
    let expected_miner_reward = expected_reward * 60 / 100 + expected_reward * 30 / 100;
    assert_eq!(coinbase.coin_data.to[0].address, reward_address);
    assert_eq!(
        coinbase
            .coin_data
            .to
            .iter()
            .filter(|output| output.address == reward_address)
            .map(|output| output.amount)
            .sum::<u128>(),
        expected_miner_reward
    );
}

#[test]
fn node_binary_aipow_genesis_miners_produce_relay_and_confirm_tip() {
    let _test_lock = process_cluster_test_lock();
    let dir = unique_temp_dir();
    let observer_port = reserve_port();
    let miner_a_port = reserve_port();
    let miner_b_port = reserve_port();
    let observer_health_port = reserve_port();
    let miner_a_health_port = reserve_port();
    let miner_b_health_port = reserve_port();
    let observer_cfg = dir.join("aipow-observer.toml");
    let miner_a_cfg = dir.join("aipow-miner-a.toml");
    let miner_b_cfg = dir.join("aipow-miner-b.toml");
    let observer_db = dir.join("aipow-observer.db");
    let miner_a_db = dir.join("aipow-miner-a.db");
    let miner_b_db = dir.join("aipow-miner-b.db");
    let genesis_miners = vec![(miner_a_port, 1_000_000), (miner_b_port, 4_000_000)];

    write_node_config_with_health_aipow_genesis_set_and_optional_production(
        &observer_cfg,
        observer_port,
        &[],
        observer_health_port,
        &observer_db,
        None,
        &genesis_miners,
        2,
        2,
    );
    write_node_config_with_health_aipow_genesis_set_and_optional_production(
        &miner_b_cfg,
        miner_b_port,
        &[
            format!("127.0.0.1:{observer_port}"),
            format!("127.0.0.1:{miner_a_port}"),
        ],
        miner_b_health_port,
        &miner_b_db,
        Some((100, 1)),
        &genesis_miners,
        2,
        2,
    );
    write_node_config_with_health_aipow_genesis_set_and_optional_production(
        &miner_a_cfg,
        miner_a_port,
        &[
            format!("127.0.0.1:{observer_port}"),
            format!("127.0.0.1:{miner_b_port}"),
        ],
        miner_a_health_port,
        &miner_a_db,
        Some((100, 1)),
        &genesis_miners,
        2,
        2,
    );

    let mut guard = ChildGuard::new(vec![spawn_node_process(&observer_cfg)]);
    assert!(wait_for_port_listening(
        observer_port,
        Duration::from_secs(5)
    ));
    assert!(wait_for_port_listening(
        observer_health_port,
        Duration::from_secs(5)
    ));
    guard.children.push(spawn_node_process(&miner_b_cfg));
    assert!(wait_for_port_listening(
        miner_b_port,
        Duration::from_secs(5)
    ));
    assert!(wait_for_port_listening(
        miner_b_health_port,
        Duration::from_secs(5)
    ));
    guard.children.push(spawn_node_process(&miner_a_cfg));
    assert!(wait_for_port_listening(
        miner_a_port,
        Duration::from_secs(5)
    ));
    assert!(wait_for_port_listening(
        miner_a_health_port,
        Duration::from_secs(5)
    ));

    if !wait_for_http_health_u64(
        observer_health_port,
        "network_observed_confirmed_height",
        2,
        Duration::from_secs(8),
    ) {
        let observer_health = http_request(observer_health_port, "GET", "/v1/health");
        let miner_a_health = http_request(miner_a_health_port, "GET", "/v1/health");
        let miner_b_health = http_request(miner_b_health_port, "GET", "/v1/health");
        panic!(
            "observer did not confirm the two-block AIPOW genesis-miner chain\nobserver:\n{observer_health}\nminer_a:\n{miner_a_health}\nminer_b:\n{miner_b_health}"
        );
    }

    let observer_health = http_request(observer_health_port, "GET", "/v1/health");
    assert!(observer_health.contains("consensus_type=aipow"));
    assert!(observer_health.contains("block_production_enabled=false"));
    assert!(
        observer_health.contains("best_height=2"),
        "{observer_health}"
    );
    assert!(
        observer_health.contains("received_block_count=2"),
        "{observer_health}"
    );
    assert!(
        observer_health.contains("peer_count=2"),
        "{observer_health}"
    );
    // Matching peers advance the network observation checkpoint; they do not
    // provide the consensus certificate required by fork-choice finality.
    assert!(
        observer_health.contains("network_confirmed_height=2"),
        "{observer_health}"
    );
    assert!(
        observer_health.contains("block_sync_fork_choice_finality_height=0"),
        "{observer_health}"
    );
    assert!(
        observer_health.contains("network_observed_confirmed_height=2"),
        "{observer_health}"
    );

    let miner_a_health = http_request(miner_a_health_port, "GET", "/v1/health");
    assert!(miner_a_health.contains("consensus_type=aipow"));
    assert!(miner_a_health.contains("block_production_enabled=true"));
    assert!(
        miner_a_health.contains("produced_block_count=1"),
        "{miner_a_health}"
    );
    assert!(miner_a_health.contains("best_height=2"), "{miner_a_health}");

    let miner_b_health = http_request(miner_b_health_port, "GET", "/v1/health");
    assert!(miner_b_health.contains("consensus_type=aipow"));
    assert!(miner_b_health.contains("block_production_enabled=true"));
    assert!(
        miner_b_health.contains("produced_block_count=1"),
        "{miner_b_health}"
    );
    assert!(miner_b_health.contains("best_height=2"), "{miner_b_health}");

    for health_port in [
        observer_health_port,
        miner_a_health_port,
        miner_b_health_port,
    ] {
        let shutdown = http_request(health_port, "POST", "/v1/node:shutdown");
        assert!(shutdown.starts_with("HTTP/1.1 202 Accepted"), "{shutdown}");
    }
    for child in guard.children_mut() {
        let status = wait_for_child_exit(child, Duration::from_secs(12)).unwrap();
        assert!(status.success(), "node exited with {status}");
    }
}

#[test]
fn node_binary_rejects_production_aipow_without_genesis_miner() {
    let _test_lock = process_cluster_test_lock();
    let dir = unique_temp_dir();
    let port = reserve_port();
    let health_port = reserve_port();
    let cfg = dir.join("node-aipow-missing-genesis-miner.toml");
    let db_path = dir.join("node-aipow-missing-genesis-miner.db");

    write_node_config_with_health_aipow_and_optional_production(
        &cfg,
        port,
        &[],
        health_port,
        &db_path,
        Some((25, 2)),
        false,
    );

    let output = run_node_health_check(&cfg);
    assert!(
        !output.status.success(),
        "node unexpectedly accepted config"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("production AIPOW requires at least safe_halt_miners"),
        "{stderr}"
    );
}

#[test]
fn node_binary_broadcasts_empty_blocks_to_seed_node() {
    let _test_lock = process_cluster_test_lock();
    let dir = unique_temp_dir();
    let producer_port = reserve_port();
    let follower_port = reserve_port();
    let producer_health_port = reserve_port();
    let follower_health_port = reserve_port();
    let producer_cfg = dir.join("producer.toml");
    let follower_cfg = dir.join("follower.toml");
    let producer_db = dir.join("producer.db");
    let follower_db = dir.join("follower.db");

    write_node_config_with_health_aipow_network(
        &follower_cfg,
        follower_port,
        &[],
        follower_health_port,
        &follower_db,
        None,
        producer_port,
    );
    write_node_config_with_health_aipow_network(
        &producer_cfg,
        producer_port,
        &[format!("127.0.0.1:{follower_port}")],
        producer_health_port,
        &producer_db,
        Some((25, 2)),
        producer_port,
    );

    let mut guard = ChildGuard::new(vec![spawn_node_process(&follower_cfg)]);
    assert!(wait_for_port_listening(
        follower_port,
        Duration::from_secs(8)
    ));
    assert!(wait_for_port_listening(
        follower_health_port,
        Duration::from_secs(8)
    ));
    guard.children.push(spawn_node_process(&producer_cfg));
    assert!(wait_for_port_listening(
        follower_port,
        Duration::from_secs(8)
    ));
    assert!(wait_for_port_listening(
        producer_port,
        Duration::from_secs(8)
    ));
    assert!(wait_for_port_listening(
        producer_health_port,
        Duration::from_secs(8)
    ));

    let start = Instant::now();
    let mut follower_response = String::new();
    while start.elapsed() < Duration::from_secs(4) {
        follower_response = http_request(follower_health_port, "GET", "/v1/health");
        if follower_response.contains("best_height=2")
            && follower_response.contains("received_block_count=2")
        {
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }

    assert!(
        follower_response.contains("block_production_enabled=false"),
        "{follower_response}"
    );
    assert!(
        follower_response.contains("best_height=2"),
        "{follower_response}"
    );
    // Block relay convergence must not create consensus fork-choice finality.
    assert!(
        follower_response.contains("block_sync_fork_choice_finality_height=0"),
        "{follower_response}"
    );
    assert!(
        follower_response.contains("received_block_count=2"),
        "{follower_response}"
    );

    let follower_shutdown = http_request(follower_health_port, "POST", "/v1/node:shutdown");
    assert!(
        follower_shutdown.starts_with("HTTP/1.1 202 Accepted"),
        "{follower_shutdown}"
    );
    let producer_shutdown = http_request(producer_health_port, "POST", "/v1/node:shutdown");
    assert!(
        producer_shutdown.starts_with("HTTP/1.1 202 Accepted"),
        "{producer_shutdown}"
    );
    for child in guard.children_mut() {
        let status = wait_for_child_exit(child, Duration::from_secs(3)).unwrap();
        assert!(status.success(), "node exited with {status}");
    }

    let restart_port = reserve_port();
    let restart_health_port = reserve_port();
    write_node_config_with_health_aipow_network(
        &follower_cfg,
        restart_port,
        &[],
        restart_health_port,
        &follower_db,
        None,
        producer_port,
    );
    let restarted = spawn_node_process(&follower_cfg);
    let mut restart_guard = ChildGuard::new(vec![restarted]);
    assert!(wait_for_port_listening(
        restart_health_port,
        Duration::from_secs(3)
    ));
    let restarted_response = http_request(restart_health_port, "GET", "/v1/health");
    assert!(
        restarted_response.contains("best_height=2"),
        "{restarted_response}"
    );
    assert!(
        restarted_response.contains("received_block_count=0"),
        "{restarted_response}"
    );
    let shutdown = http_request(restart_health_port, "POST", "/v1/node:shutdown");
    assert!(shutdown.starts_with("HTTP/1.1 202 Accepted"), "{shutdown}");
    let status =
        wait_for_child_exit(&mut restart_guard.children_mut()[0], Duration::from_secs(3)).unwrap();
    assert!(status.success(), "node exited with {status}");
}

#[test]
fn node_binary_applies_network_confirmation_depth_policy() {
    let _test_lock = process_cluster_test_lock();
    let dir = unique_temp_dir();
    let producer_port = reserve_port();
    let follower_port = reserve_port();
    let producer_health_port = reserve_port();
    let follower_health_port = reserve_port();
    let producer_cfg = dir.join("producer-confirm-depth.toml");
    let follower_cfg = dir.join("follower-confirm-depth.toml");
    let producer_db = dir.join("producer-confirm-depth.db");
    let follower_db = dir.join("follower-confirm-depth.db");

    write_node_config_with_health_aipow_network(
        &follower_cfg,
        follower_port,
        &[],
        follower_health_port,
        &follower_db,
        None,
        producer_port,
    );
    append_network_confirmation_policy(&follower_cfg, 1, 1, 1);
    write_node_config_with_health_aipow_network(
        &producer_cfg,
        producer_port,
        &[format!("127.0.0.1:{follower_port}")],
        producer_health_port,
        &producer_db,
        Some((25, 2)),
        producer_port,
    );

    let mut guard = ChildGuard::new(vec![spawn_node_process(&follower_cfg)]);
    assert!(wait_for_port_listening(
        follower_port,
        Duration::from_secs(3)
    ));
    assert!(wait_for_port_listening(
        follower_health_port,
        Duration::from_secs(3)
    ));
    guard.children.push(spawn_node_process(&producer_cfg));
    assert!(wait_for_port_listening(
        producer_port,
        Duration::from_secs(3)
    ));
    assert!(wait_for_port_listening(
        producer_health_port,
        Duration::from_secs(3)
    ));

    let start = Instant::now();
    let mut follower_response = String::new();
    while start.elapsed() < Duration::from_secs(4) {
        if let Ok(response) = try_http_request(follower_health_port, "GET", "/v1/health") {
            follower_response = response;
        }
        if !follower_response.is_empty()
            && follower_response.contains("best_height=2")
            && follower_response.contains("received_block_count=2")
            && follower_response.contains("peer_tip_match_count=1")
        {
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }

    assert!(
        follower_response.contains("best_height=2"),
        "{follower_response}"
    );
    assert!(
        follower_response.contains("peer_tip_match_count=1"),
        "{follower_response}"
    );
    assert!(
        follower_response.contains("network_tip_agreement_count=2"),
        "{follower_response}"
    );
    assert!(
        follower_response.contains("network_confirmation_required_matching_peers=1"),
        "{follower_response}"
    );
    assert!(
        follower_response.contains("network_confirmation_min_peer_score=1"),
        "{follower_response}"
    );
    assert!(
        follower_response.contains("network_confirmation_depth=1"),
        "{follower_response}"
    );
    assert!(
        follower_response.contains("network_confirmed_height=1"),
        "{follower_response}"
    );
    assert!(
        follower_response.contains("block_sync_fork_choice_finality_height=0"),
        "{follower_response}"
    );
    assert!(
        follower_response.contains("network_observed_confirmed_height=1"),
        "{follower_response}"
    );

    let producer_shutdown = http_request(producer_health_port, "POST", "/v1/node:shutdown");
    assert!(
        producer_shutdown.starts_with("HTTP/1.1 202 Accepted"),
        "{producer_shutdown}"
    );
    let follower_shutdown = http_request(follower_health_port, "POST", "/v1/node:shutdown");
    assert!(
        follower_shutdown.starts_with("HTTP/1.1 202 Accepted"),
        "{follower_shutdown}"
    );
    for child in guard.children_mut() {
        let status = wait_for_child_exit(child, Duration::from_secs(3)).unwrap();
        assert!(status.success(), "node exited with {status}");
    }
}

#[test]
fn node_binary_relays_received_blocks_to_its_seed_node() {
    let _test_lock = process_cluster_test_lock();
    let dir = unique_temp_dir();
    let sink_port = reserve_port();
    let relay_port = reserve_port();
    let producer_port = reserve_port();
    let sink_health_port = reserve_port();
    let relay_health_port = reserve_port();
    let producer_health_port = reserve_port();
    let sink_cfg = dir.join("sink-block-relay.toml");
    let relay_cfg = dir.join("relay-block-relay.toml");
    let producer_cfg = dir.join("producer-block-relay.toml");
    let sink_db = dir.join("sink-block-relay.db");
    let relay_db = dir.join("relay-block-relay.db");
    let producer_db = dir.join("producer-block-relay.db");

    write_node_config_with_health_aipow_network(
        &sink_cfg,
        sink_port,
        &[],
        sink_health_port,
        &sink_db,
        None,
        producer_port,
    );
    write_node_config_with_health_aipow_network(
        &relay_cfg,
        relay_port,
        &[format!("127.0.0.1:{sink_port}")],
        relay_health_port,
        &relay_db,
        None,
        producer_port,
    );
    write_node_config_with_health_aipow_network(
        &producer_cfg,
        producer_port,
        &[format!("127.0.0.1:{relay_port}")],
        producer_health_port,
        &producer_db,
        Some((50, 2)),
        producer_port,
    );

    let mut guard = ChildGuard::new(vec![spawn_node_process(&sink_cfg)]);
    assert!(wait_for_port_listening(sink_port, Duration::from_secs(3)));
    assert!(wait_for_port_listening(
        sink_health_port,
        Duration::from_secs(3)
    ));
    guard.children.push(spawn_node_process(&relay_cfg));
    assert!(wait_for_port_listening(relay_port, Duration::from_secs(3)));
    assert!(wait_for_port_listening(
        relay_health_port,
        Duration::from_secs(3)
    ));
    assert!(
        wait_for_http_peer_count(relay_health_port, 1, Duration::from_secs(4)),
        "relay node did not connect to its seed sink before block relay"
    );
    guard.children.push(spawn_node_process(&producer_cfg));
    assert!(wait_for_port_listening(
        producer_port,
        Duration::from_secs(3)
    ));
    assert!(wait_for_port_listening(
        producer_health_port,
        Duration::from_secs(3)
    ));

    if !wait_for_http_best_height(sink_health_port, 2, Duration::from_secs(6)) {
        let sink_health = http_request(sink_health_port, "GET", "/v1/health");
        let relay_health = http_request(relay_health_port, "GET", "/v1/health");
        let producer_health = http_request(producer_health_port, "GET", "/v1/health");
        panic!(
            "sink node did not receive block relay through intermediate node\nsink health:\n{sink_health}\nrelay health:\n{relay_health}\nproducer health:\n{producer_health}"
        );
    }
    let sink_health = http_request(sink_health_port, "GET", "/v1/health");
    assert!(sink_health.contains("peer_best_height=2"), "{sink_health}");
    assert!(
        sink_health.contains("peer_tip_match_count=1"),
        "{sink_health}"
    );
    assert!(
        sink_health.contains("network_tip_agreement_count=2"),
        "{sink_health}"
    );
    assert!(
        sink_health.contains("network_confirmed_height=2"),
        "{sink_health}"
    );
    assert!(
        sink_health.contains("block_sync_fork_choice_finality_height=0"),
        "{sink_health}"
    );
    assert!(
        sink_health.contains("network_observed_confirmed_height=2"),
        "{sink_health}"
    );
    assert!(
        wait_for_http_health_u64(
            relay_health_port,
            "block_relay_success_count",
            2,
            Duration::from_secs(3),
        ),
        "relay node did not report successful block relay"
    );

    for health_port in [sink_health_port, relay_health_port, producer_health_port] {
        let shutdown = http_request(health_port, "POST", "/v1/node:shutdown");
        assert!(shutdown.starts_with("HTTP/1.1 202 Accepted"), "{shutdown}");
    }
    for child in guard.children_mut() {
        let status = wait_for_child_exit(child, Duration::from_secs(3)).unwrap();
        assert!(status.success(), "node exited with {status}");
    }
}

#[test]
fn node_binary_serves_http_health_endpoint_when_enabled() {
    let _test_lock = process_cluster_test_lock();
    let dir = unique_temp_dir();
    let port = reserve_port();
    let health_port = reserve_port();
    let cfg = dir.join("node-http-health.toml");
    let db_path = dir.join("node-http-health.db");

    write_node_config_with_health(&cfg, port, &[], true, 78, &db_path, health_port);

    let child = spawn_node_process(&cfg);
    let mut guard = ChildGuard::new(vec![child]);
    assert!(wait_for_port_listening(port, Duration::from_secs(3)));
    assert!(wait_for_port_listening(health_port, Duration::from_secs(3)));

    for child in guard.children_mut() {
        assert!(
            child.try_wait().unwrap().is_none(),
            "node process exited early"
        );
    }

    let response = http_request(health_port, "GET", "/v1/health");
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
    assert!(response.contains("Content-Type: text/plain; charset=utf-8"));
    assert!(response.contains("Cache-Control: no-store"));
    assert!(response.contains("X-Content-Type-Options: nosniff"));
    assert!(response.contains("healthy=true"));
    assert!(response.contains("chain_id=1"));
    assert!(response.contains(&format!("local_addr=127.0.0.1:{port}")));
    assert!(response.contains("storage_backend=rust_disk"));
    assert!(response.contains("consensus_type=aipow"));
    assert!(response.contains("pending_transaction_count=0"));
    assert!(response.contains("snap_serve=true"));
    assert!(response.contains("snapshot_height=78"));
    assert!(response.contains("module.storage=ready"));
    assert!(response.contains("module.custom.ai-service=ready"));
    assert!(response.contains("module.consensus=ready"));

    let missing = http_request(health_port, "GET", "/v1/missing");
    assert!(missing.starts_with("HTTP/1.1 404 Not Found"), "{missing}");
    assert!(missing.contains("error.code=not_found"));
}

#[test]
fn node_binary_health_check_starts_node_and_prints_status() {
    let _test_lock = process_cluster_test_lock();
    let dir = unique_temp_dir();
    let port = reserve_port();
    let cfg = dir.join("node-health.toml");
    let db_path = dir.join("node-health.db");

    write_node_config(&cfg, port, &[], true, 77, &db_path);

    let output = run_node_health_check(&cfg);
    assert!(
        output.status.success(),
        "health check failed: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("healthy=true"));
    assert!(stdout.contains("chain_id=1"));
    assert!(stdout.contains(&format!("local_addr=127.0.0.1:{port}")));
    assert!(stdout.contains("storage_backend=rust_disk"));
    assert!(stdout.contains(&format!("storage_data_path={}", db_path.display())));
    assert!(stdout.contains("consensus_type=aipow"));
    assert!(stdout.contains("snap_serve=true"));
    assert!(stdout.contains("snapshot_height=77"));
    assert!(stdout.contains("module.storage=ready"));
    assert!(stdout.contains("module.network=ready"));
    assert!(stdout.contains("module.custom.ai-service=ready"));
    assert!(stdout.contains("module.consensus=ready"));

    assert!(
        TcpStream::connect(("127.0.0.1", port)).is_err(),
        "health check must stop the node before exiting"
    );
}

#[test]
fn node_binary_processes_start_cluster_and_reply_snap_messages() {
    let _test_lock = process_cluster_test_lock();
    let dir = unique_temp_dir();
    let port_a = reserve_port();
    let port_b = reserve_port();
    let port_c = reserve_port();

    let node_a_cfg = dir.join("node-a.toml");
    let node_b_cfg = dir.join("node-b.toml");
    let node_c_cfg = dir.join("node-c.toml");
    let node_a_db = dir.join("node-a.db");
    let node_b_db = dir.join("node-b.db");
    let node_c_db = dir.join("node-c.db");

    write_node_config(&node_a_cfg, port_a, &[], true, 88, &node_a_db);
    write_node_config(
        &node_b_cfg,
        port_b,
        &[format!("127.0.0.1:{port_a}")],
        false,
        0,
        &node_b_db,
    );
    write_node_config(
        &node_c_cfg,
        port_c,
        &[format!("127.0.0.1:{port_a}"), format!("127.0.0.1:{port_b}")],
        false,
        0,
        &node_c_db,
    );

    let mut children = Vec::new();
    children.push(spawn_node_process(&node_a_cfg));
    assert!(wait_for_port_listening(port_a, Duration::from_secs(3)));

    children.push(spawn_node_process(&node_b_cfg));
    assert!(wait_for_port_listening(port_b, Duration::from_secs(3)));

    children.push(spawn_node_process(&node_c_cfg));
    assert!(wait_for_port_listening(port_c, Duration::from_secs(3)));

    let mut guard = ChildGuard::new(children);

    for child in guard.children_mut() {
        assert!(
            child.try_wait().unwrap().is_none(),
            "node process exited early"
        );
    }

    let mut probe = runtime_probe();
    let peer_a = probe
        .connect_and_ping(format!("127.0.0.1:{port_a}").parse().unwrap(), 101)
        .unwrap();
    let peer_b = probe
        .connect_and_ping(format!("127.0.0.1:{port_b}").parse().unwrap(), 102)
        .unwrap();
    let peer_c = probe
        .connect_and_ping(format!("127.0.0.1:{port_c}").parse().unwrap(), 103)
        .unwrap();
    assert_eq!(peer_a.chain_id, 1);
    assert_eq!(peer_b.chain_id, 1);
    assert_eq!(peer_c.chain_id, 1);

    let metadata = probe
        .request_state_metadata(format!("127.0.0.1:{port_a}").parse().unwrap())
        .unwrap();
    assert_eq!(metadata.latest_height, 88);

    let state_root = probe
        .request_state_root(format!("127.0.0.1:{port_a}").parse().unwrap(), 88)
        .unwrap();
    assert_eq!(state_root.block_height, 88);

    let chunk = probe
        .request_state_chunk(
            format!("127.0.0.1:{port_a}").parse().unwrap(),
            GetStateChunkMessage {
                manifest_version: 1,
                snapshot_height: 88,
                snapshot_block_hash: NulsHash::default(),
                snapshot_state_root: state_root.root,
                manifest_chunk_count: metadata.chunk_count as u32,
                manifest_max_chunk_bytes: 1_048_576,
                start_key: Vec::new(),
                limit: 8,
            },
        )
        .unwrap();
    assert_eq!(chunk.snapshot_height, 88);
    assert_eq!(chunk.snapshot_state_root, state_root.root);

    probe.stop().unwrap();
}

#[test]
fn node_binary_reloads_rust_disk_state_after_restart() {
    let _test_lock = process_cluster_test_lock();
    let dir = unique_temp_dir();
    let db_path = dir.join("node-persist.db");
    seed_ledger_state(
        &db_path,
        &[
            (b"acct:alice", b"balance:100"),
            (b"acct:bob", b"balance:200"),
            (b"acct:carol", b"balance:300"),
        ],
    );

    let snapshot_height = 99u64;
    let port_1 = reserve_port();
    let cfg_1 = dir.join("node-restart-1.toml");
    write_node_config(&cfg_1, port_1, &[], true, snapshot_height, &db_path);

    let mut child_1 = spawn_node_process(&cfg_1);
    assert!(wait_for_port_listening(port_1, Duration::from_secs(3)));

    let mut probe = runtime_probe();
    let peer_before_restart = probe
        .connect_and_ping(format!("127.0.0.1:{port_1}").parse().unwrap(), 301)
        .unwrap();

    let metadata_1 = probe
        .request_state_metadata(format!("127.0.0.1:{port_1}").parse().unwrap())
        .unwrap();
    assert_eq!(metadata_1.latest_height, snapshot_height);
    assert!(metadata_1.chunk_count >= 1);
    assert!(metadata_1.state_size > 0);

    let root_1 = probe
        .request_state_root(
            format!("127.0.0.1:{port_1}").parse().unwrap(),
            snapshot_height,
        )
        .unwrap();
    let chunk_1 = probe
        .request_state_chunk(
            format!("127.0.0.1:{port_1}").parse().unwrap(),
            GetStateChunkMessage {
                manifest_version: 1,
                snapshot_height,
                snapshot_block_hash: NulsHash::default(),
                snapshot_state_root: root_1.root,
                manifest_chunk_count: metadata_1.chunk_count as u32,
                manifest_max_chunk_bytes: 1_048_576,
                start_key: Vec::new(),
                limit: 16,
            },
        )
        .unwrap();
    assert!(!chunk_1.keys.is_empty());
    assert_eq!(chunk_1.keys.len(), chunk_1.values.len());

    child_1.kill().unwrap();
    child_1.wait().unwrap();

    let port_2 = reserve_port();
    let cfg_2 = dir.join("node-restart-2.toml");
    write_node_config(&cfg_2, port_2, &[], true, snapshot_height, &db_path);

    let mut child_2 = spawn_node_process(&cfg_2);
    assert!(wait_for_port_listening(port_2, Duration::from_secs(3)));

    let peer_after_restart = probe
        .connect_and_ping(format!("127.0.0.1:{port_2}").parse().unwrap(), 302)
        .unwrap();
    assert_eq!(peer_after_restart.id, peer_before_restart.id);
    let root_2 = probe
        .request_state_root(
            format!("127.0.0.1:{port_2}").parse().unwrap(),
            snapshot_height,
        )
        .unwrap();
    let chunk_2 = probe
        .request_state_chunk(
            format!("127.0.0.1:{port_2}").parse().unwrap(),
            GetStateChunkMessage {
                manifest_version: 1,
                snapshot_height,
                snapshot_block_hash: NulsHash::default(),
                snapshot_state_root: root_2.root,
                manifest_chunk_count: metadata_1.chunk_count as u32,
                manifest_max_chunk_bytes: 1_048_576,
                start_key: Vec::new(),
                limit: 16,
            },
        )
        .unwrap();

    assert_eq!(root_2.root, root_1.root);
    assert_eq!(chunk_2.snapshot_state_root, root_2.root);
    assert_eq!(chunk_2.keys, chunk_1.keys);
    assert_eq!(chunk_2.values, chunk_1.values);

    probe.stop().unwrap();
    child_2.kill().unwrap();
    child_2.wait().unwrap();
}

fn execution_light_acceptance_block(
    parent_hash: NulsHash,
    height: u64,
    time: u64,
    state_root: NulsHash,
) -> Block {
    Block::new(
        parent_hash,
        height,
        time,
        Vec::new(),
        state_root,
        BlockExtension {
            round_index: height as u32,
            round_start_time: time,
            ..BlockExtension::default()
        },
    )
}

#[test]
fn execution_light_acceptance_covers_anchor_replay_prune_restart_and_mismatch() {
    let _test_lock = process_cluster_test_lock();
    let dir = unique_temp_dir();
    let data_path = dir.join("execution-light.db");
    let mut config = NodeConfig::default();
    config.global.chain_id = 1;
    config.global.genesis_commitment = "11".repeat(NulsHash::LENGTH);
    config.storage.engine = "rust_disk".to_owned();
    config.storage.data_path = data_path.display().to_string();
    config.sync.mode = "execution_light".to_owned();
    config.consensus.consensus_type = "poc".to_owned();
    config.sync.start_height = 0;
    config.sync.history_window = 2;
    config.sync.require_verified_snapshot = true;
    config.sync.retain_headers = true;
    config.network.port = reserve_port();
    config.network.bind_ip = "127.0.0.1".to_owned();
    config.network.advertised_ip = "8.8.8.8".to_owned();

    assert_eq!(
        select_execution_light_anchor_height(&config.sync, 10).unwrap(),
        (8, LightSyncAnchorSource::AutoWindow)
    );
    config.sync.start_height = 1;
    assert_eq!(
        select_execution_light_anchor_height(&config.sync, 10).unwrap(),
        (1, LightSyncAnchorSource::UserSpecified)
    );

    let mut service = NodeService::start(
        config.clone(),
        PeerId::from_public_key([0x71; 32]),
        10,
        NulsHash::default(),
        false,
        None,
    )
    .unwrap();
    let state_root = service.current_state_root().unwrap();
    let anchor_block =
        execution_light_acceptance_block(NulsHash::digest(b"pre-anchor"), 1, 1, state_root);
    let anchor = LightSyncAnchor {
        chain_id: 1,
        genesis_commitment: NulsHash::from_bytes([0x11; NulsHash::LENGTH]),
        height: 1,
        block_hash: anchor_block.hash(),
        state_root,
        selected_tip_height: 2,
        source: LightSyncAnchorSource::UserSpecified,
    };
    service
        .activate_execution_light_anchor(anchor.clone(), anchor_block)
        .unwrap();
    let block_2 = execution_light_acceptance_block(anchor.block_hash, 2, 2, state_root);
    let block_3 = execution_light_acceptance_block(block_2.hash(), 3, 3, state_root);
    service.submit_synced_block(&block_2).unwrap();
    service.submit_synced_block(&block_3).unwrap();
    assert_eq!(
        service.execution_light_status().unwrap().unwrap().phase,
        ExecutionLightPhase::Live
    );
    assert_eq!(service.prune_execution_light_history().unwrap(), 2);
    assert!(service.block_header_by_height(2).unwrap().is_some());
    service.stop().unwrap();
    drop(service);

    config.network.port = reserve_port();
    config.sync.start_height = 2;
    let mut restarted = NodeService::start(
        config,
        PeerId::from_public_key([0x71; 32]),
        0,
        NulsHash::default(),
        false,
        None,
    )
    .unwrap();
    let status = restarted.execution_light_status().unwrap().unwrap();
    assert_eq!(status.phase, ExecutionLightPhase::Live);
    assert_eq!(status.last_verified_height, Some(3));
    assert_eq!(status.prune_boundary, Some(2));

    let invalid =
        execution_light_acceptance_block(block_3.hash(), 4, 4, NulsHash::digest(b"invalid-root"));
    assert!(restarted.submit_synced_block(&invalid).is_err());
    assert_eq!(
        restarted.execution_light_status().unwrap().unwrap().phase,
        ExecutionLightPhase::Failed
    );
    restarted.stop().unwrap();
    drop(restarted);
    let _ = fs::remove_dir_all(dir);
}
