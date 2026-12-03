use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use nuls_api_bridge::ChainInfo;
use nuls_service_api::{
    load_chain_manifests, migrate_query_store as migrate_postgres_query_store,
    route_public_request, CanonicalIndex, CanonicalStateStore, FileStateStore, IndexFinality,
    IngestionWorker, NulsApiHttpSource, PgQueryStore, PostgresSnapshotStore, RawChainSource,
    ServiceChainRegistration, ServiceConfig, ServiceDataMode, ServiceRuntime, SERVICE_NAME,
};

const MAX_REQUEST_HEADER_BYTES: usize = 8 * 1024;
const MAX_CONCURRENT_CONNECTIONS: usize = 128;
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_POLL_BLOCKS: u32 = 5_000;
const MAX_POLL_RETRY_DELAY: Duration = Duration::from_secs(300);
const STATE_CHECKPOINT_BLOCK_INTERVAL: u64 = 4_096;
const STATE_CHECKPOINT_MIN_INTERVAL: Duration = Duration::from_secs(300);

/// Admission is released even when a handler unwinds or spawning its thread
/// fails. Thread exhaustion must not panic the listener or leak its budget.
struct ConnectionPermit(Arc<std::sync::atomic::AtomicUsize>);

impl ConnectionPermit {
    fn acquire(active: &Arc<std::sync::atomic::AtomicUsize>) -> Option<Self> {
        active
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                (count < MAX_CONCURRENT_CONNECTIONS).then(|| count + 1)
            })
            .ok()
            .map(|_| Self(Arc::clone(active)))
    }
}

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Debug, Clone, Copy)]
struct PollConfig {
    interval: Duration,
    max_blocks: u32,
    max_receipts: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum StateStoreConfig {
    File(String),
    PostgresUrlEnv {
        environment_name: String,
        deployment_namespace: String,
    },
}

struct RuntimeSetup {
    runtime: ServiceRuntime,
    pollers: Vec<ChainPoller>,
}

struct ChainPoller {
    chain_key: String,
    finality: nuls_service_api::manifest::ChainFinality,
    worker: IngestionWorker<NulsApiHttpSource>,
    index: Arc<CanonicalIndex>,
    state_store: Option<Arc<dyn CanonicalStateStore>>,
    sync_status: Arc<nuls_service_api::ChainSyncStatus>,
    reorg_lookback: u64,
    max_blocks: u32,
    max_receipts: usize,
    token_declarations: Vec<nuls_service_api::TokenDeclaration>,
    last_persisted_source_tip: Mutex<Option<(u64, String)>>,
    blocks_since_persist: Mutex<u64>,
    last_checkpoint_attempt: Mutex<Option<std::time::Instant>>,
}

impl ChainPoller {
    fn poll_once(&self) -> nuls_api_bridge::NativeResult<nuls_service_api::IngestionSyncReport> {
        self.sync_status.record_attempt();
        let report = self.worker.sync_to_tip(
            self.reorg_lookback,
            self.max_blocks,
            self.max_receipts,
            |chain_info, height| finality_for_height(&self.finality, chain_info, height),
        )?;
        if let Some(store) = self.index.query_store() {
            if report.source_tip_reconciled {
                store.reconcile_tip(
                    &self.chain_key,
                    report.source_best_height,
                    &report.source_best_hash,
                )?;
            }
            self.sync_status
                .record_checkpoint(report.indexed_height, true);
        }
        // Publish actual ingestion progress even when persistence fails. The
        // independent checkpoint status keeps readiness fail-closed.
        if report.source_tip_reconciled {
            self.sync_status.record_success(
                report.source_best_height,
                &report.source_best_hash,
                report.indexed_height,
            );
        } else {
            self.sync_status.record_progress(
                report.source_best_height,
                &report.source_best_hash,
                report.indexed_height,
            );
        }
        if report.indexed_blocks > 0 && self.index.query_store().is_none() {
            let mut blocks_since_persist = self.blocks_since_persist.lock().map_err(|_| {
                nuls_api_bridge::NativeServiceError::internal(
                    "state checkpoint lock is unavailable",
                )
            })?;
            *blocks_since_persist =
                blocks_since_persist.saturating_add(u64::from(report.indexed_blocks));
            let mut last_tip = self.last_persisted_source_tip.lock().map_err(|_| {
                nuls_api_bridge::NativeServiceError::internal(
                    "state checkpoint lock is unavailable",
                )
            })?;
            let reorg_at_same_height = last_tip.as_ref().is_some_and(|(height, hash)| {
                *height == report.source_best_height && hash != &report.source_best_hash
            });
            let mut last_attempt = self.last_checkpoint_attempt.lock().map_err(|_| {
                nuls_api_bridge::NativeServiceError::internal("checkpoint timer is unavailable")
            })?;
            let should_persist = reorg_at_same_height
                || last_attempt.is_none_or(|attempt| {
                    attempt.elapsed() >= STATE_CHECKPOINT_MIN_INTERVAL
                        && (last_tip.is_none()
                            || *blocks_since_persist >= STATE_CHECKPOINT_BLOCK_INTERVAL)
                });
            if should_persist {
                *last_attempt = Some(std::time::Instant::now());
                if let Some(state_store) = &self.state_store {
                    match state_store.save(&self.index) {
                        Ok(()) => self
                            .sync_status
                            .record_checkpoint(report.indexed_height, true),
                        Err(error) => {
                            self.sync_status
                                .record_checkpoint(report.indexed_height, false);
                            eprintln!(
                                "{SERVICE_NAME}: checkpoint failed for {}: {error}",
                                self.chain_key
                            );
                            return Ok(report);
                        }
                    }
                }
                *last_tip = Some((report.source_best_height, report.source_best_hash.clone()));
                *blocks_since_persist = 0;
            }
        }
        Ok(report)
    }
}

fn main() {
    if let Err(error) = run() {
        eprintln!("{SERVICE_NAME}: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if args
        .iter()
        .any(|argument| argument == "--help" || argument == "-h")
    {
        println!(
            "{SERVICE_NAME} --listen 127.0.0.1:19090 [--chain-key mars-testnet | --manifest /etc/nuls-service-api/chains.json] [--state-file /var/lib/nuls-service-api/state.json | --database-url-env NULS_SERVICE_API_DATABASE_URL --state-namespace explorer-prod | --query-database-url-env QUERY_URL_ENV --query-read-database-url-env QUERY_READ_URL_ENV --state-namespace explorer-prod] [--import-state-file snapshot.zst | --finalize-import] [--bootstrap chain-key:height] [--max-receipts 200] [--poll-interval-seconds 5 --poll-max-blocks 128] [--backfill-blocks 128 [--backfill-only]] [--migrate-state-store | --migrate-query-store --migration-database-url-env NULS_SERVICE_API_MIGRATION_DATABASE_URL --state-namespace explorer-prod]"
        );
        return Ok(());
    }
    let listen = value(&args, "--listen")
        .unwrap_or("127.0.0.1:19090")
        .parse::<SocketAddr>()
        .map_err(|_| "--listen must be an IP socket address".to_owned())?;
    if !listen.ip().is_loopback() {
        return Err(
            "--listen must use a loopback address until a hardened edge is configured".to_owned(),
        );
    }
    if value(&args, "--manifest").is_some() && value(&args, "--chain-key").is_some() {
        return Err("--manifest and --chain-key cannot be combined".to_owned());
    }
    let bootstrap_heights = bootstrap_heights(&args)?;
    let max_receipts = value(&args, "--max-receipts")
        .map(parse_max_receipts)
        .transpose()?
        .unwrap_or(200);
    let backfill_blocks = value(&args, "--backfill-blocks")
        .map(parse_poll_max_blocks)
        .transpose()?;
    let backfill_only = args.iter().any(|argument| argument == "--backfill-only");
    if backfill_only && backfill_blocks.is_none() {
        return Err("--backfill-only requires --backfill-blocks".to_owned());
    }
    let polling = value(&args, "--poll-interval-seconds")
        .map(parse_poll_interval)
        .transpose()?
        .map(|interval| {
            Ok::<PollConfig, String>(PollConfig {
                interval,
                max_blocks: value(&args, "--poll-max-blocks")
                    .map(parse_poll_max_blocks)
                    .transpose()?
                    .unwrap_or(128),
                max_receipts,
            })
        })
        .transpose()?;
    let migrate_snapshot = args
        .iter()
        .any(|argument| argument == "--migrate-state-store");
    let migrate_query_store = args
        .iter()
        .any(|argument| argument == "--migrate-query-store");
    if migrate_snapshot && migrate_query_store {
        return Err(
            "--migrate-state-store and --migrate-query-store cannot be combined".to_owned(),
        );
    }
    if migrate_query_store {
        return migrate_query_store_schema(&args);
    }
    let query_store = configured_query_store(&args)?;
    let state_store_config = if query_store.is_some() {
        if value(&args, "--state-file").is_some()
            || value(&args, "--database-url-env").is_some()
            || migrate_snapshot
        {
            return Err("query storage cannot be combined with snapshot storage".into());
        }
        None
    } else {
        state_store_config(&args)?
    };
    if migrate_snapshot {
        return migrate_state_store(state_store_config);
    }
    let finalize_import_only = args.iter().any(|arg| arg == "--finalize-import");
    if finalize_import_only && value(&args, "--import-state-file").is_some() {
        return Err("--finalize-import cannot be combined with --import-state-file".into());
    }
    if value(&args, "--import-state-file").is_some() || finalize_import_only {
        if polling.is_some() || !bootstrap_heights.is_empty() || backfill_blocks.is_some() {
            return Err("offline import cannot start polling or bootstrap".into());
        }
        let store = query_store
            .as_ref()
            .ok_or("--import-state-file requires --query-database-url-env")?;
        let manifests = load_chain_manifests(std::path::Path::new(
            value(&args, "--manifest").ok_or("import requires --manifest")?,
        ))?;
        let index = CanonicalIndex::with_query_store(Arc::clone(store));
        let mut keys = std::collections::BTreeSet::new();
        for manifest in manifests {
            store
                .register_chain(&manifest)
                .map_err(|_| "import chain registration failed")?;
            index
                .upsert_native_asset(
                    &manifest.key,
                    manifest.identity.expected_chain_id,
                    &manifest.identity.native_asset.symbol,
                    manifest.identity.native_asset.decimals,
                )
                .map_err(|_| "native import metadata failed")?;
            keys.insert(manifest.key);
        }
        if let Some(path) = value(&args, "--import-state-file") {
            let report = nuls_service_api::snapshot_import::import_snapshot(
                std::path::Path::new(path),
                store,
                &keys,
            )?;
            for chain in &report.chains {
                store
                    .finalize_assets(chain)
                    .map_err(|_| "asset migration finalization failed")?;
            }
            println!(
                "{}",
                serde_json::to_string(&report).map_err(|_| "import report serialization failed")?
            );
        } else {
            // Resume only the checked SQL finalization after an interrupted
            // import. Never skip continuity/body validation or publish reads.
            for chain in keys {
                let summary = store.finish_import(&chain).map_err(|error| {
                    eprintln!("import final validation failed: code={:?}", error.code);
                    "import continuity and coverage validation failed"
                })?;
                store
                    .finalize_assets(&chain)
                    .map_err(|_| "asset migration finalization failed")?;
                println!("import validated: chain={chain} blocks={} transactions={}; publication remains recovering", summary.canonical_block_count, summary.canonical_transaction_count);
            }
        }
        return Ok(());
    }
    let setup = match value(&args, "--manifest") {
        Some(path) => runtime_from_manifests(
            load_chain_manifests(std::path::Path::new(path))?,
            &bootstrap_heights,
            max_receipts,
            polling,
            backfill_blocks,
            configured_state_store(state_store_config)?,
            query_store,
        )?,
        None => {
            if !bootstrap_heights.is_empty() {
                return Err("--bootstrap requires --manifest".to_owned());
            }
            if polling.is_some() {
                return Err("--poll-interval-seconds requires --manifest".to_owned());
            }
            if backfill_blocks.is_some() {
                return Err("--backfill-blocks requires --manifest".to_owned());
            }
            if state_store_config.is_some() || query_store.is_some() {
                return Err("durable state storage requires --manifest".to_owned());
            }
            let config = ServiceConfig::new(
                listen,
                value(&args, "--chain-key").unwrap_or("mars-testnet"),
            )?;
            RuntimeSetup {
                runtime: ServiceRuntime::unconfigured(config.chain_key)?,
                pollers: Vec::new(),
            }
        }
    };
    if backfill_only {
        println!("{SERVICE_NAME} asset backfill completed");
        return Ok(());
    }
    let runtime = setup.runtime;
    let listener = TcpListener::bind(listen).map_err(|error| format!("bind service: {error}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|error| format!("configure listener: {error}"))?;
    println!(
        "{SERVICE_NAME} ready: listen={}",
        listener.local_addr().map_err(|error| error.to_string())?
    );

    let stopping = Arc::new(AtomicBool::new(false));
    let active_connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let signal = Arc::clone(&stopping);
    ctrlc::set_handler(move || signal.store(true, Ordering::Relaxed))
        .map_err(|error| format!("install signal handler: {error}"))?;
    for poller in setup.pollers {
        let polling = polling.expect("pollers are created only when polling is configured");
        if let Some(store) = poller.index.query_store().cloned() {
            let chain = poller.chain_key.clone();
            let declarations = poller.token_declarations.clone();
            let source = poller.worker.source().clone();
            let index = Arc::clone(&poller.index);
            let expected_chain_id = poller.worker.verified_chain_id();
            let stop = Arc::clone(&stopping);
            thread::spawn(move || {
                let receipt_worker = expected_chain_id.and_then(|chain_id| {
                    IngestionWorker::new_verified(chain.clone(), chain_id, source.clone(), index)
                        .ok()
                });
                let mut replay_cursor = None;
                while !stop.load(Ordering::Relaxed) {
                    if store.publication_ready(&chain).unwrap_or(false) {
                        if let Some(worker) = &receipt_worker {
                            if worker.repair_missing_vm_receipts(8, 200).is_err() {
                                eprintln!("bounded receipt repair deferred; historical coverage remains incomplete");
                            }
                        }
                        // Freeze the registry while a bounded history pass is
                        // active. Resume is fenced to its canonical anchor and
                        // branch; a reorg or changed attestation restarts safely.
                        if replay_cursor.is_none()
                            && nuls_service_api::asset_runtime::refresh_if_due(
                                &store,
                                &chain,
                                &declarations,
                                &source,
                            )
                            .is_err()
                        {
                            eprintln!("asset reconciliation deferred; durable canonical writer unaffected");
                        }
                        match nuls_service_api::asset_runtime::replay_verified_custom_history_from(
                            &store,
                            &chain,
                            replay_cursor.as_ref(),
                        ) {
                            Ok(report) => replay_cursor = report.next_cursor,
                            Err(_) => {
                                replay_cursor = None;
                                eprintln!("bounded asset history replay deferred; coverage remains incomplete");
                            }
                        }
                    }
                    for _ in 0..60 {
                        if stop.load(Ordering::Relaxed) {
                            return;
                        }
                        thread::sleep(Duration::from_secs(1));
                    }
                }
            });
        }
        let stopping = Arc::clone(&stopping);
        thread::spawn(move || run_poller(poller, polling.interval, stopping));
    }
    while !stopping.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                let Some(permit) = ConnectionPermit::acquire(&active_connections) else {
                    drop(stream);
                    continue;
                };
                let runtime = runtime.clone();
                if thread::Builder::new()
                    .name("explorer-query".into())
                    .spawn(move || {
                        let _permit = permit;
                        let _ = handle(stream, &runtime);
                    })
                    .is_err()
                {
                    // Spawn consumes/drops the closure (and its permit/socket)
                    // on failure. Never log OS diagnostics or panic the API.
                    eprintln!("query worker admission failed; listener remains available");
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20))
            }
            Err(error) => return Err(format!("accept service request: {error}")),
        }
    }
    Ok(())
}

fn state_store_config(args: &[String]) -> Result<Option<StateStoreConfig>, String> {
    match (
        value(args, "--state-file"),
        value(args, "--database-url-env"),
        value(args, "--state-namespace"),
    ) {
        (Some(_), Some(_), _) => {
            Err("--state-file and --database-url-env cannot be combined".to_owned())
        }
        (Some(_), None, Some(_)) => Err("--state-namespace requires --database-url-env".to_owned()),
        (Some(path), None, None) => Ok(Some(StateStoreConfig::File(path.to_owned()))),
        (None, Some(environment_name), Some(deployment_namespace)) => {
            if !is_environment_name(environment_name) {
                return Err("--database-url-env must be an uppercase environment name".to_owned());
            }
            if !is_state_namespace(deployment_namespace) {
                return Err("--state-namespace must contain lowercase letters, digits, hyphens, or underscores".to_owned());
            }
            Ok(Some(StateStoreConfig::PostgresUrlEnv {
                environment_name: environment_name.to_owned(),
                deployment_namespace: deployment_namespace.to_owned(),
            }))
        }
        (None, Some(_), None) => Err("--database-url-env requires --state-namespace".to_owned()),
        (None, None, Some(_)) => Err("--state-namespace requires --database-url-env".to_owned()),
        (None, None, None) => Ok(None),
    }
}

fn configured_query_store(args: &[String]) -> Result<Option<Arc<PgQueryStore>>, String> {
    let Some(env) = value(args, "--query-database-url-env") else {
        if value(args, "--query-read-database-url-env").is_some()
            || value(args, "--import-state-file").is_some()
            || args.iter().any(|arg| arg == "--finalize-import")
        {
            return Err("query options require --query-database-url-env".into());
        }
        return Ok(None);
    };
    if value(args, "--state-file").is_some()
        || value(args, "--database-url-env").is_some()
        || value(args, "--manifest").is_none()
    {
        return Err("query mode requires a manifest and cannot use snapshot storage".into());
    }
    if !is_environment_name(env) {
        return Err("query database environment name is invalid".into());
    }
    let namespace =
        value(args, "--state-namespace").ok_or("query store requires --state-namespace")?;
    if !is_state_namespace(namespace) {
        return Err("query store namespace is invalid".into());
    }
    let url = std::env::var(env).map_err(|_| "query database environment is not set")?;
    let reader = if let Some(name) = value(args, "--query-read-database-url-env") {
        if !is_environment_name(name) {
            return Err("query reader environment name is invalid".into());
        }
        std::env::var(name).map_err(|_| "query reader environment is not set")?
    } else {
        url.clone()
    };
    Ok(Some(Arc::new(PgQueryStore::connect_with_read_role(
        &url, &reader, namespace,
    )?)))
}

fn configured_state_store(
    config: Option<StateStoreConfig>,
) -> Result<Option<Arc<dyn CanonicalStateStore>>, String> {
    match config {
        Some(StateStoreConfig::File(path)) => FileStateStore::new(path)
            .map(|store| Arc::new(store) as Arc<dyn CanonicalStateStore>)
            .map(Some),
        Some(StateStoreConfig::PostgresUrlEnv {
            environment_name,
            deployment_namespace,
        }) => {
            let database_url = std::env::var(&environment_name).map_err(|_| {
                "--database-url-env references an environment variable that is not set".to_owned()
            })?;
            PostgresSnapshotStore::connect(&database_url, &deployment_namespace)
                .map(|store| Arc::new(store) as Arc<dyn CanonicalStateStore>)
                .map(Some)
        }
        None => Ok(None),
    }
}

fn migrate_state_store(config: Option<StateStoreConfig>) -> Result<(), String> {
    match config {
        Some(StateStoreConfig::PostgresUrlEnv {
            environment_name,
            deployment_namespace: _,
        }) => {
            let database_url = std::env::var(&environment_name).map_err(|_| {
                "--database-url-env references an environment variable that is not set".to_owned()
            })?;
            PostgresSnapshotStore::migrate(&database_url)?;
            println!("{SERVICE_NAME} PostgreSQL snapshot store migration completed");
            Ok(())
        }
        Some(StateStoreConfig::File(_)) => {
            Err("--migrate-state-store requires --database-url-env".to_owned())
        }
        None => Err("--migrate-state-store requires --database-url-env".to_owned()),
    }
}

fn migrate_query_store_schema(args: &[String]) -> Result<(), String> {
    if value(args, "--database-url-env").is_some() || value(args, "--state-file").is_some() {
        return Err(
            "--migrate-query-store requires only --migration-database-url-env, not snapshot storage"
                .to_owned(),
        );
    }
    let environment_name = value(args, "--migration-database-url-env")
        .ok_or_else(|| "--migrate-query-store requires --migration-database-url-env".to_owned())?;
    if !is_environment_name(environment_name) {
        return Err(
            "--migration-database-url-env must be an uppercase environment name".to_owned(),
        );
    }
    let namespace = value(args, "--state-namespace")
        .ok_or_else(|| "--migrate-query-store requires --state-namespace".to_owned())?;
    if !is_state_namespace(namespace) {
        return Err(
            "--state-namespace must contain lowercase letters, digits, hyphens, or underscores"
                .to_owned(),
        );
    }
    let database_url = std::env::var(environment_name).map_err(|_| {
        "--migration-database-url-env references an environment variable that is not set".to_owned()
    })?;
    migrate_postgres_query_store(&database_url)?;
    println!("{SERVICE_NAME} PostgreSQL query-store migration completed");
    Ok(())
}

fn is_environment_name(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().enumerate().all(|(index, byte)| match index {
            0 => byte.is_ascii_uppercase(),
            _ => byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_',
        })
}

fn is_state_namespace(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'_'
        })
}

fn runtime_from_manifests(
    manifests: Vec<nuls_service_api::ChainManifest>,
    bootstrap_heights: &BTreeMap<String, u64>,
    max_receipts: usize,
    polling: Option<PollConfig>,
    backfill_blocks: Option<u32>,
    state_store: Option<Arc<dyn CanonicalStateStore>>,
    query_store: Option<Arc<PgQueryStore>>,
) -> Result<RuntimeSetup, String> {
    let manifest_keys = manifests
        .iter()
        .map(|manifest| manifest.key.as_str())
        .collect::<std::collections::BTreeSet<_>>();
    if bootstrap_heights
        .keys()
        .any(|chain_key| !manifest_keys.contains(chain_key.as_str()))
    {
        return Err("--bootstrap references a chain absent from --manifest".to_owned());
    }
    if backfill_blocks.is_some() && polling.is_none() {
        return Err("--backfill-blocks requires polling to be configured".to_owned());
    }

    let shared_index = match (&state_store, &query_store) {
        (_, Some(store)) => Arc::new(CanonicalIndex::with_query_store(Arc::clone(store))),
        (Some(store), _) => Arc::new(store.load()?.unwrap_or_default()),
        (None, _) => Arc::new(CanonicalIndex::default()),
    };
    let mut registrations = Vec::with_capacity(manifests.len());
    let mut pollers = Vec::new();
    let mut bootstrapped = false;
    for manifest in manifests {
        let index = Arc::clone(&shared_index);
        if let Some(store) = index.query_store() {
            store
                .register_chain(&manifest)
                .map_err(|_| "query chain registration failed")?;
        }
        index
            .upsert_native_asset(
                &manifest.key,
                manifest.identity.expected_chain_id,
                &manifest.identity.native_asset.symbol,
                manifest.identity.native_asset.decimals,
            )
            .map_err(|_| "native asset metadata could not be indexed".to_owned())?;
        let restored_indexed_data = index
            .summary(&manifest.key)
            .ok()
            .and_then(|summary| summary.observed_height)
            .is_some();
        // Bootstrap is for fresh stores only. Replaying height 1 into a
        // recovered canonical view can displace the entire later branch.
        let bootstrap_height = bootstrap_heights
            .get(&manifest.key)
            .copied()
            .filter(|_| !restored_indexed_data);
        let sync_status = Arc::new(nuls_service_api::ChainSyncStatus::new(polling.is_some()));
        let mut worker = if bootstrap_height.is_some() || polling.is_some() {
            Some(private_worker(&manifest, Arc::clone(&index))?)
        } else {
            None
        };
        if !manifest.token_declarations.is_empty() {
            let worker = worker.as_ref().ok_or_else(|| {
                "token declarations require a configured private ingestion source".to_owned()
            })?;
            seed_declared_tokens(&manifest, worker, &index)?;
        }
        let restored_indexed_data = index
            .summary(&manifest.key)
            .ok()
            .and_then(|summary| summary.observed_height)
            .is_some();
        let mut data_mode = if index.query_store().is_some() {
            ServiceDataMode::PostgresIndexed
        } else {
            match bootstrap_height {
                // A durable canonical snapshot is a valid read-only source while
                // the private upstream is unavailable. It must remain explicit
                // and non-polling; live freshness is not inferred from it.
                None if restored_indexed_data && polling.is_none() => {
                    ServiceDataMode::MemoryIndexed
                }
                None => ServiceDataMode::NotConfigured,
                Some(height) => {
                    bootstrapped = true;
                    let worker = worker
                        .as_ref()
                        .expect("a bootstrap always constructs a verified worker");
                    let finality = finality_for_height(
                        &manifest.finality,
                        worker
                            .verified_chain_info()
                            .expect("verified workers retain the probed chain info"),
                        height,
                    );
                    worker
                        .ingest_height(height, finality, max_receipts)
                        .map_err(|error| {
                            format!(
                                "private nuls-api bootstrap ingestion failed: {}",
                                error.message
                            )
                        })?;
                    sync_status.record_success(
                        worker
                            .verified_chain_info()
                            .expect("verified workers retain the probed chain info")
                            .best_height,
                        &worker
                            .verified_chain_info()
                            .expect("verified workers retain the probed chain info")
                            .best_hash,
                        Some(height),
                    );
                    ServiceDataMode::MemoryIndexed
                }
            }
        };
        if let Some(backfill_blocks) = backfill_blocks {
            let config = polling.expect("backfill validation requires polling");
            let worker = worker
                .as_ref()
                .expect("backfill requires a verified polling worker");
            let report = worker
                .sync_to_tip(
                    u64::from(backfill_blocks),
                    backfill_blocks.saturating_add(1),
                    config.max_receipts,
                    |chain_info, height| {
                        finality_for_height(&manifest.finality, chain_info, height)
                    },
                )
                .map_err(|_| "private nuls-api asset backfill failed".to_owned())?;
            if report.indexed_blocks > 0 {
                if let Some(state_store) = &state_store {
                    state_store
                        .save(&index)
                        .map_err(|_| "asset backfill state could not be saved".to_owned())?;
                }
            }
            if report.source_tip_reconciled {
                sync_status.record_success(
                    report.source_best_height,
                    &report.source_best_hash,
                    report.indexed_height,
                );
                data_mode = if index.query_store().is_some() {
                    ServiceDataMode::PostgresIndexed
                } else {
                    ServiceDataMode::MemoryIndexed
                };
            }
        }
        let cache_through_source = worker.as_ref().map(|worker| worker.source().clone());
        if let Some(config) = polling {
            pollers.push(ChainPoller {
                chain_key: manifest.key.clone(),
                reorg_lookback: u64::from(manifest.finality.confirmations).max(1),
                finality: manifest.finality.clone(),
                worker: worker
                    .take()
                    .expect("polling always constructs a verified worker"),
                index: Arc::clone(&index),
                state_store: state_store.clone(),
                sync_status: Arc::clone(&sync_status),
                max_blocks: config.max_blocks,
                max_receipts: config.max_receipts,
                token_declarations: manifest.token_declarations.clone(),
                last_persisted_source_tip: Mutex::new(None),
                blocks_since_persist: Mutex::new(0),
                last_checkpoint_attempt: Mutex::new(None),
            });
        }
        registrations.push(ServiceChainRegistration {
            manifest,
            index,
            data_mode,
            sync_status,
            source: cache_through_source,
        });
    }
    if bootstrapped {
        if let Some(state_store) = &state_store {
            state_store.save(&shared_index)?;
        }
    }
    Ok(RuntimeSetup {
        runtime: ServiceRuntime::from_registrations(registrations)?,
        pollers,
    })
}

fn seed_declared_tokens(
    manifest: &nuls_service_api::ChainManifest,
    worker: &IngestionWorker<NulsApiHttpSource>,
    index: &Arc<CanonicalIndex>,
) -> Result<(), String> {
    for token in &manifest.token_declarations {
        let contract = token.contract.clone();
        let code = worker.source().contract_code(&contract).map_err(|_| {
            format!(
                "declared {} token contract is not deployed: {}",
                token.vm_type, contract
            )
        })?;
        if code.vm_type.as_deref() != Some(token.vm_type.as_str()) {
            return Err(format!(
                "declared token VM does not match deployed contract {}: expected {}, got {}",
                contract,
                token.vm_type,
                code.vm_type.as_deref().unwrap_or("unknown")
            ));
        }
        index
            .upsert_contract_code(&manifest.key, code)
            .map_err(|_| "declared contract cache could not be stored")?;
        // EVM tokens are discovered from their canonical Transfer event. When
        // the event-derived asset is already present, apply the declaration
        // directly so startup does not fan out metadata probes for legacy
        // EVM assets. A missing EVM event is allowed to be discovered later.
        if token.vm_type == "evm" {
            let _ = index.update_vm_token_metadata(
                &manifest.key,
                &contract,
                &token.vm_type,
                &token.name,
                &token.symbol,
                token.decimals,
                Some(token.supply.clone()),
            );
            continue;
        }
        let holders = std::collections::BTreeMap::new();
        index
            .observe_vm_token_snapshot(
                &manifest.key,
                &contract,
                &token.vm_type,
                token.decimals,
                &token.supply,
                holders,
            )
            .map_err(|_| format!("declared token could not be indexed: {contract}"))?;
        index
            .update_vm_token_metadata(
                &manifest.key,
                &contract,
                &token.vm_type,
                &token.name,
                &token.symbol,
                token.decimals,
                Some(token.supply.clone()),
            )
            .map_err(|_| format!("declared token metadata could not be indexed: {contract}"))?;
    }
    Ok(())
}

fn private_worker(
    manifest: &nuls_service_api::ChainManifest,
    index: Arc<CanonicalIndex>,
) -> Result<IngestionWorker<NulsApiHttpSource>, String> {
    let api_base_url = std::env::var(&manifest.endpoints.api_base_url_env).map_err(|_| {
        "a configured bootstrap or polling chain requires its private API URL environment variable"
            .to_owned()
    })?;
    let auth_token = manifest
        .endpoints
        .api_auth_token_env
        .as_ref()
        .map(|environment_name| {
            std::env::var(environment_name).map_err(|_| {
                "a configured bootstrap or polling chain requires its private API authentication token"
                    .to_owned()
            })
        })
        .transpose()?;
    let source = NulsApiHttpSource::new(&api_base_url, auth_token)
        .map_err(|_| "private nuls-api source configuration is invalid".to_owned())?;
    let concurrency = std::env::var("NULS_SERVICE_API_INGEST_CONCURRENCY")
        .ok()
        .map(|value| {
            value
                .parse::<usize>()
                .map_err(|_| "ingestion concurrency must be an integer".to_owned())
        })
        .transpose()?
        .unwrap_or(8);
    IngestionWorker::new_verified(
        manifest.key.clone(),
        manifest.identity.expected_chain_id,
        source,
        index,
    )
    .map_err(|_| "private nuls-api chain identity probe failed".to_owned())?
    .with_fetch_concurrency(concurrency)
    .map_err(|_| "ingestion concurrency must be between 1 and 16".to_owned())
}

fn bootstrap_heights(args: &[String]) -> Result<BTreeMap<String, u64>, String> {
    let mut heights = BTreeMap::new();
    for index in args
        .iter()
        .enumerate()
        .filter_map(|(index, argument)| (argument == "--bootstrap").then_some(index))
    {
        let value = args
            .get(index + 1)
            .ok_or_else(|| "--bootstrap requires chain-key:height".to_owned())?;
        let (chain_key, height) = value
            .split_once(':')
            .ok_or_else(|| "--bootstrap requires chain-key:height".to_owned())?;
        if !nuls_service_api::is_valid_chain_key(chain_key) {
            return Err("--bootstrap chain key is invalid".to_owned());
        }
        let height = height
            .parse::<u64>()
            .map_err(|_| "--bootstrap height is invalid".to_owned())?;
        if heights.insert(chain_key.to_owned(), height).is_some() {
            return Err("--bootstrap chain keys must be unique".to_owned());
        }
    }
    Ok(heights)
}

fn parse_max_receipts(value: &str) -> Result<usize, String> {
    let max_receipts = value
        .parse::<usize>()
        .map_err(|_| "--max-receipts must be an integer".to_owned())?;
    if max_receipts > 2_000 {
        return Err("--max-receipts cannot exceed 2000".to_owned());
    }
    Ok(max_receipts)
}

fn parse_poll_interval(value: &str) -> Result<Duration, String> {
    let seconds = value
        .parse::<u64>()
        .map_err(|_| "--poll-interval-seconds must be an integer".to_owned())?;
    if !(1..=3_600).contains(&seconds) {
        return Err("--poll-interval-seconds must be between 1 and 3600".to_owned());
    }
    Ok(Duration::from_secs(seconds))
}

fn parse_poll_max_blocks(value: &str) -> Result<u32, String> {
    let max_blocks = value
        .parse::<u32>()
        .map_err(|_| "--poll-max-blocks must be an integer".to_owned())?;
    if !(1..=MAX_POLL_BLOCKS).contains(&max_blocks) {
        return Err(format!(
            "--poll-max-blocks must be between 1 and {MAX_POLL_BLOCKS}"
        ));
    }
    Ok(max_blocks)
}

fn finality_for_height(
    policy: &nuls_service_api::manifest::ChainFinality,
    chain_info: &ChainInfo,
    height: u64,
) -> IndexFinality {
    match policy.mode.as_str() {
        "instant" => IndexFinality::Finalized,
        "pbft" if height <= chain_info.consensus_confirmed_height => IndexFinality::Finalized,
        "pbft" if height <= chain_info.network_confirmed_height => IndexFinality::Safe,
        "confirmations"
            if chain_info.best_height.saturating_sub(height) >= u64::from(policy.confirmations) =>
        {
            IndexFinality::Finalized
        }
        _ => IndexFinality::Observed,
    }
}

fn run_poller(poller: ChainPoller, interval: Duration, stopping: Arc<AtomicBool>) {
    let mut consecutive_failures = 0_u32;
    while !stopping.load(Ordering::Relaxed) {
        let delay = match poller.poll_once() {
            Ok(report) => {
                consecutive_failures = 0;
                if report.source_tip_reconciled {
                    interval
                } else {
                    Duration::from_millis(100)
                }
            }
            Err(error) => {
                poller.sync_status.record_failure();
                consecutive_failures = consecutive_failures.saturating_add(1);
                eprintln!(
                    "{SERVICE_NAME}: ingestion poll failed for chain {}: code={:?} message={} height={:?}",
                    poller.chain_key,
                    error.code,
                    error.message,
                    error.requested_height,
                );
                poll_retry_delay(interval, consecutive_failures)
            }
        };
        wait_for_stop(&stopping, delay);
    }
}

fn poll_retry_delay(interval: Duration, consecutive_failures: u32) -> Duration {
    let exponent = consecutive_failures.saturating_sub(1).min(8);
    interval
        .saturating_mul(1_u32 << exponent)
        .min(MAX_POLL_RETRY_DELAY)
}

fn wait_for_stop(stopping: &AtomicBool, duration: Duration) {
    let mut remaining = duration;
    while !remaining.is_zero() && !stopping.load(Ordering::Relaxed) {
        let slice = remaining.min(Duration::from_millis(100));
        thread::sleep(slice);
        remaining = remaining.saturating_sub(slice);
    }
}

fn handle(mut stream: TcpStream, runtime: &ServiceRuntime) -> Result<(), String> {
    stream
        .set_read_timeout(Some(CONNECTION_TIMEOUT))
        .and_then(|_| stream.set_write_timeout(Some(CONNECTION_TIMEOUT)))
        .map_err(|_| "configure request timeout".to_owned())?;
    let request_bytes = read_request_headers(&mut stream)?;
    let request =
        std::str::from_utf8(&request_bytes).map_err(|_| "request is not UTF-8".to_owned())?;
    let request_line = request.lines().next().unwrap_or_default();
    let method = request_line.split_whitespace().next().unwrap_or_default();
    let target = request_line.split_whitespace().nth(1).unwrap_or_default();
    let public_response = route_public_request(runtime, method, target);
    let status = format!(
        "{} {}",
        public_response.status,
        public_response.reason_phrase()
    );
    let body = public_response.body;
    let response = format!(
        "HTTP/1.1 {status}\r\ncontent-type: application/json; charset=utf-8\r\ncache-control: no-store\r\nx-content-type-options: nosniff\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len(),
    );
    stream
        .write_all(response.as_bytes())
        .map_err(|error| format!("write response: {error}"))?;
    Ok(())
}

fn read_request_headers(stream: &mut TcpStream) -> Result<Vec<u8>, String> {
    let mut request = Vec::with_capacity(1024);
    let mut buffer = [0_u8; 1024];
    loop {
        let read = match stream.read(&mut buffer) {
            Ok(0) => return Err("request closed before headers".to_owned()),
            Ok(read) => read,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                return Err("request header timed out".to_owned())
            }
            Err(_) => return Err("read request".to_owned()),
        };
        if request.len().saturating_add(read) > MAX_REQUEST_HEADER_BYTES {
            return Err("request headers exceed the service limit".to_owned());
        }
        request.extend_from_slice(&buffer[..read]);
        if request.windows(4).any(|window| window == b"\r\n\r\n") {
            return Ok(request);
        }
    }
}

fn value<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter()
        .position(|argument| argument == name)
        .and_then(|index| args.get(index + 1))
        .map(String::as_str)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_admission_is_bounded_and_drop_releases_capacity() {
        let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let permits = (0..MAX_CONCURRENT_CONNECTIONS)
            .map(|_| ConnectionPermit::acquire(&active).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(active.load(Ordering::Relaxed), MAX_CONCURRENT_CONNECTIONS);
        assert!(ConnectionPermit::acquire(&active).is_none());
        assert_eq!(active.load(Ordering::Relaxed), MAX_CONCURRENT_CONNECTIONS);
        drop(permits);
        assert_eq!(active.load(Ordering::Relaxed), 0);
        assert!(ConnectionPermit::acquire(&active).is_some());
        assert_eq!(active.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn panicking_handler_does_not_leak_connection_admission() {
        let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let permit = ConnectionPermit::acquire(&active).unwrap();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _permit = permit;
            panic!("test-only handler panic");
        }));
        assert!(result.is_err());
        assert_eq!(active.load(Ordering::Relaxed), 0);
    }

    fn chain_info() -> ChainInfo {
        ChainInfo {
            api_version: "v1".to_owned(),
            chain_id: 2,
            best_height: 100,
            best_hash: "aa".to_owned(),
            consensus_confirmed_height: 95,
            network_confirmed_height: 97,
            execution_light: false,
        }
    }

    fn policy(mode: &str, confirmations: u32) -> nuls_service_api::manifest::ChainFinality {
        nuls_service_api::manifest::ChainFinality {
            mode: mode.to_owned(),
            confirmations,
        }
    }

    #[test]
    fn finality_comes_from_the_manifest_and_verified_chain_tip() {
        let info = chain_info();
        assert_eq!(
            finality_for_height(&policy("confirmations", 12), &info, 88),
            IndexFinality::Finalized
        );
        assert_eq!(
            finality_for_height(&policy("confirmations", 12), &info, 89),
            IndexFinality::Observed
        );
        assert_eq!(
            finality_for_height(&policy("pbft", 0), &info, 95),
            IndexFinality::Finalized
        );
        assert_eq!(
            finality_for_height(&policy("pbft", 0), &info, 96),
            IndexFinality::Safe
        );
    }

    #[test]
    fn polling_arguments_are_bounded_and_need_a_manifest() {
        assert_eq!(parse_poll_interval("1").unwrap(), Duration::from_secs(1));
        assert!(parse_poll_interval("0").is_err());
        assert!(parse_poll_interval("3601").is_err());
        assert_eq!(parse_poll_max_blocks("128").unwrap(), 128);
        assert!(parse_poll_max_blocks("0").is_err());
        assert!(parse_poll_max_blocks("5001").is_err());
    }

    #[test]
    fn durable_store_arguments_are_mutually_exclusive_and_secret_safe() {
        let file = vec!["--state-file".to_owned(), "/tmp/state.json".to_owned()];
        assert_eq!(
            state_store_config(&file).unwrap(),
            Some(StateStoreConfig::File("/tmp/state.json".to_owned()))
        );
        let database = vec![
            "--database-url-env".to_owned(),
            "NULS_SERVICE_API_DATABASE_URL".to_owned(),
            "--state-namespace".to_owned(),
            "explorer-test".to_owned(),
        ];
        assert_eq!(
            state_store_config(&database).unwrap(),
            Some(StateStoreConfig::PostgresUrlEnv {
                environment_name: "NULS_SERVICE_API_DATABASE_URL".to_owned(),
                deployment_namespace: "explorer-test".to_owned(),
            })
        );
        let invalid = vec![
            "--database-url-env".to_owned(),
            "database_url".to_owned(),
            "--state-namespace".to_owned(),
            "explorer-test".to_owned(),
        ];
        assert!(state_store_config(&invalid).is_err());
        let both = vec![
            "--state-file".to_owned(),
            "/tmp/state.json".to_owned(),
            "--database-url-env".to_owned(),
            "NULS_SERVICE_API_DATABASE_URL".to_owned(),
            "--state-namespace".to_owned(),
            "explorer-test".to_owned(),
        ];
        assert!(state_store_config(&both).is_err());
    }

    #[test]
    fn offline_query_operations_require_explicit_query_storage() {
        for argument in [
            "--finalize-import",
            "--query-read-database-url-env",
            "--import-state-file",
        ] {
            let args = vec![argument.to_owned(), "unused".to_owned()];
            assert_eq!(
                configured_query_store(&args).err().as_deref(),
                Some("query options require --query-database-url-env")
            );
        }
    }

    #[test]
    fn query_store_migration_uses_a_separate_ddl_environment_contract() {
        let snapshot_url = vec![
            "--migrate-query-store".to_owned(),
            "--database-url-env".to_owned(),
            "NULS_SERVICE_API_DATABASE_URL".to_owned(),
            "--state-namespace".to_owned(),
            "explorer-test".to_owned(),
        ];
        assert!(migrate_query_store_schema(&snapshot_url).is_err());

        let invalid_namespace = vec![
            "--migrate-query-store".to_owned(),
            "--migration-database-url-env".to_owned(),
            "NULS_SERVICE_API_MIGRATION_DATABASE_URL".to_owned(),
            "--state-namespace".to_owned(),
            "Explorer-Test".to_owned(),
        ];
        assert!(migrate_query_store_schema(&invalid_namespace).is_err());
    }

    #[test]
    fn polling_retries_back_off_with_a_hard_ceiling() {
        assert_eq!(
            poll_retry_delay(Duration::from_secs(2), 1),
            Duration::from_secs(2)
        );
        assert_eq!(
            poll_retry_delay(Duration::from_secs(2), 3),
            Duration::from_secs(8)
        );
        assert_eq!(
            poll_retry_delay(Duration::from_secs(60), 20),
            MAX_POLL_RETRY_DELAY
        );
    }
}
