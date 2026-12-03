//! Normalized, incremental PostgreSQL index. No snapshot is loaded or written.
//!
//! Requires main-owned migrations 001/002. JSON is limited to individual raw
//! records; canonical membership, ordering, counters and activity are SQL rows.
//! ContractRecord's historical hash set is deliberately empty; transaction_count
//! is an SQL aggregate, never a hydrated collection of historical hashes.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard, TryLockError};
use std::time::{Duration, Instant};

use nuls_api_bridge::{
    AccountView, BlockView, ContractCodeView, ContractStorageView, NativeErrorCode, NativeResult,
    NativeServiceError, PageRequest, ReceiptView,
};
use postgres::{
    config::Host, types::Type, Client, Config, GenericClient, IsolationLevel, NoTls, Row,
};
use serde::{de::DeserializeOwned, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    ChainIndexSummary, ChainManifest, ContractRecord, IndexFinality, IndexedBlock,
    IndexedTransaction, ServicePage,
};

const READ_CLIENTS: usize = 3;
const MAX_RECORD_BYTES: usize = 16 * 1024 * 1024;
const MAX_BLOCK_BYTES: usize = 32 * 1024 * 1024;
const MAX_PAGE_BYTES: usize = 64 * 1024 * 1024;
const MAX_TRANSACTIONS: usize = 10_000;
const MAX_LOGS: usize = 10_000;
const MAX_REORG_BLOCKS: usize = 10_000;
const MAX_IMPORT_BATCH: usize = 1_024;
const LOCK_NAMESPACE: i32 = 60_494;
const WAIT: Duration = Duration::from_secs(5);

// A block detail is a single-statement point read: block and ordered transaction
// payloads share one PostgreSQL snapshot and one request/response round trip.
// The bounded inner query preserves the 10,000-transaction response ceiling.
const BLOCK_BY_HASH_SQL: &str = "SELECT b.hash,b.block_payload,b.finality,t.transaction_count, \
    t.transaction_payloads \
    FROM explorer.nuls_service_api_blocks b \
    LEFT JOIN LATERAL ( \
      SELECT count(*) AS transaction_count, \
             array_agg(q.transaction_payload ORDER BY q.transaction_index) AS transaction_payloads \
      FROM (SELECT i.transaction_index,i.transaction_payload \
        FROM explorer.nuls_service_api_transaction_inclusions i \
        WHERE i.deployment_namespace=b.deployment_namespace AND i.chain_key=b.chain_key \
          AND i.block_hash=b.hash AND i.canonical \
        ORDER BY i.transaction_index LIMIT 10001) q \
    ) t ON TRUE \
    WHERE b.deployment_namespace=$1 AND b.chain_key=$2 AND b.hash=$3 AND b.canonical";
const BLOCK_BY_HEIGHT_SQL: &str = "SELECT b.hash,b.block_payload,b.finality,t.transaction_count, \
    t.transaction_payloads \
    FROM explorer.nuls_service_api_blocks b \
    LEFT JOIN LATERAL ( \
      SELECT count(*) AS transaction_count, \
             array_agg(q.transaction_payload ORDER BY q.transaction_index) AS transaction_payloads \
      FROM (SELECT i.transaction_index,i.transaction_payload \
        FROM explorer.nuls_service_api_transaction_inclusions i \
        WHERE i.deployment_namespace=b.deployment_namespace AND i.chain_key=b.chain_key \
          AND i.block_hash=b.hash AND i.canonical \
        ORDER BY i.transaction_index LIMIT 10001) q \
    ) t ON TRUE \
    WHERE b.deployment_namespace=$1 AND b.chain_key=$2 \
      AND b.height=$3::text::numeric AND b.canonical";
// Hydrate every block on one page with one bounded indexed query instead of
// issuing a transaction-inclusion query per block. The lateral LIMIT retains
// the per-block transaction ceiling; the running byte budget includes one
// crossing record so Rust can reject oversized pages without returning an
// incomplete result.
const BLOCK_PAGE_TRANSACTIONS_SQL: &str = "WITH requested AS MATERIALIZED ( \
    SELECT block_hash,page_order FROM unnest($3::text[]) WITH ORDINALITY AS p(block_hash,page_order) \
), ranked AS MATERIALIZED ( \
    SELECT p.page_order,i.block_hash,i.transaction_index,i.transaction_payload, \
           row_number() OVER (PARTITION BY p.page_order ORDER BY i.transaction_index) AS block_position \
    FROM requested p CROSS JOIN LATERAL ( \
      SELECT x.block_hash,x.transaction_index,x.transaction_payload \
      FROM explorer.nuls_service_api_transaction_inclusions x \
      WHERE x.deployment_namespace=$1 AND x.chain_key=$2 AND x.block_hash=p.block_hash AND x.canonical \
      ORDER BY x.transaction_index LIMIT 10001 \
    ) i \
), sized AS MATERIALIZED ( \
    SELECT page_order,block_hash,transaction_index,transaction_payload,block_position, \
           sum(coalesce(octet_length(transaction_payload),0)::numeric) OVER ( \
             ORDER BY page_order,transaction_index ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW \
           ) AS page_payload_bytes \
    FROM ranked \
) \
SELECT block_hash,block_position,transaction_payload FROM sized \
WHERE page_payload_bytes <= $4::numeric ORDER BY page_order,transaction_index";

/// One dashboard MVCC snapshot; finalities are keyed by canonical block hash.
pub type DashboardSnapshotWithFinalities = (
    ChainIndexSummary,
    ServicePage<IndexedBlock>,
    ServicePage<IndexedTransaction>,
    BTreeMap<String, IndexFinality>,
);

/// One transaction-page MVCC snapshot and its bounded block-finality map.
pub type TransactionPageWithFinalities = (
    ServicePage<IndexedTransaction>,
    BTreeMap<String, IndexFinality>,
);

/// Share one instance using Arc. It owns three read sessions and one dedicated
/// writer session. Dropping it releases the namespace session advisory lock.
pub struct PgQueryStore {
    namespace: String,
    config: Config,
    read_config: Config,
    reconciliation_required: AtomicBool,
    readiness_fences: Mutex<BTreeMap<String, ReadinessFence>>,
    writer: Mutex<Client>,
    readers: Mutex<Vec<Client>>,
    available: Condvar,
}

impl std::fmt::Debug for PgQueryStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PgQueryStore { sessions: private, read_capacity: 3 }")
    }
}

struct ReadLease<'a> {
    store: &'a PgQueryStore,
    client: Option<Client>,
}

impl Drop for ReadLease<'_> {
    fn drop(&mut self) {
        if let Some(client) = self.client.take() {
            if let Ok(mut readers) = bounded_lock(&self.store.readers) {
                readers.push(client);
                self.store.available.notify_one();
            }
        }
    }
}

struct Cursor {
    height: String,
    key: String,
}

#[derive(Clone)]
struct ReadinessFence {
    writer_epoch: i64,
    writer_pid: i32,
    postmaster_epoch: String,
}

struct PreparedBlock {
    block: BlockView,
    payload: String,
    transactions: Vec<(usize, nuls_api_bridge::TransactionView, String)>,
    receipts: Vec<(ReceiptView, String)>,
}

impl PgQueryStore {
    /// No DDL and no recovery of historical rows. Local sockets/loopback only,
    /// matching the existing service's private NoTLS database boundary.
    pub fn connect(url: &str, namespace: &str) -> Result<Self, String> {
        Self::connect_with_read_role(url, url, namespace)
    }

    /// Optional SELECT-only reader credentials. Both URLs must target the
    /// same local database/cluster and the same checksummed schema.
    pub fn connect_with_read_role(
        writer_url: &str,
        reader_url: &str,
        namespace: &str,
    ) -> Result<Self, String> {
        if namespace.is_empty()
            || namespace.len() > 96
            || !namespace
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return Err("query store namespace is invalid".into());
        }
        let config = local_config(writer_url)?;
        let read_config = local_config(reader_url)?;
        let mut writer = configured_client(&config)?;
        verify_schema(&mut writer)?;
        acquire_ownership(&mut writer, namespace)?;
        invalidate_publication(&mut writer, namespace)
            .map_err(|_| "query store publication reset failed")?;
        let identity = database_identity(&mut writer)?;
        let mut readers = Vec::with_capacity(READ_CLIENTS);
        for _ in 0..READ_CLIENTS {
            let mut reader = configured_client(&read_config)?;
            verify_schema(&mut reader)?;
            if database_identity(&mut reader)? != identity {
                return Err(
                    "query store read and write roles must target the same database".into(),
                );
            }
            readers.push(reader);
        }
        Ok(Self {
            namespace: namespace.into(),
            config,
            read_config,
            reconciliation_required: AtomicBool::new(true),
            readiness_fences: Mutex::new(BTreeMap::new()),
            writer: Mutex::new(writer),
            readers: Mutex::new(readers),
            available: Condvar::new(),
        })
    }

    pub(crate) fn namespace(&self) -> &str {
        &self.namespace
    }

    fn writer_session(&self) -> NativeResult<MutexGuard<'_, Client>> {
        let mut writer = bounded_lock(&self.writer)?;
        if session_dead(&mut writer) {
            self.reconciliation_required.store(true, Ordering::Release);
            let mut replacement = configured_client(&self.config).map_err(|_| unavailable())?;
            verify_schema(&mut replacement).map_err(|_| unavailable())?;
            // Never resume on a new session without reacquiring ownership.
            acquire_ownership(&mut replacement, &self.namespace).map_err(|_| unavailable())?;
            invalidate_publication(&mut replacement, &self.namespace)?;
            *writer = replacement;
        }
        Ok(writer)
    }

    pub(crate) fn with_writer<T>(
        &self,
        f: impl FnOnce(&mut postgres::Transaction<'_>) -> NativeResult<T>,
    ) -> NativeResult<T> {
        let mut writer = self.writer_session()?;
        let mut tx = writer
            .build_transaction()
            .isolation_level(IsolationLevel::Serializable)
            .start()
            .map_err(db_error)?;
        let value = f(&mut tx)?;
        tx.commit().map_err(db_error)?;
        Ok(value)
    }

    /// Explicit offline maintenance only. The serving writer's five-second
    /// statement budget is unchanged outside this transaction. This is not a
    /// public HTTP operation and must be wired only to the trusted import CLI.
    /// Migration credentials need SET permission on temp_file_limit; fixture
    /// administrators may use a local PostgreSQL superuser.
    pub(crate) fn with_import_writer<T>(
        &self,
        chain: &str,
        f: impl FnOnce(&mut postgres::Transaction<'_>) -> NativeResult<T>,
    ) -> NativeResult<T> {
        check_chain(chain)?;
        self.with_writer(|tx| {
            let authorized: bool = tx
                .query_one(
                    "SELECT current_user='explorer_migration' OR \
                EXISTS(SELECT 1 FROM pg_roles WHERE rolname=current_user AND rolsuper)",
                    &[],
                )
                .map_err(db_error)?
                .get(0);
            if !authorized {
                return Err(NativeServiceError {
                    code: NativeErrorCode::Unauthorized,
                    message: "offline import finalization requires migration credentials".into(),
                    requested_height: None,
                    available_from: None,
                    retryable: false,
                });
            }
            self.require_import(tx, chain)?;
            tx.batch_execute(
                "SET LOCAL statement_timeout='20min'; SET LOCAL temp_file_limit='8GB';",
            )
            .map_err(db_error)?;
            let value = f(tx)?;
            self.require_import(tx, chain)?;
            Ok(value)
        })
    }

    /// Aggregate staged historical effects once, using the authoritative
    /// finalized cut already validated by finish_import. This never publishes
    /// ready; main must still validate coverage and reconcile the source fence.
    pub fn finalize_assets(&self, chain: &str) -> NativeResult<()> {
        self.with_import_writer(chain, |tx| {
            let row = tx.query_one("SELECT finalized_height::text,canonical_head_height::text FROM explorer.nuls_service_api_chain_sync_state \
                WHERE deployment_namespace=$1 AND chain_key=$2", &[&self.namespace, &chain]).map_err(db_error)?;
            let head = optional_number(&row, 1)?.ok_or_else(|| conflict("finish core import before asset finalization"))?;
            let finalized = optional_number(&row, 0)?.unwrap_or(0);
            if finalized > head { return Err(conflict("finalized cut exceeds the canonical import head")); }
            crate::postgres_assets::finalize_asset_import(tx, &self.namespace, chain, finalized)?;
            // Defensive postcondition for future helpers: never allow this
            // maintenance transaction itself to turn publication ready.
            self.require_import(tx, chain)?;
            Ok(())
        })
    }

    pub(crate) fn with_read<T>(
        &self,
        f: impl FnOnce(&mut postgres::Transaction<'_>) -> NativeResult<T>,
    ) -> NativeResult<T> {
        let mut lease = self.read_lease()?;
        let client = lease.client.as_mut().ok_or_else(unavailable)?;
        // BEGIN itself drives the socket. Healthy readers need no extra
        // SELECT 1 round-trip and never borrow the writer session.
        let mut operation = Some(f);
        for attempt in 0..2 {
            if client.is_closed() {
                self.recover_reader(client)?;
            }
            let error = {
                match client
                    .build_transaction()
                    .isolation_level(IsolationLevel::RepeatableRead)
                    .read_only(true)
                    .start()
                {
                    Ok(mut tx) => {
                        let value = operation.take().ok_or_else(unavailable)?(&mut tx)?;
                        tx.commit().map_err(db_error)?;
                        return Ok(value);
                    }
                    Err(error) => error,
                }
            };
            // Retry only a disconnected BEGIN, never a failed query/body or
            // a statement timeout. Recovery still revokes publication.
            if attempt == 0 && connection_lost(&error) {
                self.recover_reader(client)?;
            } else {
                return Err(db_error(error));
            }
        }
        Err(unavailable())
    }

    fn read_lease(&self) -> NativeResult<ReadLease<'_>> {
        let readers = bounded_lock(&self.readers)?;
        let (mut readers, timeout) = self
            .available
            .wait_timeout_while(readers, WAIT, |readers| readers.is_empty())
            .map_err(|_| unavailable())?;
        if timeout.timed_out() && readers.is_empty() {
            return Err(unavailable());
        }
        let client = readers.pop().ok_or_else(unavailable)?;
        drop(readers);
        Ok(ReadLease {
            store: self,
            client: Some(client),
        })
    }

    /// Only for one fixed SELECT: PostgreSQL provides one statement snapshot
    /// without explicit BEGIN/COMMIT. Multi-query reads still use with_read.
    /// No live result is cached and a disconnected SELECT can only be retried
    /// after the existing schema/ownership/reconciliation recovery fence.
    fn with_point_read<T>(
        &self,
        mut f: impl FnMut(&mut Client) -> Result<T, postgres::Error>,
    ) -> NativeResult<T> {
        let mut lease = self.read_lease()?;
        let client = lease.client.as_mut().ok_or_else(unavailable)?;
        for attempt in 0..2 {
            if client.is_closed() {
                self.recover_reader(client)?;
            }
            match f(client) {
                Ok(value) => return Ok(value),
                Err(error) if attempt == 0 && connection_lost(&error) => {
                    self.recover_reader(client)?;
                }
                Err(error) => return Err(db_error(error)),
            }
        }
        Err(unavailable())
    }

    fn recover_reader(&self, client: &mut Client) -> NativeResult<()> {
        self.reconciliation_required.store(true, Ordering::Release);
        let mut replacement = configured_client(&self.read_config).map_err(|_| unavailable())?;
        verify_schema(&mut replacement).map_err(|_| unavailable())?;
        // Cold recovery only: preserve ownership/schema checks and require a
        // current source reconciliation after any lost read session.
        let mut writer = self.writer_session()?;
        if database_identity(&mut replacement).map_err(|_| unavailable())?
            != database_identity(&mut writer).map_err(|_| unavailable())?
        {
            return Err(unavailable());
        }
        invalidate_publication(&mut writer, &self.namespace)?;
        *client = replacement;
        Ok(())
    }

    pub fn register_chain(&self, manifest: &ChainManifest) -> NativeResult<()> {
        manifest
            .validate()
            .map_err(|_| invalid("chain manifest is invalid"))?;
        // Pin the operational contract, not presentation or mutable token
        // declarations. No environment value is ever resolved or serialized.
        let contract = serde_json::json!({
            "expectedChainId": manifest.identity.expected_chain_id,
            "nativeAsset": {
                "symbol": manifest.identity.native_asset.symbol,
                "decimals": manifest.identity.native_asset.decimals,
            },
            "adapter": manifest.adapter,
            "finality": {
                "mode": manifest.finality.mode,
                "confirmations": manifest.finality.confirmations,
            },
            "capabilities": manifest.capabilities,
            "privateEnvironmentNames": {
                "apiBaseUrlEnv": manifest.endpoints.api_base_url_env,
                "apiAuthTokenEnv": manifest.endpoints.api_auth_token_env,
            },
        });
        let fingerprint = format!("{:x}", Sha256::digest(encode(&contract)?.as_bytes()));
        let finality = serde_json::json!({"mode": manifest.finality.mode,
            "confirmations": manifest.finality.confirmations})
        .to_string();
        let capabilities = encode(&manifest.capabilities)?;
        let mut writer = self.writer_session()?;
        let mut tx = writer
            .build_transaction()
            .isolation_level(IsolationLevel::Serializable)
            .start()
            .map_err(db_error)?;
        let old = tx
            .query_opt(
                "SELECT manifest_fingerprint FROM explorer.nuls_service_api_chains \
            WHERE deployment_namespace=$1 AND chain_key=$2 FOR UPDATE",
                &[&self.namespace, &manifest.key],
            )
            .map_err(db_error)?;
        if let Some(old) = old {
            if old.get::<_, String>(0) != fingerprint {
                // A one-time, proof-preserving upgrade of the earlier Debug
                // format requires the exact original manifest. Changed legacy
                // manifests cannot be safely repinned from a hash alone.
                let legacy = format!("{:x}", Sha256::digest(format!("{manifest:?}").as_bytes()));
                if old.get::<_, String>(0) != legacy {
                    return Err(conflict("registered chain operational contract changed; legacy pins require the original manifest for upgrade"));
                }
                tx.execute("UPDATE explorer.nuls_service_api_chains SET manifest_fingerprint=$3,updated_at=now() \
                    WHERE deployment_namespace=$1 AND chain_key=$2", &[&self.namespace, &manifest.key, &fingerprint]).map_err(db_error)?;
            }
        } else {
            tx.execute("INSERT INTO explorer.nuls_service_api_chains \
                (deployment_namespace,chain_key,manifest_fingerprint,adapter_id,expected_chain_id,finality_policy,capabilities,status) \
                VALUES ($1,$2,$3,$4,$5,$6::text::jsonb,$7::text::jsonb,'active')",
                &[&self.namespace, &manifest.key, &fingerprint, &manifest.adapter,
                  &i32::from(manifest.identity.expected_chain_id), &finality, &capabilities]).map_err(db_error)?;
        }
        // A new process must reconcile independently of the previous ready bit.
        tx.execute("INSERT INTO explorer.nuls_service_api_chain_sync_state \
            (deployment_namespace,chain_key,publication_state,writer_epoch,writer_heartbeat_at) \
            VALUES ($1,$2,'recovering',1,now()) ON CONFLICT (deployment_namespace,chain_key) \
            DO UPDATE SET publication_state='recovering',writer_epoch=explorer.nuls_service_api_chain_sync_state.writer_epoch+1,writer_heartbeat_at=now()",
            &[&self.namespace, &manifest.key]).map_err(db_error)?;
        tx.commit().map_err(db_error)
    }

    /// Add the original type-15 input omitted by older private projections.
    /// The caller has independently checked the source block/RPC commitment.
    /// SQL rechecks canonical identity and permits no other fact to change.
    pub(crate) fn hydrate_creation_input(
        &self,
        chain: &str,
        height: u64,
        block_hash: &str,
        position: usize,
        transaction: &nuls_api_bridge::TransactionView,
    ) -> NativeResult<bool> {
        self.with_writer(|tx| {
            self.hydrate_creation_input_in(tx, chain, (height, block_hash, position), transaction)
        })
    }

    /// Same monotonic repair inside an existing canonical-anchor transaction.
    /// Historical registration must commit the checked input and its binding
    /// together, rather than expose half a repair across a branch change.
    pub(crate) fn hydrate_creation_input_in(
        &self,
        tx: &mut postgres::Transaction<'_>,
        chain: &str,
        context: (u64, &str, usize),
        transaction: &nuls_api_bridge::TransactionView,
    ) -> NativeResult<bool> {
        let (height, block_hash, position) = context;
        check_chain(chain)?;
        let hash = native_hash(block_hash)?;
        let mut candidate = transaction.clone();
        normalize_transaction(&mut candidate)?;
        if candidate.block_hash.as_deref() != Some(&hash) || candidate.block_height != Some(height)
        {
            return Err(conflict("creation input source inclusion differs"));
        }
        let position =
            i32::try_from(position).map_err(|_| invalid("creation position exceeds bound"))?;
        let payload = encode(&candidate)?;
        tx.query_one(
            "SELECT publication_generation FROM explorer.nuls_service_api_chain_sync_state \
                WHERE deployment_namespace=$1 AND chain_key=$2 FOR UPDATE",
            &[&self.namespace, &chain],
        )
        .map_err(db_error)?;
        let row = tx.query_opt("SELECT i.transaction_payload FROM explorer.nuls_service_api_transaction_inclusions i \
                JOIN explorer.nuls_service_api_blocks b ON b.deployment_namespace=i.deployment_namespace \
                AND b.chain_key=i.chain_key AND b.hash=i.block_hash \
                WHERE i.deployment_namespace=$1 AND i.chain_key=$2 AND i.block_hash=$3 AND i.transaction_hash=$4 \
                AND i.canonical AND b.canonical AND b.height=$5::text::numeric AND i.block_height=b.height \
                AND i.transaction_index=$6 AND i.transaction_type=15 FOR UPDATE OF i",
                &[&self.namespace,&chain,&hash,&candidate.hash,&height.to_string(),&position]).map_err(db_error)?
                .ok_or_else(|| conflict("creation input canonical inclusion changed"))?;
        let mut prior: nuls_api_bridge::TransactionView = decode(
            &row.get::<_, Option<String>>(0)
                .ok_or_else(|| conflict("creation input prior payload is missing"))?,
        )?;
        normalize_transaction(&mut prior)?;
        if prior == candidate {
            return Ok(false);
        }
        if !creation_input_enrichment(&prior, &candidate) {
            return Err(conflict("creation input hydration changed another fact"));
        }
        tx.execute("UPDATE explorer.nuls_service_api_transaction_inclusions SET transaction_payload=$5 \
                WHERE deployment_namespace=$1 AND chain_key=$2 AND block_hash=$3 AND transaction_hash=$4",
                &[&self.namespace,&chain,&hash,&candidate.hash,&payload]).map_err(db_error)?;
        tx.execute(
            "UPDATE explorer.nuls_service_api_chain_sync_state \
                SET publication_generation=publication_generation+1,updated_at=now() \
                WHERE deployment_namespace=$1 AND chain_key=$2",
            &[&self.namespace, &chain],
        )
        .map_err(db_error)?;
        Ok(true)
    }

    pub fn commit_block(
        &self,
        chain: &str,
        block: BlockView,
        finality: IndexFinality,
        receipts: Vec<ReceiptView>,
    ) -> NativeResult<()> {
        self.write_block(chain, prepare(block, receipts)?, finality, false)
    }

    /// Unordered, resumable import. Rows remain unpublished/recovering. Existing
    /// conflicting canonical heights are rejected, not silently overwritten.
    pub fn import_block(
        &self,
        chain: &str,
        block: BlockView,
        finality: IndexFinality,
        receipts: Vec<ReceiptView>,
    ) -> NativeResult<()> {
        self.write_block(chain, prepare(block, receipts)?, finality, true)
    }

    /// Stream an unordered import without collecting history. Each item is a
    /// bounded atomic commit. A failed stream resumes safely with duplicates.
    pub fn import_blocks<I>(&self, chain: &str, blocks: I) -> NativeResult<u64>
    where
        I: IntoIterator<Item = (BlockView, IndexFinality, Vec<ReceiptView>)>,
    {
        let mut count = 0_u64;
        for (block, finality, receipts) in blocks {
            self.import_block(chain, block, finality, receipts)?;
            count = count.checked_add(1).ok_or_else(unavailable)?;
        }
        Ok(count)
    }

    /// COPY a bounded batch of canonical block facts in arbitrary hash order.
    /// No asset application, counter recount or parent walk occurs per block.
    /// Transactions may arrive in a separate stream; publication stays closed.
    pub fn import_blocks_batch(
        &self,
        chain: &str,
        blocks: &[(BlockView, IndexFinality)],
    ) -> NativeResult<u64> {
        check_chain(chain)?;
        check_batch(blocks.len())?;
        let mut remaining = MAX_PAGE_BYTES;
        charge_bytes(&blocks, &mut remaining)?;
        let mut prepared = Vec::with_capacity(blocks.len());
        let mut hashes = HashSet::new();
        let mut heights = HashSet::new();
        for (block, finality) in blocks {
            // Header and transaction streams are separate in the legacy JSON.
            // Preserve declared body availability while staging membership;
            // finish_import refuses incomplete available bodies before use.
            let mut input = block.clone();
            let body = input.body_available;
            if input.transactions.is_none() {
                input.body_available = false;
            }
            let mut block = prepare(input, Vec::new())?;
            block.block.body_available = body;
            if body
                && block.block.transaction_hashes.len()
                    != block.block.header.transaction_count as usize
            {
                return Err(conflict("import block membership count is inconsistent"));
            }
            block.payload = encode(&block.block)?;
            if !hashes.insert(block.block.header.hash.clone())
                || !heights.insert(block.block.header.height)
            {
                return Err(invalid("import batch contains duplicate block identity"));
            }
            prepared.push((block, *finality));
        }
        self.with_writer(|tx| {
            self.require_import(tx, chain)?;
            tx.batch_execute("SET LOCAL statement_timeout='60s';").map_err(db_error)?;
            tx.batch_execute("CREATE TEMP TABLE nuls_pg_blocks_stage \
                (LIKE explorer.nuls_service_api_blocks INCLUDING DEFAULTS) ON COMMIT DROP").map_err(db_error)?;
            {
                let mut copy = tx.copy_in("COPY nuls_pg_blocks_stage \
                    (deployment_namespace,chain_key,hash,height,parent_hash,state_root,merkle_root,block_time,transaction_count,finality,body_available,source_api_version,block_payload) FROM STDIN").map_err(db_error)?;
                for (prepared, finality) in &prepared {
                    let block = &prepared.block;
                    copy_record(&mut copy, &[
                        Some(self.namespace.clone()), Some(chain.into()), Some(block.header.hash.clone()),
                        Some(block.header.height.to_string()), Some(block.header.parent_hash.clone()),
                        Some(block.header.state_root.clone()), Some(block.header.merkle_root.clone()),
                        Some(block.header.time.to_string()), Some(block.header.transaction_count.to_string()),
                        Some(finality_name(*finality).into()), Some(block.body_available.to_string()),
                        Some(crate::RAW_API_VERSION.into()), Some(prepared.payload.clone()),
                    ])?;
                }
                copy.finish().map_err(db_error)?;
            }
            tx.batch_execute("ANALYZE pg_temp.nuls_pg_blocks_stage").map_err(db_error)?;
            // Split the disjunction: each check must seek its own identity
            // index, not compare each batch against the entire history.
            let conflict_found: bool = tx.query_one("SELECT \
                EXISTS(SELECT 1 FROM nuls_pg_blocks_stage s JOIN explorer.nuls_service_api_blocks b \
                    ON b.deployment_namespace=s.deployment_namespace AND b.chain_key=s.chain_key AND b.height=s.height AND b.canonical \
                    WHERE b.hash<>s.hash) \
                OR EXISTS(SELECT 1 FROM nuls_pg_blocks_stage s JOIN explorer.nuls_service_api_blocks b \
                    ON b.deployment_namespace=s.deployment_namespace AND b.chain_key=s.chain_key AND b.hash=s.hash \
                    WHERE b.block_payload::jsonb->'header' IS DISTINCT FROM s.block_payload::jsonb->'header')", &[]).map_err(db_error)?.get(0);
            if conflict_found { return Err(conflict("import block identity conflicts with stored facts")); }
            let count = tx.execute("INSERT INTO explorer.nuls_service_api_blocks \
                (deployment_namespace,chain_key,hash,height,parent_hash,state_root,merkle_root,block_time,transaction_count,canonical,finality,body_available,source_api_version,block_payload) \
                SELECT deployment_namespace,chain_key,hash,height,parent_hash,state_root,merkle_root,block_time,transaction_count,true,finality,body_available,source_api_version,block_payload \
                FROM nuls_pg_blocks_stage ON CONFLICT (deployment_namespace,chain_key,hash) DO UPDATE SET canonical=true, \
                finality=CASE WHEN explorer.nuls_service_api_blocks.finality='finalized' OR EXCLUDED.finality='finalized' THEN 'finalized' \
                    WHEN explorer.nuls_service_api_blocks.finality='safe' OR EXCLUDED.finality='safe' THEN 'safe' ELSE 'observed' END, \
                block_payload=CASE WHEN explorer.nuls_service_api_blocks.body_available AND NOT EXCLUDED.body_available \
                    THEN explorer.nuls_service_api_blocks.block_payload ELSE EXCLUDED.block_payload END, \
                body_available=explorer.nuls_service_api_blocks.body_available OR EXCLUDED.body_available", &[]).map_err(db_error)?;
            // A body supplied with this stream is copied via the same batch
            // transaction; a header-only stream can use transactions_batch later.
            let transactions = prepared.iter().flat_map(|(b, _)| b.transactions.iter().map(|(_, t, _)|
                IndexedTransaction { chain_key: chain.into(), transaction: t.clone(), canonical: true, receipt: None })).collect::<Vec<_>>();
            if !transactions.is_empty() {
                self.copy_transactions(tx, chain, &transactions)?;
            }
            self.touch_import(tx, chain)?;
            Ok(count)
        })
    }

    /// COPY fork-local transaction payloads; immutable facts are checked before
    /// upsert. Input must be canonical and reference an already imported block.
    pub fn import_transactions_batch(
        &self,
        chain: &str,
        transactions: &[IndexedTransaction],
    ) -> NativeResult<u64> {
        check_chain(chain)?;
        check_batch(transactions.len())?;
        let mut remaining = MAX_PAGE_BYTES;
        charge_bytes(&transactions, &mut remaining)?;
        self.with_writer(|tx| {
            self.require_import(tx, chain)?;
            tx.batch_execute("SET LOCAL statement_timeout='60s';")
                .map_err(db_error)?;
            let count = self.copy_transactions(tx, chain, transactions)?;
            let receipts = transactions
                .iter()
                .filter_map(|t| t.receipt.clone())
                .collect::<Vec<_>>();
            if !receipts.is_empty() {
                self.copy_receipts(tx, chain, &receipts)?;
            }
            crate::postgres_assets::stage_asset_import_transactions(
                tx,
                &self.namespace,
                chain,
                transactions,
            )?;
            self.touch_import(tx, chain)?;
            Ok(count)
        })
    }

    fn copy_transactions(
        &self,
        tx: &mut postgres::Transaction<'_>,
        chain: &str,
        transactions: &[IndexedTransaction],
    ) -> NativeResult<u64> {
        tx.batch_execute("CREATE TEMP TABLE nuls_pg_transactions_stage (deployment_namespace TEXT NOT NULL,chain_key TEXT NOT NULL, \
            hash TEXT NOT NULL,transaction_type INTEGER NOT NULL,transaction_time NUMERIC(20,0) NOT NULL,size_bytes NUMERIC(20,0) NOT NULL, \
            block_hash TEXT NOT NULL,block_height NUMERIC(20,0) NOT NULL,transaction_index INTEGER,transaction_payload TEXT NOT NULL, \
            contract_address TEXT,vm_type TEXT,creator_address TEXT) ON COMMIT DROP").map_err(db_error)?;
        let mut seen = HashSet::new();
        {
            let mut copy = tx.copy_in("COPY nuls_pg_transactions_stage \
                (deployment_namespace,chain_key,hash,transaction_type,transaction_time,size_bytes,block_hash,block_height,transaction_payload,contract_address,vm_type,creator_address) FROM STDIN").map_err(db_error)?;
            for indexed in transactions {
                if indexed.chain_key != chain || !indexed.canonical {
                    return Err(invalid(
                        "transaction import requires chain-scoped canonical records",
                    ));
                }
                let mut raw = indexed.transaction.clone();
                normalize_transaction(&mut raw)?;
                let block_hash = raw
                    .block_hash
                    .clone()
                    .ok_or_else(|| invalid("import transaction has no block hash"))?;
                let height = raw
                    .block_height
                    .ok_or_else(|| invalid("import transaction has no block height"))?;
                if !seen.insert(raw.hash.clone()) {
                    return Err(invalid("import batch contains duplicate transaction"));
                }
                copy_record(
                    &mut copy,
                    &[
                        Some(self.namespace.clone()),
                        Some(chain.into()),
                        Some(raw.hash.clone()),
                        Some(raw.transaction_type.to_string()),
                        Some(raw.timestamp.to_string()),
                        Some(raw.size_bytes.to_string()),
                        Some(block_hash),
                        Some(height.to_string()),
                        Some(encode(&raw)?),
                        raw.contract_address.clone(),
                        raw.vm_type.clone(),
                        raw.inputs.first().map(|coin| coin.address.clone()),
                    ],
                )?;
            }
            copy.finish().map_err(db_error)?;
        }
        tx.execute("UPDATE nuls_pg_transactions_stage s SET transaction_index=(SELECT (h.ordinality-1)::integer \
            FROM jsonb_array_elements_text(b.block_payload::jsonb->'transaction_hashes') WITH ORDINALITY h(value,ordinality) WHERE h.value=s.hash) \
            FROM explorer.nuls_service_api_blocks b WHERE b.deployment_namespace=s.deployment_namespace AND b.chain_key=s.chain_key \
            AND b.hash=s.block_hash AND b.height=s.block_height AND b.canonical", &[]).map_err(db_error)?;
        let invalid: bool = tx.query_one("SELECT EXISTS(SELECT 1 FROM nuls_pg_transactions_stage s WHERE s.transaction_index IS NULL) \
            OR EXISTS(SELECT 1 FROM nuls_pg_transactions_stage s JOIN explorer.nuls_service_api_transactions t \
                ON t.deployment_namespace=s.deployment_namespace AND t.chain_key=s.chain_key AND t.hash=s.hash \
                WHERE (t.transaction_type,t.transaction_time,t.size_bytes) IS DISTINCT FROM (s.transaction_type,s.transaction_time,s.size_bytes)) \
            OR EXISTS(SELECT 1 FROM nuls_pg_transactions_stage s JOIN explorer.nuls_service_api_transaction_inclusions i \
                ON i.deployment_namespace=s.deployment_namespace AND i.chain_key=s.chain_key AND i.block_hash=s.block_hash AND i.transaction_hash=s.hash \
                WHERE i.transaction_payload IS NOT NULL AND i.transaction_payload::jsonb IS DISTINCT FROM s.transaction_payload::jsonb)", &[]).map_err(db_error)?.get(0);
        if invalid {
            return Err(conflict(
                "import transaction association or immutable fact is inconsistent",
            ));
        }
        tx.execute("INSERT INTO explorer.nuls_service_api_transactions \
            (deployment_namespace,chain_key,hash,transaction_type,transaction_time,size_bytes,source_api_version) \
            SELECT deployment_namespace,chain_key,hash,transaction_type,transaction_time,size_bytes,$1 FROM nuls_pg_transactions_stage ON CONFLICT DO NOTHING",
            &[&crate::RAW_API_VERSION]).map_err(db_error)?;
        let count = tx.execute("INSERT INTO explorer.nuls_service_api_transaction_inclusions \
            (deployment_namespace,chain_key,block_hash,transaction_hash,transaction_index,canonical,availability,block_height,transaction_payload,contract_address,vm_type,creator_address,transaction_type,transaction_time) \
            SELECT deployment_namespace,chain_key,block_hash,hash,transaction_index,true,'available',block_height,transaction_payload,contract_address,vm_type,creator_address,transaction_type,transaction_time \
            FROM nuls_pg_transactions_stage ON CONFLICT (deployment_namespace,chain_key,block_hash,transaction_hash) DO UPDATE SET canonical=true,availability='available', \
                transaction_payload=EXCLUDED.transaction_payload,contract_address=EXCLUDED.contract_address,vm_type=EXCLUDED.vm_type,creator_address=EXCLUDED.creator_address, \
                transaction_type=EXCLUDED.transaction_type,transaction_time=EXCLUDED.transaction_time", &[]).map_err(db_error)?;
        tx.execute("INSERT INTO explorer.nuls_service_api_address_activity \
            (deployment_namespace,chain_key,address,block_hash,transaction_hash,block_height) \
            SELECT DISTINCT s.deployment_namespace,s.chain_key,coin.value->>'address',s.block_hash,s.hash,s.block_height \
            FROM nuls_pg_transactions_stage s CROSS JOIN LATERAL jsonb_array_elements( \
                COALESCE(s.transaction_payload::jsonb->'inputs','[]'::jsonb) || COALESCE(s.transaction_payload::jsonb->'outputs','[]'::jsonb) || \
                COALESCE(s.transaction_payload::jsonb->'coinbase'->'outputs','[]'::jsonb)) coin(value) \
            WHERE coin.value->>'address' IS NOT NULL ON CONFLICT DO NOTHING", &[]).map_err(db_error)?;
        Ok(count)
    }

    pub fn import_receipts_batch(
        &self,
        chain: &str,
        receipts: &[ReceiptView],
    ) -> NativeResult<u64> {
        check_chain(chain)?;
        check_batch(receipts.len())?;
        let mut remaining = MAX_PAGE_BYTES;
        charge_bytes(&receipts, &mut remaining)?;
        self.with_writer(|tx| {
            self.require_import(tx, chain)?;
            tx.batch_execute("SET LOCAL statement_timeout='60s';")
                .map_err(db_error)?;
            let count = self.copy_receipts(tx, chain, receipts)?;
            self.touch_import(tx, chain)?;
            Ok(count)
        })
    }

    fn copy_receipts(
        &self,
        tx: &mut postgres::Transaction<'_>,
        chain: &str,
        receipts: &[ReceiptView],
    ) -> NativeResult<u64> {
        tx.batch_execute(
            "CREATE TEMP TABLE nuls_pg_receipts_stage \
                (LIKE explorer.nuls_service_api_receipts INCLUDING DEFAULTS) ON COMMIT DROP",
        )
        .map_err(db_error)?;
        let mut seen = HashSet::new();
        {
            let mut copy = tx.copy_in("COPY nuls_pg_receipts_stage \
                    (deployment_namespace,chain_key,block_hash,transaction_hash,success,gas_used,effective_gas_price,contract_address,log_count,availability,source_api_version,receipt_payload) FROM STDIN").map_err(db_error)?;
            for receipt in receipts {
                let mut receipt = receipt.clone();
                normalize_receipt(&mut receipt)?;
                if !seen.insert((receipt.block_hash.clone(), receipt.transaction_hash.clone())) {
                    return Err(invalid("import batch contains duplicate receipt"));
                }
                copy_record(
                    &mut copy,
                    &[
                        Some(self.namespace.clone()),
                        Some(chain.into()),
                        Some(receipt.block_hash.clone()),
                        Some(receipt.transaction_hash.clone()),
                        Some(receipt.success.to_string()),
                        Some(receipt.gas_used.to_string()),
                        Some(receipt.effective_gas_price.clone()),
                        receipt.contract_address.clone(),
                        Some(receipt.log_count.to_string()),
                        Some("available".into()),
                        Some(crate::RAW_API_VERSION.into()),
                        Some(encode(&receipt)?),
                    ],
                )?;
            }
            copy.finish().map_err(db_error)?;
        }
        let invalid: bool = tx.query_one("SELECT EXISTS(SELECT 1 FROM nuls_pg_receipts_stage s \
                LEFT JOIN explorer.nuls_service_api_transaction_inclusions i ON i.deployment_namespace=s.deployment_namespace AND i.chain_key=s.chain_key \
                AND i.block_hash=s.block_hash AND i.transaction_hash=s.transaction_hash AND i.canonical \
                WHERE i.transaction_hash IS NULL OR i.transaction_index<>(s.receipt_payload::jsonb->>'transaction_index')::integer \
                OR i.block_height<>(s.receipt_payload::jsonb->>'block_height')::numeric) \
                OR EXISTS(SELECT 1 FROM nuls_pg_receipts_stage s JOIN explorer.nuls_service_api_receipts r \
                    ON r.deployment_namespace=s.deployment_namespace AND r.chain_key=s.chain_key AND r.block_hash=s.block_hash AND r.transaction_hash=s.transaction_hash \
                    WHERE r.receipt_payload::jsonb IS DISTINCT FROM s.receipt_payload::jsonb)", &[]).map_err(db_error)?.get(0);
        if invalid {
            return Err(conflict(
                "import receipt does not match canonical inclusion",
            ));
        }
        let count = tx.execute("INSERT INTO explorer.nuls_service_api_receipts \
                (deployment_namespace,chain_key,block_hash,transaction_hash,success,gas_used,effective_gas_price,contract_address,log_count,availability,source_api_version,receipt_payload) \
                SELECT deployment_namespace,chain_key,block_hash,transaction_hash,success,gas_used,effective_gas_price,contract_address,log_count,availability,source_api_version,receipt_payload \
                FROM nuls_pg_receipts_stage ON CONFLICT DO NOTHING", &[]).map_err(db_error)?;
        tx.execute("INSERT INTO explorer.nuls_service_api_receipt_logs \
                (deployment_namespace,chain_key,block_hash,transaction_hash,log_index,address,topics,data_hex) \
                SELECT s.deployment_namespace,s.chain_key,s.block_hash,s.transaction_hash,(l.value->>'log_index')::numeric,l.value->>'address', \
                    ARRAY(SELECT jsonb_array_elements_text(l.value->'topics')),l.value->>'data_hex' \
                FROM nuls_pg_receipts_stage s CROSS JOIN LATERAL jsonb_array_elements(s.receipt_payload::jsonb->'logs') l(value) ON CONFLICT DO NOTHING", &[]).map_err(db_error)?;
        Ok(count)
    }

    fn require_import(&self, tx: &mut postgres::Transaction<'_>, chain: &str) -> NativeResult<()> {
        let row = tx
            .query_opt(
                "SELECT publication_state FROM explorer.nuls_service_api_chain_sync_state \
            WHERE deployment_namespace=$1 AND chain_key=$2 FOR UPDATE",
                &[&self.namespace, &chain],
            )
            .map_err(db_error)?
            .ok_or_else(|| invalid("chain is not registered"))?;
        if row.get::<_, String>(0) != "recovering" {
            return Err(conflict("import requires recovering publication state"));
        }
        Ok(())
    }

    fn touch_import(&self, tx: &mut postgres::Transaction<'_>, chain: &str) -> NativeResult<()> {
        tx.execute("UPDATE explorer.nuls_service_api_chain_sync_state SET publication_state='recovering', \
            reconciled_at=NULL,publication_generation=publication_generation+1,writer_heartbeat_at=now(),updated_at=now() \
            WHERE deployment_namespace=$1 AND chain_key=$2", &[&self.namespace, &chain]).map_err(db_error)?;
        Ok(())
    }

    fn write_block(
        &self,
        chain: &str,
        prepared: PreparedBlock,
        finality: IndexFinality,
        importing: bool,
    ) -> NativeResult<()> {
        check_chain(chain)?;
        let mut writer = self.writer_session()?;
        for attempt in 0..3 {
            let mut tx = writer
                .build_transaction()
                .isolation_level(IsolationLevel::Serializable)
                .start()
                .map_err(db_error)?;
            let result = self.apply_block(&mut tx, chain, &prepared, finality, importing);
            match result {
                Ok(()) => match tx.commit() {
                    Ok(()) => return Ok(()),
                    Err(error) if retryable_db(&error) && attempt < 2 => continue,
                    Err(error) => return Err(db_error(error)),
                },
                Err(error) if error.retryable && attempt < 2 => {
                    drop(tx);
                    continue;
                }
                Err(error) => return Err(error),
            }
        }
        Err(unavailable())
    }

    fn apply_block(
        &self,
        tx: &mut postgres::Transaction<'_>,
        chain: &str,
        prepared: &PreparedBlock,
        finality: IndexFinality,
        importing: bool,
    ) -> NativeResult<()> {
        let state = tx.query_opt("SELECT canonical_head_height::text,canonical_head_hash,publication_state \
            FROM explorer.nuls_service_api_chain_sync_state WHERE deployment_namespace=$1 AND chain_key=$2 FOR UPDATE",
            &[&self.namespace, &chain]).map_err(db_error)?.ok_or_else(|| invalid("chain is not registered"))?;
        if importing && state.get::<_, String>(2) != "recovering" {
            return Err(conflict("import requires recovering publication state"));
        }
        let block = &prepared.block;
        let height = block.header.height.to_string();
        let hash = &block.header.hash;
        let head_height = state
            .get::<_, Option<String>>(0)
            .map(|s| number(&s))
            .transpose()?;
        let existing = tx.query_opt("SELECT hash,finality,block_payload FROM explorer.nuls_service_api_blocks \
            WHERE deployment_namespace=$1 AND chain_key=$2 AND height=$3::text::numeric AND canonical FOR UPDATE",
            &[&self.namespace, &chain, &height]).map_err(db_error)?;
        let same = existing
            .as_ref()
            .is_some_and(|r| r.get::<_, String>(0) == *hash);
        if let Some(existing) = existing.as_ref().filter(|_| same) {
            let old: BlockView = decode(&record_payload(existing, 2)?)?;
            if old.header != block.header {
                return Err(conflict("immutable block header changed"));
            }
        }
        if importing && existing.is_some() && !same {
            return Err(conflict("import conflicts with canonical height"));
        }
        if !importing && !same && head_height.is_some() {
            let parent_height = block.header.height.saturating_sub(1).to_string();
            let parent = tx.query_opt("SELECT hash FROM explorer.nuls_service_api_blocks \
                WHERE deployment_namespace=$1 AND chain_key=$2 AND height=$3::text::numeric AND canonical",
                &[&self.namespace, &chain, &parent_height]).map_err(db_error)?;
            let sentinel_parent = block.header.height == 1
                && existing.as_ref().is_some_and(|row| {
                    row.get::<_, Option<String>>(2)
                        .and_then(|payload| decode::<BlockView>(&payload).ok())
                        .is_some_and(|prior| prior.header.parent_hash == block.header.parent_hash)
                });
            if !sentinel_parent
                && parent.is_none_or(|row| row.get::<_, String>(0) != block.header.parent_hash)
            {
                return Err(conflict("block does not extend the canonical parent"));
            }
        }
        let mut removed_blocks = 0_u64;
        let mut removed_transactions = 0_u64;
        let mut reorg = false;
        if existing.is_some() && !same && !importing {
            let finalized: bool = tx.query_one("SELECT EXISTS(SELECT 1 FROM explorer.nuls_service_api_blocks \
                WHERE deployment_namespace=$1 AND chain_key=$2 AND canonical AND height >= $3::text::numeric AND finality='finalized')",
                &[&self.namespace, &chain, &height]).map_err(db_error)?.get(0);
            if finalized {
                return Err(conflict("a finalized canonical block cannot be replaced"));
            }
            let orphaned = tx.query("SELECT hash FROM explorer.nuls_service_api_blocks \
                WHERE deployment_namespace=$1 AND chain_key=$2 AND canonical AND height >= $3::text::numeric \
                ORDER BY height DESC LIMIT 10001", &[&self.namespace, &chain, &height]).map_err(db_error)?;
            if orphaned.len() > MAX_REORG_BLOCKS {
                return Err(conflict("reorg exceeds bounded transition limit"));
            }
            let orphaned = orphaned
                .into_iter()
                .map(|r| r.get::<_, String>(0))
                .collect::<Vec<_>>();
            crate::postgres_assets::rollback_block_assets(tx, &self.namespace, chain, &orphaned)?;
            reorg = true;
            removed_transactions = tx.execute("UPDATE explorer.nuls_service_api_transaction_inclusions SET canonical=false \
                WHERE deployment_namespace=$1 AND chain_key=$2 AND canonical AND block_height >= $3::text::numeric",
                &[&self.namespace, &chain, &height]).map_err(db_error)?;
            removed_blocks = tx.execute("UPDATE explorer.nuls_service_api_blocks SET canonical=false \
                WHERE deployment_namespace=$1 AND chain_key=$2 AND canonical AND height >= $3::text::numeric",
                &[&self.namespace, &chain, &height]).map_err(db_error)?;
            let old_tip: String = state.get::<_, Option<String>>(1).ok_or_else(unavailable)?;
            let ancestor = block.header.height.saturating_sub(1).to_string();
            let depth =
                i32::try_from(removed_blocks).map_err(|_| invalid("reorg depth exceeds limit"))?;
            tx.execute("INSERT INTO explorer.nuls_service_api_reorg_events \
                (deployment_namespace,chain_key,common_ancestor_height,old_tip_hash,new_tip_hash,depth) \
                VALUES ($1,$2,$3::text::numeric,$4,$5,$6)",
                &[&self.namespace, &chain, &ancestor, &old_tip, &hash, &depth]).map_err(db_error)?;
        }
        let old_fact = tx
            .query_opt(
                "SELECT block_payload FROM explorer.nuls_service_api_blocks \
            WHERE deployment_namespace=$1 AND chain_key=$2 AND hash=$3",
                &[&self.namespace, &chain, &hash],
            )
            .map_err(db_error)?;
        let payload = if let Some(old) = old_fact {
            let old: BlockView = decode(&record_payload(&old, 0)?)?;
            if old.header != block.header {
                return Err(conflict("immutable block header changed"));
            }
            if old.body_available && !block.body_available {
                encode(&old)?
            } else {
                prepared.payload.clone()
            }
        } else {
            prepared.payload.clone()
        };
        let count = i32::try_from(block.header.transaction_count)
            .map_err(|_| invalid("transaction count exceeds limit"))?;
        let finality = finality_name(finality);
        tx.execute("INSERT INTO explorer.nuls_service_api_blocks \
            (deployment_namespace,chain_key,hash,height,parent_hash,state_root,merkle_root,block_time,transaction_count,canonical,finality,body_available,source_api_version,block_payload) \
            VALUES ($1,$2,$3,$4::text::numeric,$5,$6,$7,$8::text::numeric,$9,true,$10,$11,$12,$13) \
            ON CONFLICT (deployment_namespace,chain_key,hash) DO UPDATE SET canonical=true, \
            finality=CASE WHEN explorer.nuls_service_api_blocks.finality='finalized' OR EXCLUDED.finality='finalized' THEN 'finalized' \
                WHEN explorer.nuls_service_api_blocks.finality='safe' OR EXCLUDED.finality='safe' THEN 'safe' ELSE 'observed' END, \
            body_available=explorer.nuls_service_api_blocks.body_available OR EXCLUDED.body_available,block_payload=EXCLUDED.block_payload",
            &[&self.namespace, &chain, &hash, &height, &block.header.parent_hash, &block.header.state_root,
              &block.header.merkle_root, &block.header.time.to_string(), &count, &finality,
              &block.body_available, &crate::RAW_API_VERSION, &payload]).map_err(db_error)?;
        let mut added_transactions = 0_u64;
        let mut asset_transactions = Vec::with_capacity(prepared.transactions.len());
        // A complete body is needed to create FK-backed transaction facts.
        // Header-only hash membership remains in the bounded block payload.
        for (position, transaction, payload) in &prepared.transactions {
            let mut transaction = std::borrow::Cow::Borrowed(transaction);
            let mut payload = std::borrow::Cow::Borrowed(payload.as_str());
            let immutable = tx.query_opt("SELECT transaction_type,transaction_time::text,size_bytes::text \
                FROM explorer.nuls_service_api_transactions WHERE deployment_namespace=$1 AND chain_key=$2 AND hash=$3",
                &[&self.namespace, &chain, &transaction.hash]).map_err(db_error)?;
            if let Some(old) = immutable {
                if old.get::<_, i32>(0) != i32::from(transaction.transaction_type)
                    || number(&old.get::<_, String>(1))? != transaction.timestamp
                    || number(&old.get::<_, String>(2))? != transaction.size_bytes
                {
                    return Err(conflict("immutable transaction fact changed"));
                }
            }
            tx.execute("INSERT INTO explorer.nuls_service_api_transactions \
                (deployment_namespace,chain_key,hash,transaction_type,transaction_time,size_bytes,source_api_version) \
                VALUES ($1,$2,$3,$4,$5::text::numeric,$6::text::numeric,$7) ON CONFLICT DO NOTHING",
                &[&self.namespace, &chain, &transaction.hash, &i32::from(transaction.transaction_type),
                  &transaction.timestamp.to_string(), &transaction.size_bytes.to_string(), &crate::RAW_API_VERSION]).map_err(db_error)?;
            let old = tx.query_opt("SELECT canonical,transaction_payload FROM explorer.nuls_service_api_transaction_inclusions \
                WHERE deployment_namespace=$1 AND chain_key=$2 AND block_hash=$3 AND transaction_hash=$4",
                &[&self.namespace, &chain, &hash, &transaction.hash]).map_err(db_error)?;
            if let Some(ref old) = old {
                if let Some(prior) = old.get::<_, Option<String>>(1) {
                    let prior: nuls_api_bridge::TransactionView = decode(&prior)?;
                    if prior != *transaction {
                        if creation_input_enrichment(&transaction, &prior) {
                            // An unavailable optional projection cannot erase
                            // bytecode already retained from the same source
                            // transaction or block core ingestion. All other
                            // facts must still be identical.
                            payload = std::borrow::Cow::Owned(encode(&prior)?);
                            transaction = std::borrow::Cow::Owned(prior);
                        } else if !creation_input_enrichment(&prior, &transaction) {
                            return Err(conflict("fork-local transaction payload changed"));
                        }
                    }
                }
            }
            if old.is_none_or(|r| !r.get::<_, bool>(0)) {
                added_transactions += 1;
            }
            let creator = transaction.inputs.first().map(|coin| coin.address.as_str());
            let position = i32::try_from(*position)
                .map_err(|_| invalid("transaction position exceeds limit"))?;
            tx.execute("INSERT INTO explorer.nuls_service_api_transaction_inclusions \
                (deployment_namespace,chain_key,block_hash,transaction_hash,transaction_index,canonical,availability,block_height,transaction_payload,contract_address,vm_type,creator_address,transaction_type,transaction_time) \
                VALUES ($1,$2,$3,$4,$5,true,'available',$6::text::numeric,$7,$8,$9,$10,$11,$12::text::numeric) \
                ON CONFLICT (deployment_namespace,chain_key,block_hash,transaction_hash) DO UPDATE SET canonical=true, \
                availability='available',transaction_payload=EXCLUDED.transaction_payload,contract_address=EXCLUDED.contract_address, \
                vm_type=EXCLUDED.vm_type,creator_address=EXCLUDED.creator_address,transaction_type=EXCLUDED.transaction_type,transaction_time=EXCLUDED.transaction_time",
                &[&self.namespace, &chain, &hash, &transaction.hash, &position, &height, &payload.as_ref(),
                  &transaction.contract_address, &transaction.vm_type, &creator,
                  &i32::from(transaction.transaction_type), &transaction.timestamp.to_string()]).map_err(db_error)?;
            let mut addresses = BTreeSet::new();
            for coin in transaction.inputs.iter().chain(&transaction.outputs) {
                addresses.insert(coin.address.as_str());
            }
            if let Some(coinbase) = &transaction.coinbase {
                for coin in &coinbase.outputs {
                    addresses.insert(coin.address.as_str());
                }
            }
            for address in addresses {
                tx.execute("INSERT INTO explorer.nuls_service_api_address_activity \
                    (deployment_namespace,chain_key,address,block_hash,transaction_hash,block_height) \
                    VALUES ($1,$2,$3,$4,$5,$6::text::numeric) ON CONFLICT DO NOTHING",
                    &[&self.namespace, &chain, &address, &hash, &transaction.hash, &height]).map_err(db_error)?;
            }
            if !importing {
                asset_transactions.push(transaction.into_owned());
            }
        }
        for (receipt, payload) in &prepared.receipts {
            self.write_receipt(tx, chain, receipt, payload)?;
        }
        if !importing {
            let mut asset_block = prepared.block.clone();
            asset_block.transactions = Some(asset_transactions);
            let receipts = prepared
                .receipts
                .iter()
                .map(|(r, _)| r.clone())
                .collect::<Vec<_>>();
            let registry = crate::asset_runtime::load_registry_in(tx, &self.namespace, chain)?;
            crate::postgres_assets::apply_block_assets_with_registry(
                tx,
                &self.namespace,
                chain,
                &asset_block,
                &receipts,
                &registry,
            )?;
        }
        let head = tx.query_one("SELECT height::text AS height_text,hash FROM explorer.nuls_service_api_blocks \
            WHERE deployment_namespace=$1 AND chain_key=$2 AND canonical ORDER BY height DESC LIMIT 1",
            &[&self.namespace, &chain]).map_err(db_error)?;
        let block_delta = (if same { 0_i64 } else { 1 })
            - i64::try_from(removed_blocks).map_err(|_| unavailable())?;
        let transaction_delta = i64::try_from(added_transactions).map_err(|_| unavailable())?
            - i64::try_from(removed_transactions).map_err(|_| unavailable())?;
        tx.execute("UPDATE explorer.nuls_service_api_chain_sync_state SET \
            canonical_head_height=$3::text::numeric,canonical_head_hash=$4, \
            canonical_block_count=canonical_block_count+$5::bigint,canonical_transaction_count=canonical_transaction_count+$6::bigint, \
            earliest_indexed_height=CASE WHEN earliest_indexed_height IS NULL THEN $7::text::numeric ELSE LEAST(earliest_indexed_height,$7::text::numeric) END, \
            safe_height=CASE WHEN $9 AND safe_height >= $7::text::numeric THEN \
                (SELECT height FROM explorer.nuls_service_api_blocks WHERE deployment_namespace=$1 AND chain_key=$2 AND canonical AND finality IN ('safe','finalized') ORDER BY height DESC LIMIT 1) \
                WHEN $10::text IN ('safe','finalized') THEN GREATEST(safe_height,$7::text::numeric) ELSE safe_height END, \
            finalized_height=CASE WHEN $10::text='finalized' THEN GREATEST(finalized_height,$7::text::numeric) ELSE finalized_height END, \
            publication_state=CASE WHEN publication_state='halted' THEN 'halted' WHEN $8 OR $9 THEN 'recovering' ELSE publication_state END, \
            publication_generation=publication_generation+1,branch_generation=branch_generation+CASE WHEN $9 THEN 1 ELSE 0 END,writer_heartbeat_at=now(),updated_at=now() \
            WHERE deployment_namespace=$1 AND chain_key=$2",
            &[&self.namespace, &chain, &head.get::<_, String>(0), &head.get::<_, String>(1),
              &block_delta, &transaction_delta, &height, &importing, &reorg, &finality]).map_err(db_error)?;
        Ok(())
    }

    fn write_receipt(
        &self,
        tx: &mut impl GenericClient,
        chain: &str,
        receipt: &ReceiptView,
        payload: &str,
    ) -> NativeResult<()> {
        let row = tx.query_opt("SELECT transaction_index,block_height::text FROM explorer.nuls_service_api_transaction_inclusions \
            WHERE deployment_namespace=$1 AND chain_key=$2 AND block_hash=$3 AND transaction_hash=$4 AND canonical",
            &[&self.namespace, &chain, &receipt.block_hash, &receipt.transaction_hash]).map_err(db_error)?
            .ok_or_else(|| conflict("receipt has no canonical inclusion"))?;
        if row.get::<_, i32>(0)
            != i32::try_from(receipt.transaction_index)
                .map_err(|_| invalid("receipt position is invalid"))?
            || number(&row.get::<_, String>(1))? != receipt.block_height
        {
            return Err(conflict("receipt does not match inclusion"));
        }
        if let Some(old) = tx.query_opt("SELECT receipt_payload FROM explorer.nuls_service_api_receipts \
            WHERE deployment_namespace=$1 AND chain_key=$2 AND block_hash=$3 AND transaction_hash=$4",
            &[&self.namespace, &chain, &receipt.block_hash, &receipt.transaction_hash]).map_err(db_error)? {
            let prior = old.get::<_, Option<String>>(0).map(|s| decode::<ReceiptView>(&s)).transpose()?;
            if prior.is_some_and(|prior| prior != *receipt) { return Err(conflict("fork-local receipt payload changed")); }
        }
        tx.execute("INSERT INTO explorer.nuls_service_api_receipts \
            (deployment_namespace,chain_key,block_hash,transaction_hash,success,gas_used,effective_gas_price,contract_address,log_count,availability,source_api_version,receipt_payload) \
            VALUES ($1,$2,$3,$4,$5,$6::text::numeric,$7,$8,$9,'available',$10,$11) \
            ON CONFLICT (deployment_namespace,chain_key,block_hash,transaction_hash) DO UPDATE SET receipt_payload=EXCLUDED.receipt_payload",
            &[&self.namespace, &chain, &receipt.block_hash, &receipt.transaction_hash, &receipt.success,
              &receipt.gas_used.to_string(), &receipt.effective_gas_price, &receipt.contract_address,
              &i32::try_from(receipt.log_count).map_err(|_| invalid("receipt logs exceed limit"))?,
              &crate::RAW_API_VERSION, &payload]).map_err(db_error)?;
        for log in &receipt.logs {
            tx.execute("INSERT INTO explorer.nuls_service_api_receipt_logs \
                (deployment_namespace,chain_key,block_hash,transaction_hash,log_index,address,topics,data_hex) \
                VALUES ($1,$2,$3,$4,$5::text::numeric,$6,$7,$8) ON CONFLICT DO NOTHING",
                &[&self.namespace, &chain, &receipt.block_hash, &receipt.transaction_hash,
                  &log.log_index.to_string(), &log.address, &log.topics, &log.data_hex]).map_err(db_error)?;
        }
        Ok(())
    }

    pub fn insert_receipt(&self, chain: &str, mut receipt: ReceiptView) -> NativeResult<()> {
        check_chain(chain)?;
        normalize_receipt(&mut receipt)?;
        let payload = encode(&receipt)?;
        let mut writer = self.writer_session()?;
        let mut tx = writer.transaction().map_err(db_error)?;
        tx.query_one(
            "SELECT writer_epoch FROM explorer.nuls_service_api_chain_sync_state \
            WHERE deployment_namespace=$1 AND chain_key=$2 FOR UPDATE",
            &[&self.namespace, &chain],
        )
        .map_err(db_error)?;
        self.write_receipt(&mut tx, chain, &receipt, &payload)?;
        tx.execute("UPDATE explorer.nuls_service_api_chain_sync_state SET publication_generation=publication_generation+1,updated_at=now() \
            WHERE deployment_namespace=$1 AND chain_key=$2", &[&self.namespace, &chain]).map_err(db_error)?;
        tx.commit().map_err(db_error)
    }

    /// Verify imported parent continuity and counters in SQL; remain recovering.
    /// Genesis coverage is a separate source audit, not inferred from this check.
    pub fn finish_import(&self, chain: &str) -> NativeResult<ChainIndexSummary> {
        check_chain(chain)?;
        // Whole-history validation is offline maintenance, not a serving
        // query. Keep every continuity/coverage predicate, but use the existing
        // credential-gated transaction-local import budget, never a global SET.
        self.with_import_writer(chain, |tx| {
        let state = tx
            .query_one(
                "SELECT publication_state FROM explorer.nuls_service_api_chain_sync_state \
            WHERE deployment_namespace=$1 AND chain_key=$2 FOR UPDATE",
                &[&self.namespace, &chain],
            )
            .map_err(db_error)?;
        if state.get::<_, String>(0) != "recovering" {
            return Err(conflict("import is not recovering"));
        }
        let broken: bool = tx.query_one("SELECT EXISTS(SELECT 1 FROM \
            (SELECT height,parent_hash,lag(height) OVER (ORDER BY height) AS previous_height,lag(hash) OVER (ORDER BY height) AS previous_hash \
             FROM explorer.nuls_service_api_blocks WHERE deployment_namespace=$1 AND chain_key=$2 AND canonical) b \
            WHERE previous_height IS NOT NULL AND (height<>previous_height+1 OR parent_hash<>previous_hash))",
            &[&self.namespace, &chain]).map_err(|error| import_phase_error(error,"offline import continuity query did not complete"))?.get(0);
        if broken {
            return Err(conflict("import has a gap or inconsistent parent"));
        }
        let incomplete: bool = tx.query_one("SELECT EXISTS(SELECT 1 FROM explorer.nuls_service_api_blocks b \
            WHERE b.deployment_namespace=$1 AND b.chain_key=$2 AND b.canonical AND (b.block_payload IS NULL OR \
            (b.body_available AND b.transaction_count<>(SELECT count(*) FROM explorer.nuls_service_api_transaction_inclusions i \
                WHERE i.deployment_namespace=b.deployment_namespace AND i.chain_key=b.chain_key AND i.block_hash=b.hash \
                AND i.canonical AND i.transaction_payload IS NOT NULL))))",
            &[&self.namespace, &chain]).map_err(|error| import_phase_error(error,"offline import transaction coverage query did not complete"))?.get(0);
        if incomplete {
            return Err(conflict(
                "import has incomplete block or transaction coverage",
            ));
        }
        tx.execute("UPDATE explorer.nuls_service_api_chain_sync_state SET \
            canonical_head_height=(SELECT height FROM explorer.nuls_service_api_blocks WHERE deployment_namespace=$1 AND chain_key=$2 AND canonical ORDER BY height DESC LIMIT 1), \
            canonical_head_hash=(SELECT hash FROM explorer.nuls_service_api_blocks WHERE deployment_namespace=$1 AND chain_key=$2 AND canonical ORDER BY height DESC LIMIT 1), \
            earliest_indexed_height=(SELECT height FROM explorer.nuls_service_api_blocks WHERE deployment_namespace=$1 AND chain_key=$2 AND canonical ORDER BY height LIMIT 1), \
            safe_height=(SELECT height FROM explorer.nuls_service_api_blocks WHERE deployment_namespace=$1 AND chain_key=$2 AND canonical AND finality IN ('safe','finalized') ORDER BY height DESC LIMIT 1), \
            finalized_height=(SELECT height FROM explorer.nuls_service_api_blocks WHERE deployment_namespace=$1 AND chain_key=$2 AND canonical AND finality='finalized' ORDER BY height DESC LIMIT 1), \
            canonical_block_count=(SELECT count(*) FROM explorer.nuls_service_api_blocks WHERE deployment_namespace=$1 AND chain_key=$2 AND canonical), \
            canonical_transaction_count=(SELECT count(*) FROM explorer.nuls_service_api_transaction_inclusions WHERE deployment_namespace=$1 AND chain_key=$2 AND canonical), \
            publication_state='recovering',updated_at=now() WHERE deployment_namespace=$1 AND chain_key=$2",
            &[&self.namespace, &chain]).map_err(|error| import_phase_error(error,"offline import counter finalization did not complete"))?;
        read_summary(tx, &self.namespace, chain)
        })
    }

    pub fn reconcile_tip(&self, chain: &str, height: u64, hash: &str) -> NativeResult<()> {
        check_chain(chain)?;
        let hash = native_hash(hash)?;
        let mut writer = self.writer_session()?;
        let row = writer.query_opt("UPDATE explorer.nuls_service_api_chain_sync_state SET source_tip_height=$3::text::numeric, \
            source_tip_hash=$4,publication_state='ready',reconciled_at=now(),updated_at=now() \
            WHERE deployment_namespace=$1 AND chain_key=$2 AND canonical_head_height=$3::text::numeric AND canonical_head_hash=$4 AND publication_state<>'halted' \
            RETURNING writer_epoch,pg_backend_pid(),EXTRACT(EPOCH FROM pg_postmaster_start_time())::text",
            &[&self.namespace, &chain, &height.to_string(), &hash]).map_err(db_error)?;
        let row = row.ok_or_else(|| conflict("canonical head does not match source tip"))?;
        bounded_lock(&self.readiness_fences)?.insert(
            chain.into(),
            ReadinessFence {
                writer_epoch: row.get(0),
                writer_pid: row.get(1),
                postmaster_epoch: row.get(2),
            },
        );
        self.reconciliation_required.store(false, Ordering::Release);
        Ok(())
    }

    pub fn publication_ready(&self, chain: &str) -> NativeResult<bool> {
        check_chain(chain)?;
        if self.reconciliation_required.load(Ordering::Acquire) {
            return Ok(false);
        }
        let Some(fence) = bounded_lock(&self.readiness_fences)?.get(chain).cloned() else {
            return Ok(false);
        };
        // One scoped readonly lookup. Do not serialize HTTP readers behind
        // ingestion or turn a writer-session probe into the readiness queue.
        let (ready,epoch_valid,owned)=self.with_point_read(|client|{
            let row=client.query_typed_opt("SELECT publication_state='ready' AND reconciled_at IS NOT NULL, \
                writer_epoch=$3 AND EXTRACT(EPOCH FROM pg_postmaster_start_time())::text=$5, \
                EXISTS(SELECT 1 FROM pg_locks l WHERE l.locktype='advisory' AND l.pid=$4 AND l.granted \
                    AND l.classid::bigint=(hashtext($1)::bigint & 4294967295) \
                    AND l.objid::bigint=60494 AND l.objsubid=2) \
                FROM explorer.nuls_service_api_chain_sync_state WHERE deployment_namespace=$1 AND chain_key=$2",
                &[(&self.namespace,Type::TEXT),(&chain,Type::TEXT),(&fence.writer_epoch,Type::INT8),(&fence.writer_pid,Type::INT4),(&fence.postmaster_epoch,Type::TEXT)])?;
            Ok(row.map_or((false,false,false),|r|(r.get::<_,bool>(0),r.get::<_,bool>(1),r.get::<_,bool>(2))))
        })?;
        if !epoch_valid || !owned {
            self.reconciliation_required.store(true, Ordering::Release);
        }
        Ok(ready && epoch_valid && owned && !self.reconciliation_required.load(Ordering::Acquire))
    }

    pub fn summary(&self, chain: &str) -> NativeResult<ChainIndexSummary> {
        check_chain(chain)?;
        self.with_read(|tx| read_summary(tx, &self.namespace, chain))
    }

    pub fn get_block(&self, chain: &str, hash: &str) -> NativeResult<IndexedBlock> {
        check_chain(chain)?;
        let hash = native_hash(hash)?;
        self.with_point_read(|client| {
            client.query_opt(BLOCK_BY_HASH_SQL, &[&self.namespace, &chain, &hash])
        })?
        .ok_or_else(|| missing("block is not indexed"))
        .and_then(|row| block_from_read_row(chain, row))
    }

    pub fn get_block_at_height(&self, chain: &str, height: u64) -> NativeResult<IndexedBlock> {
        check_chain(chain)?;
        let height = height.to_string();
        self.with_point_read(|client| {
            client.query_opt(BLOCK_BY_HEIGHT_SQL, &[&self.namespace, &chain, &height])
        })?
        .ok_or_else(|| missing("block is not indexed"))
        .and_then(|row| block_from_read_row(chain, row))
    }

    fn block_from_row(
        &self,
        chain: &str,
        row: Row,
        transactions: Vec<nuls_api_bridge::TransactionView>,
    ) -> NativeResult<IndexedBlock> {
        let mut block: BlockView = decode(&record_payload(&row, 1)?)?;
        if !transactions.is_empty() || block.body_available {
            block.transactions = Some(transactions);
        }
        Ok(IndexedBlock {
            chain_key: chain.into(),
            block,
            canonical: true,
            finality: parse_finality(&row.get::<_, String>(2))?,
        })
    }

    fn block_page_transactions_in(
        &self,
        tx: &mut impl GenericClient,
        chain: &str,
        hashes: &[String],
    ) -> NativeResult<HashMap<String, Vec<nuls_api_bridge::TransactionView>>> {
        if hashes.is_empty() {
            return Ok(HashMap::new());
        }
        let transfer_budget = (MAX_PAGE_BYTES + MAX_RECORD_BYTES) as i64;
        let rows = tx
            .query_typed(
                BLOCK_PAGE_TRANSACTIONS_SQL,
                &[
                    (&self.namespace, Type::TEXT),
                    (&chain, Type::TEXT),
                    (&hashes, Type::TEXT_ARRAY),
                    (&transfer_budget, Type::INT8),
                ],
            )
            .map_err(db_error)?;
        let mut page_bytes = 0_usize;
        let mut block_bytes = HashMap::<String, usize>::new();
        let mut transactions = HashMap::<String, Vec<nuls_api_bridge::TransactionView>>::new();
        for row in rows {
            let hash: String = row.get(0);
            let block_position: i64 = row.get(1);
            if block_position > MAX_TRANSACTIONS as i64 {
                return Err(unavailable());
            }
            if let Some(payload) = row.get::<_, Option<String>>(2) {
                page_bytes = page_bytes
                    .checked_add(payload.len())
                    .ok_or_else(unavailable)?;
                if page_bytes > MAX_PAGE_BYTES {
                    return Err(unavailable());
                }
                let bytes = block_bytes.entry(hash.clone()).or_default();
                *bytes = bytes.checked_add(payload.len()).ok_or_else(unavailable)?;
                if *bytes > MAX_BLOCK_BYTES {
                    return Err(unavailable());
                }
                transactions
                    .entry(hash)
                    .or_default()
                    .push(decode::<nuls_api_bridge::TransactionView>(&payload)?);
            }
        }
        Ok(transactions)
    }

    pub fn get_transaction(&self, chain: &str, hash: &str) -> NativeResult<IndexedTransaction> {
        check_chain(chain)?;
        let hash = native_hash(hash)?;
        self.with_read(|tx| {
            let row = tx.query_opt("SELECT i.transaction_payload,r.receipt_payload FROM explorer.nuls_service_api_transaction_inclusions i \
                JOIN explorer.nuls_service_api_blocks b ON b.deployment_namespace=i.deployment_namespace AND b.chain_key=i.chain_key AND b.hash=i.block_hash AND b.canonical \
                LEFT JOIN explorer.nuls_service_api_receipts r ON r.deployment_namespace=i.deployment_namespace AND r.chain_key=i.chain_key AND r.block_hash=i.block_hash AND r.transaction_hash=i.transaction_hash \
                WHERE i.deployment_namespace=$1 AND i.chain_key=$2 AND i.transaction_hash=$3 AND i.canonical",
                &[&self.namespace, &chain, &hash]).map_err(db_error)?.ok_or_else(|| missing("transaction is not indexed"))?;
            transaction_from_row(chain, &row)
        })
    }

    pub fn get_receipt(&self, chain: &str, hash: &str) -> NativeResult<ReceiptView> {
        self.get_transaction(chain, hash)?
            .receipt
            .ok_or_else(|| missing("receipt is not indexed"))
    }

    pub fn list_blocks(
        &self,
        chain: &str,
        request: &PageRequest,
    ) -> NativeResult<ServicePage<IndexedBlock>> {
        check_chain(chain)?;
        request.validate()?;
        self.with_read(|tx| self.block_page_in(tx, chain, request))
    }

    fn block_page_in(
        &self,
        tx: &mut impl GenericClient,
        chain: &str,
        request: &PageRequest,
    ) -> NativeResult<ServicePage<IndexedBlock>> {
        let generation = generation(tx, &self.namespace, chain)?;
        let cursor = self.cursor(chain, "blocks", request, generation)?;
        let height = cursor.as_ref().map(|c| c.height.as_str());
        let key = cursor.as_ref().map(|c| c.key.as_str());
        let rows = tx.query_typed("SELECT hash,block_payload,finality,height::text AS height_text FROM explorer.nuls_service_api_blocks \
                WHERE deployment_namespace=$1 AND chain_key=$2 AND canonical \
                AND ($3::text IS NULL OR (height,hash)<($3::text::numeric,$4::text)) \
                ORDER BY height DESC,hash DESC LIMIT $5", &[(&self.namespace,Type::TEXT), (&chain,Type::TEXT), (&height,Type::TEXT), (&key,Type::TEXT), (&i64::from(request.limit + 1),Type::INT8)]).map_err(db_error)?;
        let more = rows.len() > request.limit as usize;
        let page_rows = rows
            .into_iter()
            .take(request.limit as usize)
            .collect::<Vec<_>>();
        let hashes = page_rows
            .iter()
            .map(|row| row.get::<_, String>(0))
            .collect::<Vec<_>>();
        let mut transactions = self.block_page_transactions_in(tx, chain, &hashes)?;
        let mut items = Vec::new();
        let mut remaining = MAX_PAGE_BYTES;
        let mut boundary = None;
        for row in page_rows {
            let hash = row.get::<_, String>(0);
            boundary = Some((row.get::<_, String>(3), hash.clone()));
            let item =
                self.block_from_row(chain, row, transactions.remove(&hash).unwrap_or_default())?;
            charge_bytes(&item, &mut remaining)?;
            items.push(item);
        }
        Ok(ServicePage {
            items,
            next_cursor: self.next_cursor(chain, "blocks", generation, more, boundary)?,
        })
    }

    /// All dashboard components observe one PostgreSQL MVCC snapshot.
    pub fn dashboard_snapshot(
        &self,
        chain: &str,
        limit: u32,
    ) -> NativeResult<(
        ChainIndexSummary,
        ServicePage<IndexedBlock>,
        ServicePage<IndexedTransaction>,
    )> {
        self.dashboard_snapshot_with_finalities(chain, limit)
            .map(|(summary, blocks, transactions, _)| (summary, blocks, transactions))
    }

    /// Bounded finalities keyed by block hash, read in the same MVCC snapshot
    /// as every dashboard component. HTTP must not perform later block reads.
    pub fn dashboard_snapshot_with_finalities(
        &self,
        chain: &str,
        limit: u32,
    ) -> NativeResult<DashboardSnapshotWithFinalities> {
        check_chain(chain)?;
        let request = PageRequest {
            limit,
            cursor: None,
        };
        request.validate()?;
        self.with_read(|tx| {
            let summary = read_summary(tx, &self.namespace, chain)?;
            let blocks = self.block_page_in(tx, chain, &request)?;
            let transactions = self.transaction_page_in(tx, chain, &request, None, None)?;
            let finalities = self.transaction_finalities_in(tx, chain, &transactions)?;
            Ok((summary, blocks, transactions, finalities))
        })
    }

    /// Account/contract filters are mutually exclusive, exactly as in the
    /// existing list APIs. Cursor validation and all reads share one snapshot.
    pub fn transaction_page_with_finalities(
        &self,
        chain: &str,
        request: &PageRequest,
        address: Option<&str>,
        contract: Option<&str>,
    ) -> NativeResult<TransactionPageWithFinalities> {
        check_chain(chain)?;
        request.validate()?;
        if address.is_some() && contract.is_some() {
            return Err(invalid(
                "account and contract filters are mutually exclusive",
            ));
        }
        if let Some(address) = address {
            check_address(address)?;
        }
        let contract = contract.map(contract_address).transpose()?;
        self.with_read(|tx| {
            let page =
                self.transaction_page_in(tx, chain, request, address, contract.as_deref())?;
            let finalities = self.transaction_finalities_in(tx, chain, &page)?;
            Ok((page, finalities))
        })
    }

    fn transaction_finalities_in(
        &self,
        tx: &mut impl GenericClient,
        chain: &str,
        page: &ServicePage<IndexedTransaction>,
    ) -> NativeResult<BTreeMap<String, IndexFinality>> {
        let hashes = page
            .items
            .iter()
            .filter_map(|item| item.transaction.block_hash.as_ref())
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        if hashes.is_empty() {
            return Ok(BTreeMap::new());
        }
        let rows = tx
            .query_typed(
                "SELECT hash,finality FROM explorer.nuls_service_api_blocks \
            WHERE deployment_namespace=$1 AND chain_key=$2 AND canonical AND hash=ANY($3)",
                &[
                    (&self.namespace, Type::TEXT),
                    (&chain, Type::TEXT),
                    (&hashes, Type::TEXT_ARRAY),
                ],
            )
            .map_err(db_error)?;
        rows.into_iter()
            .map(|row| {
                Ok((
                    row.get::<_, String>(0),
                    parse_finality(&row.get::<_, String>(1))?,
                ))
            })
            .collect()
    }

    pub fn list_transactions(
        &self,
        chain: &str,
        request: &PageRequest,
    ) -> NativeResult<ServicePage<IndexedTransaction>> {
        self.transaction_page(chain, request, None, None)
    }

    pub fn list_account_transactions(
        &self,
        chain: &str,
        address: &str,
        request: &PageRequest,
    ) -> NativeResult<ServicePage<IndexedTransaction>> {
        check_address(address)?;
        self.transaction_page(chain, request, Some(address), None)
    }

    pub fn list_contract_transactions(
        &self,
        chain: &str,
        address: &str,
        request: &PageRequest,
    ) -> NativeResult<ServicePage<IndexedTransaction>> {
        let address = contract_address(address)?;
        self.transaction_page(chain, request, None, Some(&address))
    }

    fn transaction_page(
        &self,
        chain: &str,
        request: &PageRequest,
        address: Option<&str>,
        contract: Option<&str>,
    ) -> NativeResult<ServicePage<IndexedTransaction>> {
        check_chain(chain)?;
        request.validate()?;
        self.with_read(|tx| self.transaction_page_in(tx, chain, request, address, contract))
    }

    fn transaction_page_in(
        &self,
        tx: &mut impl GenericClient,
        chain: &str,
        request: &PageRequest,
        address: Option<&str>,
        contract: Option<&str>,
    ) -> NativeResult<ServicePage<IndexedTransaction>> {
        if let Some(address) = contract {
            let exists: bool = tx.query_one("SELECT EXISTS(SELECT 1 FROM explorer.nuls_service_api_transaction_inclusions \
                WHERE deployment_namespace=$1 AND chain_key=$2 AND contract_address=$3 AND canonical)",
                &[&self.namespace, &chain, &address]).map_err(db_error)?.get(0);
            if !exists {
                return Err(missing("contract is not indexed"));
            }
        }
        let collection = address
            .map(|a| format!("address:{a}"))
            .or_else(|| contract.map(|a| format!("contract:{a}")))
            .unwrap_or_else(|| "transactions".into());
        let generation = generation(tx, &self.namespace, chain)?;
        let cursor = self.cursor(chain, &collection, request, generation)?;
        let height = cursor.as_ref().map(|c| c.height.as_str());
        let key = cursor.as_ref().map(|c| c.key.as_str());
        let rows = tx.query_typed("SELECT i.transaction_payload,r.receipt_payload,i.block_height::text,i.transaction_hash \
                FROM explorer.nuls_service_api_transaction_inclusions i \
                JOIN explorer.nuls_service_api_blocks b ON b.deployment_namespace=i.deployment_namespace AND b.chain_key=i.chain_key AND b.hash=i.block_hash AND b.canonical \
                LEFT JOIN explorer.nuls_service_api_receipts r ON r.deployment_namespace=i.deployment_namespace AND r.chain_key=i.chain_key AND r.block_hash=i.block_hash AND r.transaction_hash=i.transaction_hash \
                WHERE i.deployment_namespace=$1 AND i.chain_key=$2 AND i.canonical AND i.transaction_payload IS NOT NULL \
                AND ($3::text IS NULL OR (i.block_height,i.transaction_hash)<($3::text::numeric,$4::text)) \
                AND ($5::text IS NULL OR EXISTS(SELECT 1 FROM explorer.nuls_service_api_address_activity a \
                    WHERE a.deployment_namespace=i.deployment_namespace AND a.chain_key=i.chain_key AND a.block_hash=i.block_hash AND a.transaction_hash=i.transaction_hash AND a.address=$5)) \
                AND ($6::text IS NULL OR i.contract_address=$6) ORDER BY i.block_height DESC,i.transaction_hash DESC LIMIT $7",
                &[(&self.namespace,Type::TEXT), (&chain,Type::TEXT), (&height,Type::TEXT), (&key,Type::TEXT), (&address,Type::TEXT), (&contract,Type::TEXT), (&i64::from(request.limit + 1),Type::INT8)]).map_err(db_error)?;
        let more = rows.len() > request.limit as usize;
        let mut boundary = None;
        let mut items = Vec::new();
        let mut remaining = MAX_PAGE_BYTES;
        for row in rows.into_iter().take(request.limit as usize) {
            boundary = Some((row.get::<_, String>(2), row.get::<_, String>(3)));
            let item = transaction_from_row(chain, &row)?;
            charge_bytes(&item, &mut remaining)?;
            items.push(item);
        }
        Ok(ServicePage {
            items,
            next_cursor: self.next_cursor(chain, &collection, generation, more, boundary)?,
        })
    }

    fn cursor(
        &self,
        chain: &str,
        collection: &str,
        request: &PageRequest,
        generation: i64,
    ) -> NativeResult<Option<Cursor>> {
        let Some(value) = &request.cursor else {
            return Ok(None);
        };
        if value.len() > 256 {
            return Err(invalid("cursor exceeds limit"));
        }
        let parts = value.split(':').collect::<Vec<_>>();
        if parts.len() != 5 || parts[0] != "1" || parts[1] != self.cursor_scope(chain, collection) {
            return Err(invalid("cursor does not belong to this query"));
        }
        let branch = parts[2]
            .parse::<i64>()
            .map_err(|_| invalid("cursor generation is invalid"))?;
        if branch != generation {
            return Err(conflict(
                "canonical publication changed; restart pagination",
            ));
        }
        parts[3]
            .parse::<u64>()
            .map_err(|_| invalid("cursor height is invalid"))?;
        let key = if collection == "accounts" || collection.starts_with("contracts:") {
            check_address(parts[4])?;
            parts[4].into()
        } else {
            native_hash(parts[4])?
        };
        Ok(Some(Cursor {
            height: parts[3].into(),
            key,
        }))
    }

    fn next_cursor(
        &self,
        chain: &str,
        collection: &str,
        generation: i64,
        more: bool,
        boundary: Option<(String, String)>,
    ) -> NativeResult<Option<String>> {
        if !more {
            return Ok(None);
        }
        let (height, key) = boundary.ok_or_else(unavailable)?;
        let key = if collection == "accounts" || collection.starts_with("contracts:") {
            key.as_str()
        } else {
            key.strip_prefix("0x").unwrap_or(&key)
        };
        let cursor = format!(
            "1:{}:{}:{}:{}",
            self.cursor_scope(chain, collection),
            generation,
            height,
            key
        );
        if cursor.len() > 256 {
            return Err(invalid("cursor exceeds limit"));
        }
        Ok(Some(cursor))
    }

    fn cursor_scope(&self, chain: &str, collection: &str) -> String {
        let mut digest = Sha256::new();
        for field in [&self.namespace, chain, collection] {
            digest.update((field.len() as u64).to_be_bytes());
            digest.update(field.as_bytes());
        }
        format!("{:x}", digest.finalize())
    }

    pub fn upsert_account(&self, chain: &str, account: AccountView) -> NativeResult<()> {
        check_chain(chain)?;
        check_address(&account.address)?;
        let payload = encode(&account)?;
        self.writer_session()?.execute("INSERT INTO explorer.nuls_service_api_accounts \
            (deployment_namespace,chain_key,address,account_payload) VALUES ($1,$2,$3,$4) \
            ON CONFLICT (deployment_namespace,chain_key,address) DO UPDATE SET account_payload=EXCLUDED.account_payload,observed_at=now()",
            &[&self.namespace, &chain, &account.address, &payload]).map_err(db_error)?;
        Ok(())
    }

    pub fn get_account(&self, chain: &str, address: &str) -> NativeResult<AccountView> {
        check_chain(chain)?;
        check_address(address)?;
        self.with_read(|tx| {
            let row = tx
                .query_opt(
                    "SELECT account_payload FROM explorer.nuls_service_api_accounts \
                WHERE deployment_namespace=$1 AND chain_key=$2 AND address=$3",
                    &[&self.namespace, &chain, &address],
                )
                .map_err(db_error)?
                .ok_or_else(|| missing("account is not indexed"))?;
            decode(&row.get::<_, String>(0))
        })
    }

    pub fn list_accounts(
        &self,
        chain: &str,
        request: &PageRequest,
    ) -> NativeResult<ServicePage<AccountView>> {
        check_chain(chain)?;
        request.validate()?;
        self.with_read(|tx| {
            let generation = generation(tx, &self.namespace, chain)?;
            let cursor = self.cursor(chain, "accounts", request, generation)?;
            let key = cursor.as_ref().map(|c| c.key.as_str());
            let rows = tx.query("SELECT account_payload FROM explorer.nuls_service_api_accounts \
                WHERE deployment_namespace=$1 AND chain_key=$2 AND ($3::text IS NULL OR address>$3) ORDER BY address LIMIT $4",
                &[&self.namespace, &chain, &key, &i64::from(request.limit + 1)]).map_err(db_error)?;
            let more = rows.len() > request.limit as usize;
            let items = rows.iter().take(request.limit as usize).map(|r| decode::<AccountView>(&r.get::<_, String>(0)))
                .collect::<NativeResult<Vec<_>>>()?;
            let mut remaining = MAX_PAGE_BYTES;
            charge_bytes(&items, &mut remaining)?;
            let boundary = items.last().map(|a| ("0".into(), a.address.clone()));
            let next_cursor = self.next_cursor(chain, "accounts", generation, more, boundary)?;
            Ok(ServicePage { items, next_cursor })
        })
    }

    pub fn upsert_contract_code(
        &self,
        chain: &str,
        mut code: ContractCodeView,
    ) -> NativeResult<()> {
        check_chain(chain)?;
        code.address = contract_address(&code.address)?;
        code.code_hex = hex(&code.code_hex, true)?;
        let payload = encode(&code)?;
        self.writer_session()?.execute("INSERT INTO explorer.nuls_service_api_contract_code \
            (deployment_namespace,chain_key,address,code_payload) VALUES ($1,$2,$3,$4) \
            ON CONFLICT (deployment_namespace,chain_key,address) DO UPDATE SET code_payload=EXCLUDED.code_payload,observed_at=now()",
            &[&self.namespace, &chain, &code.address, &payload]).map_err(db_error)?;
        Ok(())
    }

    pub fn get_contract_code(&self, chain: &str, address: &str) -> NativeResult<ContractCodeView> {
        check_chain(chain)?;
        let address = contract_address(address)?;
        self.with_read(|tx| {
            let row = tx
                .query_opt(
                    "SELECT code_payload FROM explorer.nuls_service_api_contract_code \
                WHERE deployment_namespace=$1 AND chain_key=$2 AND address=$3",
                    &[&self.namespace, &chain, &address],
                )
                .map_err(db_error)?
                .ok_or_else(|| missing("contract code is not indexed"))?;
            decode(&row.get::<_, String>(0))
        })
    }

    pub fn upsert_contract_storage(
        &self,
        chain: &str,
        mut storage: ContractStorageView,
    ) -> NativeResult<()> {
        check_chain(chain)?;
        storage.address = contract_address(&storage.address)?;
        storage.slot_hex = storage_slot(&storage.slot_hex)?;
        storage.value_hex = hex(&storage.value_hex, true)?;
        let payload = encode(&storage)?;
        self.writer_session()?.execute("INSERT INTO explorer.nuls_service_api_contract_storage \
            (deployment_namespace,chain_key,address,slot,storage_payload) VALUES ($1,$2,$3,$4,$5) \
            ON CONFLICT (deployment_namespace,chain_key,address,slot) DO UPDATE SET storage_payload=EXCLUDED.storage_payload,observed_at=now()",
            &[&self.namespace, &chain, &storage.address, &storage.slot_hex, &payload]).map_err(db_error)?;
        Ok(())
    }

    pub fn get_contract_storage(
        &self,
        chain: &str,
        address: &str,
        slot: &str,
    ) -> NativeResult<ContractStorageView> {
        check_chain(chain)?;
        let address = contract_address(address)?;
        let slot = storage_slot(slot)?;
        self.with_read(|tx| {
            let row = tx
                .query_opt(
                    "SELECT storage_payload FROM explorer.nuls_service_api_contract_storage \
                WHERE deployment_namespace=$1 AND chain_key=$2 AND address=$3 AND slot=$4",
                    &[&self.namespace, &chain, &address, &slot],
                )
                .map_err(db_error)?
                .ok_or_else(|| missing("contract storage is not indexed"))?;
            decode(&row.get::<_, String>(0))
        })
    }

    pub fn get_contract_record(&self, chain: &str, address: &str) -> NativeResult<ContractRecord> {
        check_chain(chain)?;
        let address = contract_address(address)?;
        self.with_read(|tx| contract_record(tx, &self.namespace, chain, &address))
    }

    pub fn contract_transaction_count(&self, chain: &str, address: &str) -> NativeResult<u64> {
        check_chain(chain)?;
        let address = contract_address(address)?;
        self.with_read(|tx| {
            number(
                &tx.query_one(
                    "SELECT count(*)::text FROM explorer.nuls_service_api_transaction_inclusions \
            WHERE deployment_namespace=$1 AND chain_key=$2 AND contract_address=$3 AND canonical",
                    &[&self.namespace, &chain, &address],
                )
                .map_err(db_error)?
                .get::<_, String>(0),
            )
        })
    }

    pub fn list_contracts(
        &self,
        chain: &str,
        request: &PageRequest,
    ) -> NativeResult<ServicePage<ContractRecord>> {
        self.list_contracts_filtered(chain, request, None)
    }

    pub fn list_contracts_filtered(
        &self,
        chain: &str,
        request: &PageRequest,
        vm: Option<&str>,
    ) -> NativeResult<ServicePage<ContractRecord>> {
        check_chain(chain)?;
        request.validate()?;
        let vm = vm.map(|v| v.to_ascii_lowercase());
        if vm
            .as_deref()
            .is_some_and(|v| !matches!(v, "evm" | "svm" | "move" | "wasm"))
        {
            return Err(invalid("VM filter is invalid"));
        }
        let collection = format!("contracts:{}", vm.as_deref().unwrap_or("*"));
        self.with_read(|tx| {
            let generation = generation(tx, &self.namespace, chain)?;
            let cursor = self.cursor(chain, &collection, request, generation)?;
            let key = cursor.as_ref().map(|c| c.key.as_str());
            let rows = tx.query("SELECT DISTINCT contract_address FROM explorer.nuls_service_api_transaction_inclusions \
                WHERE deployment_namespace=$1 AND chain_key=$2 AND canonical AND contract_address IS NOT NULL \
                AND ($3::text IS NULL OR contract_address>$3) AND ($4::text IS NULL OR vm_type=$4) \
                ORDER BY contract_address LIMIT $5", &[&self.namespace, &chain, &key, &vm, &i64::from(request.limit + 1)]).map_err(db_error)?;
            let more = rows.len() > request.limit as usize;
            let mut items = Vec::new();
            for row in rows.into_iter().take(request.limit as usize) {
                items.push(contract_record(tx, &self.namespace, chain, &row.get::<_, String>(0))?);
            }
            let boundary = items.last().map(|r| ("0".into(), r.address.clone()));
            let next_cursor = self.next_cursor(chain, &collection, generation, more, boundary)?;
            Ok(ServicePage { items, next_cursor })
        })
    }
}

fn local_config(url: &str) -> Result<Config, String> {
    let mut config = url
        .parse::<Config>()
        .map_err(|_| "query store database configuration is invalid")?;
    if (config.get_hosts().is_empty() && config.get_hostaddrs().is_empty())
        || !config.get_hosts().iter().all(|host| match host {
            Host::Tcp(host) => host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()),
            #[cfg(unix)]
            Host::Unix(_) => true,
        })
        || !config.get_hostaddrs().iter().all(IpAddr::is_loopback)
    {
        return Err("query store requires a local database target".into());
    }
    config.connect_timeout(WAIT);
    config.application_name("nuls-pg-reader");
    Ok(config)
}

fn configured_client(config: &Config) -> Result<Client, String> {
    let mut client = config
        .connect(NoTls)
        .map_err(|_| "query store connection failed")?;
    client.batch_execute("SET statement_timeout='5000'; SET lock_timeout='1000'; SET idle_in_transaction_session_timeout='10000';")
        .map_err(|_| "query store session configuration failed")?;
    Ok(client)
}

fn verify_schema(client: &mut Client) -> Result<(), String> {
    let plan = crate::migration_plan();
    if !plan.iter().any(|m| m.id == "002") {
        return Err("query store requires migration 002 in the runtime migration plan".into());
    }
    for migration in plan {
        let row = client
            .query_opt(
                "SELECT checksum FROM explorer.nuls_service_api_schema_migrations WHERE id=$1",
                &[&migration.id],
            )
            .map_err(|_| "query store migration history is unavailable")?
            .ok_or("query store schema is not migrated")?;
        if row.get::<_, String>(0) != migration.checksum() {
            return Err("query store migration checksum does not match".into());
        }
    }
    Ok(())
}

fn database_identity(client: &mut Client) -> Result<(String, String), String> {
    let row = client
        .query_one(
            "SELECT current_database(),EXTRACT(EPOCH FROM pg_postmaster_start_time())::text",
            &[],
        )
        .map_err(|_| "query store database identity is unavailable")?;
    Ok((row.get(0), row.get(1)))
}

fn acquire_ownership(client: &mut Client, namespace: &str) -> Result<(), String> {
    let locked: bool = client
        .query_one(
            "SELECT pg_try_advisory_lock(hashtext($1),$2)",
            &[&namespace, &LOCK_NAMESPACE],
        )
        .map_err(|_| "query store ownership check failed")?
        .get(0);
    if !locked {
        return Err("query store namespace already has a writer".into());
    }
    client
        .query_one(
            "SELECT set_config('application_name',$1,false)",
            &[&format!("nuls-pg-writer:{namespace}")],
        )
        .map_err(|_| "query store session configuration failed")?;
    Ok(())
}

fn invalidate_publication(client: &mut Client, namespace: &str) -> NativeResult<()> {
    client.execute("UPDATE explorer.nuls_service_api_chain_sync_state SET publication_state=CASE WHEN publication_state='halted' \
        THEN 'halted' ELSE 'recovering' END,reconciled_at=NULL,writer_epoch=writer_epoch+1,updated_at=now() \
        WHERE deployment_namespace=$1", &[&namespace]).map_err(db_error)?;
    Ok(())
}

fn bounded_lock<T>(mutex: &Mutex<T>) -> NativeResult<MutexGuard<'_, T>> {
    let started = Instant::now();
    loop {
        match mutex.try_lock() {
            Ok(guard) => return Ok(guard),
            Err(TryLockError::Poisoned(_)) => return Err(unavailable()),
            Err(TryLockError::WouldBlock) if started.elapsed() >= WAIT => return Err(unavailable()),
            Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(5)),
        }
    }
}

// The synchronous driver's closed bit is not necessarily updated until the
// socket is driven. This bounded probe also observes server-terminated sessions.
fn session_dead(client: &mut Client) -> bool {
    client.is_closed() || client.simple_query("SELECT 1").is_err()
}

fn connection_lost(error: &postgres::Error) -> bool {
    error.is_closed()
        || std::error::Error::source(error).is_some_and(|source| source.is::<std::io::Error>())
        || error.code().is_some_and(|code| {
            code == &postgres::error::SqlState::ADMIN_SHUTDOWN
                || code == &postgres::error::SqlState::CRASH_SHUTDOWN
        })
}

fn check_batch(length: usize) -> NativeResult<()> {
    if length > MAX_IMPORT_BATCH {
        return Err(invalid("import batch exceeds 1024 records"));
    }
    Ok(())
}

fn copy_record(writer: &mut impl std::io::Write, fields: &[Option<String>]) -> NativeResult<()> {
    for (index, field) in fields.iter().enumerate() {
        if index > 0 {
            writer.write_all(b"\t").map_err(|_| unavailable())?;
        }
        if let Some(field) = field {
            let escaped = field
                .replace('\\', "\\\\")
                .replace('\t', "\\t")
                .replace('\n', "\\n")
                .replace('\r', "\\r");
            writer
                .write_all(escaped.as_bytes())
                .map_err(|_| unavailable())?;
        } else {
            writer.write_all(b"\\N").map_err(|_| unavailable())?;
        }
    }
    writer.write_all(b"\n").map_err(|_| unavailable())
}

fn creation_input_enrichment(
    prior: &nuls_api_bridge::TransactionView,
    candidate: &nuls_api_bridge::TransactionView,
) -> bool {
    let Some(input) = candidate.contract_input.as_deref() else {
        return false;
    };
    let input = input.strip_prefix("0x").unwrap_or(input);
    if prior.transaction_type != 15
        || prior.contract_input.is_some()
        || !matches!(
            prior.vm_type.as_deref(),
            Some("evm" | "move" | "svm" | "wasm")
        )
        || input.is_empty()
        || input.len() > 512 * 1024
        || !input.len().is_multiple_of(2)
        || !input.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return false;
    }
    let mut unchanged = candidate.clone();
    unchanged.contract_input = None;
    prior == &unchanged
}

fn normalize_transaction(transaction: &mut nuls_api_bridge::TransactionView) -> NativeResult<()> {
    transaction.hash = native_hash(&transaction.hash)?;
    if let Some(hash) = &transaction.block_hash {
        transaction.block_hash = Some(native_hash(hash)?);
    }
    if let Some(address) = &transaction.contract_address {
        transaction.contract_address = Some(contract_address(address)?);
    }
    for coin in transaction
        .inputs
        .iter_mut()
        .chain(&mut transaction.outputs)
    {
        check_address(&coin.address)?;
        coin.amount = decimal(&coin.amount)?;
    }
    if let Some(coinbase) = &mut transaction.coinbase {
        coinbase.total_amount = decimal(&coinbase.total_amount)?;
        for output in &mut coinbase.outputs {
            check_address(&output.address)?;
            output.amount = decimal(&output.amount)?;
        }
    }
    Ok(())
}

fn decimal(value: &str) -> NativeResult<String> {
    if value.is_empty() || value.len() > 128 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid("atomic amount is invalid"));
    }
    let value = value.trim_start_matches('0');
    Ok(if value.is_empty() {
        "0".into()
    } else {
        value.into()
    })
}

fn prepare(mut block: BlockView, receipts: Vec<ReceiptView>) -> NativeResult<PreparedBlock> {
    if block.header.height == 0
        || block.header.transaction_count as usize > MAX_TRANSACTIONS
        || block.transaction_hashes.len() > MAX_TRANSACTIONS
    {
        return Err(invalid("block height or transaction count is invalid"));
    }
    block.header.hash = native_hash(&block.header.hash)?;
    block.header.parent_hash = native_hash(&block.header.parent_hash)?;
    block.header.state_root = hex(&block.header.state_root, false)?;
    block.header.merkle_root = hex(&block.header.merkle_root, false)?;
    let raw = block.transactions.take();
    let mut transactions = Vec::new();
    let mut seen = HashSet::new();
    let mut bytes = 0_usize;
    if let Some(raw) = raw {
        if raw.len() > MAX_TRANSACTIONS
            || (block.body_available && raw.len() != block.header.transaction_count as usize)
        {
            return Err(invalid("block transaction count does not match its body"));
        }
        for (position, mut transaction) in raw.into_iter().enumerate() {
            normalize_transaction(&mut transaction)?;
            if !seen.insert(transaction.hash.clone()) {
                return Err(invalid("duplicate block transaction"));
            }
            if transaction
                .block_hash
                .as_deref()
                .map(native_hash)
                .transpose()?
                .is_some_and(|h| h != block.header.hash)
                || transaction
                    .block_height
                    .is_some_and(|h| h != block.header.height)
            {
                return Err(conflict("transaction does not match source block"));
            }
            transaction.block_hash = Some(block.header.hash.clone());
            transaction.block_height = Some(block.header.height);
            if let Some(address) = &transaction.contract_address {
                transaction.contract_address = Some(contract_address(address)?);
            }
            for coin in transaction.inputs.iter().chain(&transaction.outputs) {
                check_address(&coin.address)?;
            }
            let payload = encode(&transaction)?;
            bytes = bytes
                .checked_add(payload.len())
                .ok_or_else(|| invalid("block exceeds size limit"))?;
            transactions.push((position, transaction, payload));
        }
        let hashes = transactions
            .iter()
            .map(|(_, t, _)| t.hash.clone())
            .collect::<Vec<_>>();
        if !block.transaction_hashes.is_empty() {
            let supplied = block
                .transaction_hashes
                .iter()
                .map(|h| native_hash(h))
                .collect::<NativeResult<Vec<_>>>()?;
            if supplied != hashes {
                return Err(conflict("block transaction hash list does not match body"));
            }
        }
        block.transaction_hashes = hashes;
    } else {
        block.transaction_hashes = block
            .transaction_hashes
            .iter()
            .map(|h| native_hash(h))
            .collect::<NativeResult<Vec<_>>>()?;
        if block.body_available {
            return Err(invalid("available block body is missing transactions"));
        }
    }
    let mut prepared_receipts = Vec::new();
    let mut receipt_hashes = HashSet::new();
    for mut receipt in receipts {
        normalize_receipt(&mut receipt)?;
        if receipt.block_hash != block.header.hash
            || receipt.block_height != block.header.height
            || transactions
                .get(receipt.transaction_index as usize)
                .is_none_or(|(_, t, _)| t.hash != receipt.transaction_hash)
            || !receipt_hashes.insert(receipt.transaction_hash.clone())
        {
            return Err(conflict("receipt does not match source block transaction"));
        }
        let payload = encode(&receipt)?;
        bytes = bytes
            .checked_add(payload.len())
            .ok_or_else(|| invalid("block exceeds size limit"))?;
        prepared_receipts.push((receipt, payload));
    }
    let payload = encode(&block)?;
    if bytes.saturating_add(payload.len()) > MAX_BLOCK_BYTES {
        return Err(invalid("block exceeds size limit"));
    }
    Ok(PreparedBlock {
        block,
        payload,
        transactions,
        receipts: prepared_receipts,
    })
}

fn normalize_receipt(receipt: &mut ReceiptView) -> NativeResult<()> {
    receipt.transaction_hash = native_hash(&receipt.transaction_hash)?;
    receipt.block_hash = native_hash(&receipt.block_hash)?;
    if receipt.logs.len() > MAX_LOGS || receipt.logs.len() != receipt.log_count as usize {
        return Err(invalid("receipt log count is invalid"));
    }
    if let Some(address) = &receipt.contract_address {
        receipt.contract_address = Some(contract_address(address)?);
    }
    let mut seen = HashSet::new();
    for log in &mut receipt.logs {
        if !seen.insert(log.log_index) || log.topics.len() > 16 {
            return Err(invalid("receipt log identity is invalid"));
        }
        // Some VM logs carry aliases rather than NULS addresses; normalize hex
        // aliases without pretending they have a native account identity.
        log.address = contract_address(&log.address)?;
        log.data_hex = hex(&log.data_hex, true)?;
        for topic in &mut log.topics {
            *topic = hex(topic, false)?;
        }
    }
    Ok(())
}

fn transaction_from_row(chain: &str, row: &Row) -> NativeResult<IndexedTransaction> {
    let payload = row
        .get::<_, Option<String>>(0)
        .ok_or_else(|| missing("transaction body is not indexed"))?;
    let receipt = row
        .get::<_, Option<String>>(1)
        .map(|s| decode(&s))
        .transpose()?;
    Ok(IndexedTransaction {
        chain_key: chain.into(),
        transaction: decode(&payload)?,
        canonical: true,
        receipt,
    })
}

fn read_summary(
    tx: &mut impl GenericClient,
    namespace: &str,
    chain: &str,
) -> NativeResult<ChainIndexSummary> {
    let row = tx.query_typed_opt("SELECT canonical_head_height::text,safe_height::text,finalized_height::text, \
        canonical_block_count::text,canonical_transaction_count::text FROM explorer.nuls_service_api_chain_sync_state \
        WHERE deployment_namespace=$1 AND chain_key=$2", &[(&namespace,Type::TEXT), (&chain,Type::TEXT)]).map_err(db_error)?;
    if let Some(row) = row {
        Ok(ChainIndexSummary {
            observed_height: optional_number(&row, 0)?,
            safe_height: optional_number(&row, 1)?,
            finalized_height: optional_number(&row, 2)?,
            canonical_block_count: number(&row.get::<_, String>(3))?,
            canonical_transaction_count: number(&row.get::<_, String>(4))?,
        })
    } else {
        Ok(ChainIndexSummary {
            observed_height: None,
            safe_height: None,
            finalized_height: None,
            canonical_block_count: 0,
            canonical_transaction_count: 0,
        })
    }
}

fn generation(tx: &mut impl GenericClient, namespace: &str, chain: &str) -> NativeResult<i64> {
    Ok(tx
        .query_typed_opt(
            "SELECT branch_generation FROM explorer.nuls_service_api_chain_sync_state \
        WHERE deployment_namespace=$1 AND chain_key=$2",
            &[(&namespace, Type::TEXT), (&chain, Type::TEXT)],
        )
        .map_err(db_error)?
        .map_or(0, |row| row.get(0)))
}

fn contract_record(
    tx: &mut impl GenericClient,
    namespace: &str,
    chain: &str,
    address: &str,
) -> NativeResult<ContractRecord> {
    let latest = tx.query_opt("SELECT transaction_hash,block_height::text AS height_text,vm_type FROM explorer.nuls_service_api_transaction_inclusions \
        WHERE deployment_namespace=$1 AND chain_key=$2 AND contract_address=$3 AND canonical \
        ORDER BY block_height DESC,transaction_index DESC,transaction_hash DESC LIMIT 1", &[&namespace, &chain, &address]).map_err(db_error)?
        .ok_or_else(|| missing("contract is not indexed"))?;
    let first = tx.query_opt("SELECT transaction_hash,block_height::text AS height_text,transaction_time::text,creator_address \
        FROM explorer.nuls_service_api_transaction_inclusions WHERE deployment_namespace=$1 AND chain_key=$2 \
        AND contract_address=$3 AND canonical AND transaction_type=15 ORDER BY block_height,transaction_index,transaction_hash LIMIT 1",
        &[&namespace, &chain, &address]).map_err(db_error)?;
    let mut record = ContractRecord {
        address: address.into(),
        vm_type: latest.get(2),
        last_activity_height: Some(number(&latest.get::<_, String>(1))?),
        last_activity_transaction_hash: Some(latest.get(0)),
        ..ContractRecord::default()
    };
    if let Some(first) = first {
        record.created_transaction_hash = Some(first.get(0));
        record.created_height = Some(number(&first.get::<_, String>(1))?);
        record.created_timestamp = Some(number(&first.get::<_, String>(2))?);
        record.creator = first.get(3);
    }
    let count = number(
        &tx.query_one(
            "SELECT count(*)::text FROM explorer.nuls_service_api_transaction_inclusions \
        WHERE deployment_namespace=$1 AND chain_key=$2 AND contract_address=$3 AND canonical",
            &[&namespace, &chain, &address],
        )
        .map_err(db_error)?
        .get::<_, String>(0),
    )?;
    record.transaction_count = Some(count);
    Ok(record)
}

fn encode<T: Serialize>(value: &T) -> NativeResult<String> {
    let payload =
        serde_json::to_string(value).map_err(|_| invalid("record could not be serialized"))?;
    if payload.len() > MAX_RECORD_BYTES {
        return Err(invalid("record exceeds query store size limit"));
    }
    Ok(payload)
}
fn decode<T: DeserializeOwned>(payload: &str) -> NativeResult<T> {
    if payload.len() > MAX_RECORD_BYTES {
        return Err(unavailable());
    }
    serde_json::from_str(payload).map_err(|_| unavailable())
}

fn record_payload(row: &Row, column: usize) -> NativeResult<String> {
    row.try_get::<_, Option<String>>(column)
        .map_err(|_| unavailable())?
        .ok_or_else(unavailable)
}

fn block_from_read_row(chain_key: &str, row: Row) -> NativeResult<IndexedBlock> {
    let mut block: BlockView = decode(&record_payload(&row, 1)?)?;
    let transaction_count = usize::try_from(row.get::<_, i64>(3)).map_err(|_| unavailable())?;
    if transaction_count > MAX_TRANSACTIONS {
        return Err(unavailable());
    }
    let payloads = row
        .try_get::<_, Option<Vec<Option<String>>>>(4)
        .map_err(db_error)?
        .unwrap_or_default();
    if payloads.len() != transaction_count {
        return Err(unavailable());
    }
    let mut bytes = 0_usize;
    let mut transactions = Vec::with_capacity(transaction_count);
    for payload in payloads.into_iter().flatten() {
        bytes = bytes.checked_add(payload.len()).ok_or_else(unavailable)?;
        if bytes > MAX_BLOCK_BYTES {
            return Err(unavailable());
        }
        transactions.push(decode::<nuls_api_bridge::TransactionView>(&payload)?);
    }
    if !transactions.is_empty() || block.body_available {
        block.transactions = Some(transactions);
    }
    Ok(IndexedBlock {
        chain_key: chain_key.into(),
        block,
        canonical: true,
        finality: parse_finality(&row.get::<_, String>(2))?,
    })
}
fn number(value: &str) -> NativeResult<u64> {
    value.parse().map_err(|_| unavailable())
}
fn optional_number(row: &Row, column: usize) -> NativeResult<Option<u64>> {
    row.get::<_, Option<String>>(column)
        .map(|s| number(&s))
        .transpose()
}
fn check_chain(chain: &str) -> NativeResult<()> {
    if !crate::is_valid_chain_key(chain) {
        return Err(invalid("chain key is invalid"));
    }
    Ok(())
}
fn check_address(address: &str) -> NativeResult<()> {
    if address.is_empty() || address.len() > 512 || address.trim() != address {
        return Err(invalid("address is invalid"));
    }
    Ok(())
}
fn contract_address(address: &str) -> NativeResult<String> {
    check_address(address)?;
    if address.starts_with("0x")
        || address.starts_with("0X")
        || (address.len() == 144 && address.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        hex(address, false)
    } else {
        Ok(address.into())
    }
}
fn native_hash(value: &str) -> NativeResult<String> {
    let hash = hex(value, false)?;
    if hash.len() != 130 {
        return Err(invalid("native hash must be 64 bytes"));
    }
    Ok(hash)
}

fn charge_bytes<T: Serialize>(value: &T, remaining: &mut usize) -> NativeResult<()> {
    struct Budget<'a>(&'a mut usize);
    impl std::io::Write for Budget<'_> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if bytes.len() > *self.0 {
                return Err(std::io::Error::other("page exceeds byte limit"));
            }
            *self.0 -= bytes.len();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    serde_json::to_writer(Budget(remaining), value).map_err(|_| unavailable())
}
fn hex(value: &str, empty: bool) -> NativeResult<String> {
    let raw = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);
    if (!empty && raw.is_empty())
        || raw.len() > MAX_RECORD_BYTES
        || !raw.len().is_multiple_of(2)
        || !raw.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(invalid("hex value is invalid"));
    }
    Ok(format!("0x{}", raw.to_ascii_lowercase()))
}
fn storage_slot(value: &str) -> NativeResult<String> {
    let slot = hex(value, false)?;
    if slot.len() != 66 {
        return Err(invalid("storage slot must be 32 bytes"));
    }
    Ok(slot)
}
fn finality_name(value: IndexFinality) -> &'static str {
    match value {
        IndexFinality::Observed => "observed",
        IndexFinality::Safe => "safe",
        IndexFinality::Finalized => "finalized",
    }
}
fn parse_finality(value: &str) -> NativeResult<IndexFinality> {
    match value {
        "observed" => Ok(IndexFinality::Observed),
        "safe" => Ok(IndexFinality::Safe),
        "finalized" => Ok(IndexFinality::Finalized),
        _ => Err(unavailable()),
    }
}
fn invalid(message: &str) -> NativeServiceError {
    NativeServiceError::invalid_params(message)
}
fn missing(message: &str) -> NativeServiceError {
    NativeServiceError::not_found(message)
}
fn conflict(message: &str) -> NativeServiceError {
    NativeServiceError {
        code: NativeErrorCode::Conflict,
        message: message.into(),
        requested_height: None,
        available_from: None,
        retryable: false,
    }
}
fn unavailable() -> NativeServiceError {
    NativeServiceError {
        code: NativeErrorCode::Unavailable,
        message: "query store did not complete this operation".into(),
        requested_height: None,
        available_from: None,
        retryable: true,
    }
}
fn retryable_db(error: &postgres::Error) -> bool {
    error.code().is_some_and(|code| {
        code == &postgres::error::SqlState::T_R_SERIALIZATION_FAILURE
            || code == &postgres::error::SqlState::T_R_DEADLOCK_DETECTED
    })
}
fn db_error(error: postgres::Error) -> NativeServiceError {
    if error.code().is_some_and(|code| {
        code == &postgres::error::SqlState::UNIQUE_VIOLATION
            || code == &postgres::error::SqlState::FOREIGN_KEY_VIOLATION
            || code == &postgres::error::SqlState::CHECK_VIOLATION
    }) {
        conflict("query store canonical constraints rejected the operation")
    } else {
        unavailable()
    }
}

fn import_phase_error(error: postgres::Error, message: &'static str) -> NativeServiceError {
    let mut safe = db_error(error);
    safe.message = message.into();
    safe
}
