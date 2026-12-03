use std::path::{Path, PathBuf};

use nuls_core::serialize::{
    write_u128, write_u16, write_u32, write_u64, write_u8, write_var_bytes, write_var_u64,
    NulsReader,
};
use nuls_core::{Address, NulsHash, ADDRESS_LENGTH};
use nuls_storage::{RedbEngine, StorageBackend, StorageConfig, StorageEngine, WriteBatch};

use crate::{
    validate_replication_batch, ActiveChallengeState, BackendType, BlacklistPersistEntry,
    BlacklistReason, ComputePoolError, CoordinatorPersistentState, CoordinatorReplicationBatch,
    CoordinatorStateStore, CoordinatorWalEntry, HardwareInfo, HardwareTier,
    PartialComputationResult, PendingReward, PplnsShareRecord, ProviderPerformanceRecord,
    ProviderRecord, ProviderStatus, Result, Share,
};

/// Maximum encoded checkpoint record size, including its framing and checksum.
pub const MAX_COORDINATOR_CHECKPOINT_BYTES: usize = 64 * 1024 * 1024;
/// Maximum encoded WAL record size, including its framing and checksum.
pub const MAX_COORDINATOR_WAL_RECORD_BYTES: usize = 4 * 1024 * 1024;
/// Maximum caller-supplied WAL entries in one atomic transaction.
pub const MAX_COORDINATOR_WAL_BATCH_ENTRIES: usize = 1_024;
/// Hard record-count ceiling; production must checkpoint/migrate before this.
pub const MAX_COORDINATOR_WAL_ENTRIES: usize = 10_000_000;

const MAX_COORDINATOR_WAL_READ_BATCH_ENTRIES: usize = 4_096;
const MAX_COORDINATOR_COLLECTION_ITEMS: usize = 1_000_000;
const MAX_PROVIDER_ENDPOINT_BYTES: usize = 16 * 1024;
const MAX_DEVICE_NAME_BYTES: usize = 4 * 1024;
const MAX_BACKEND_NAME_BYTES: usize = 4 * 1024;
const MAX_CHALLENGE_PARTITIONS: usize = 65_536;
const MAX_CHALLENGE_PROVIDERS: usize = 4_096;
const MAX_INTERMEDIATE_HASHES: usize = 65_536;

pub(crate) const COORDINATOR_REDB_COLUMN_FAMILY: &str = "compute_coordinator_v1";
const COORDINATOR_MANIFEST_KEY: &[u8] = b"manifest";
const COORDINATOR_WAL_COUNT_KEY: &[u8] = b"wal_count";
const COORDINATOR_CHECKPOINT_KEY: &[u8] = b"checkpoint";
const COORDINATOR_CHECKPOINT_OFFSET_KEY: &[u8] = b"checkpoint_wal_offset";
const COORDINATOR_REPLICATION_PROGRESS_KEY: &[u8] = b"replication_progress";
const COORDINATOR_WAL_KEY_PREFIX: &[u8] = b"wal/";
const COORDINATOR_MANIFEST_MAGIC: &[u8] = b"NULS-MARS-COMPUTE-COORDINATOR-REDB";
const COORDINATOR_MANIFEST_VERSION: u16 = 1;
const COORDINATOR_RECORD_MAGIC: [u8; 8] = *b"NULSCCR1";
const COORDINATOR_RECORD_VERSION: u16 = 1;
const COORDINATOR_STATE_PAYLOAD_VERSION: u16 = 1;
const COORDINATOR_WAL_PAYLOAD_VERSION: u16 = 1;
pub const COORDINATOR_REPLICATION_PROGRESS_VERSION: u16 = 1;
const COORDINATOR_RECORD_CHECKSUM_DOMAIN: &[u8] =
    b"NULS-MARS-COMPUTE-COORDINATOR-RECORD-CHECKSUM-v1";
const CHECKPOINT_RECORD_KIND: u8 = 1;
const WAL_RECORD_KIND: u8 = 2;
const REPLICATION_PROGRESS_RECORD_KIND: u8 = 3;
const RECORD_HEADER_BYTES: usize = 8 + 2 + 1 + 4 + NulsHash::LENGTH;
const MAX_COORDINATOR_CHECKPOINT_PAYLOAD_BYTES: usize =
    MAX_COORDINATOR_CHECKPOINT_BYTES - RECORD_HEADER_BYTES;
const MAX_COORDINATOR_WAL_PAYLOAD_BYTES: usize =
    MAX_COORDINATOR_WAL_RECORD_BYTES - RECORD_HEADER_BYTES;
const REPLICATION_PROGRESS_PAYLOAD_BYTES: usize =
    2 + 2 + NulsHash::LENGTH + NulsHash::LENGTH + 8 + 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoordinatorPersistenceDomain {
    chain_id: u16,
    genesis_hash: [u8; NulsHash::LENGTH],
}

impl CoordinatorPersistenceDomain {
    pub fn new(chain_id: u16, genesis_hash: [u8; NulsHash::LENGTH]) -> Result<Self> {
        if chain_id == 0 {
            return Err(persistence(
                "coordinator persistence chain id must be non-zero",
            ));
        }
        if genesis_hash == [0u8; NulsHash::LENGTH] {
            return Err(persistence(
                "coordinator persistence genesis hash must be non-zero",
            ));
        }
        Ok(Self {
            chain_id,
            genesis_hash,
        })
    }

    pub const fn chain_id(self) -> u16 {
        self.chain_id
    }

    pub const fn genesis_hash(self) -> [u8; NulsHash::LENGTH] {
        self.genesis_hash
    }

    fn manifest_bytes(self) -> Vec<u8> {
        let mut manifest = Vec::with_capacity(COORDINATOR_MANIFEST_MAGIC.len() + 68);
        manifest.extend_from_slice(COORDINATOR_MANIFEST_MAGIC);
        manifest.extend_from_slice(&COORDINATOR_MANIFEST_VERSION.to_le_bytes());
        manifest.extend_from_slice(&self.chain_id.to_le_bytes());
        manifest.extend_from_slice(&self.genesis_hash);
        manifest.extend_from_slice(NulsHash::digest(COORDINATOR_RECORD_CHECKSUM_DOMAIN).as_bytes());
        manifest
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoordinatorStateStoreAvailability {
    Experimental,
    ProductionDurable,
}

/// Replication remains experimental until source authentication and promotion
/// fencing are implemented. Durable exactly-once application alone is not an
/// authorization boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoordinatorReplicationAvailability {
    Experimental,
}

/// Fixed-size identity for one primary replication epoch.
///
/// A new process or elected primary must use a new epoch (and should normally
/// use a new identity as well). Neither field is a signature; authenticated
/// transport remains a separate production prerequisite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoordinatorReplicationSource {
    domain: CoordinatorPersistenceDomain,
    primary_identity: [u8; NulsHash::LENGTH],
    primary_epoch: u64,
}

impl CoordinatorReplicationSource {
    pub fn new(
        domain: CoordinatorPersistenceDomain,
        primary_identity: [u8; NulsHash::LENGTH],
        primary_epoch: u64,
    ) -> Result<Self> {
        if primary_identity == [0u8; NulsHash::LENGTH] {
            return Err(persistence(
                "coordinator replication primary identity must be non-zero",
            ));
        }
        if primary_epoch == 0 {
            return Err(persistence(
                "coordinator replication primary epoch must be non-zero",
            ));
        }
        Ok(Self {
            domain,
            primary_identity,
            primary_epoch,
        })
    }

    pub const fn domain(self) -> CoordinatorPersistenceDomain {
        self.domain
    }

    pub const fn primary_identity(self) -> [u8; NulsHash::LENGTH] {
        self.primary_identity
    }

    pub const fn primary_epoch(self) -> u64 {
        self.primary_epoch
    }
}

/// Durable source cursor stored by a standby in the same transaction as the
/// replicated checkpoint and WAL entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoordinatorReplicationProgress {
    source: CoordinatorReplicationSource,
    next_source_wal_offset: usize,
}

impl CoordinatorReplicationProgress {
    pub const fn version(&self) -> u16 {
        COORDINATOR_REPLICATION_PROGRESS_VERSION
    }

    pub const fn source(&self) -> CoordinatorReplicationSource {
        self.source
    }

    pub const fn next_source_wal_offset(&self) -> usize {
        self.next_source_wal_offset
    }

    pub(crate) const fn new(
        source: CoordinatorReplicationSource,
        next_source_wal_offset: usize,
    ) -> Self {
        Self {
            source,
            next_source_wal_offset,
        }
    }
}

pub struct RedbCoordinatorStateStore {
    path: PathBuf,
    domain: CoordinatorPersistenceDomain,
    engine: RedbEngine,
}

impl RedbCoordinatorStateStore {
    pub fn open(path: impl AsRef<Path>, domain: CoordinatorPersistenceDomain) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let engine = RedbEngine::open(
            &path,
            &StorageConfig {
                backend: StorageBackend::Redb,
            },
        )
        .map_err(storage_error)?;
        let store = Self {
            path,
            domain,
            engine,
        };
        store.initialize_or_validate_manifest()?;
        store.validate_consistency()?;
        Ok(store)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub const fn domain(&self) -> CoordinatorPersistenceDomain {
        self.domain
    }

    fn initialize_or_validate_manifest(&self) -> Result<()> {
        let expected = self.domain.manifest_bytes();
        match self.get(COORDINATOR_MANIFEST_KEY)? {
            Some(actual) if actual == expected => Ok(()),
            Some(_) => Err(persistence(
                "coordinator persistence manifest schema or chain domain mismatch",
            )),
            None => {
                let has_existing_state = self.get(COORDINATOR_WAL_COUNT_KEY)?.is_some()
                    || self.get(COORDINATOR_CHECKPOINT_KEY)?.is_some()
                    || self.get(COORDINATOR_CHECKPOINT_OFFSET_KEY)?.is_some()
                    || self.get(COORDINATOR_REPLICATION_PROGRESS_KEY)?.is_some()
                    || self.get(&coordinator_wal_key(0))?.is_some();
                if has_existing_state {
                    return Err(persistence(
                        "coordinator persistence manifest is missing from a non-empty store",
                    ));
                }
                let mut batch = WriteBatch::new();
                batch.put(
                    COORDINATOR_REDB_COLUMN_FAMILY,
                    COORDINATOR_MANIFEST_KEY,
                    expected,
                );
                batch.put(
                    COORDINATOR_REDB_COLUMN_FAMILY,
                    COORDINATOR_WAL_COUNT_KEY,
                    0u64.to_le_bytes(),
                );
                batch.put(
                    COORDINATOR_REDB_COLUMN_FAMILY,
                    COORDINATOR_CHECKPOINT_OFFSET_KEY,
                    0u64.to_le_bytes(),
                );
                self.engine.write_batch(batch).map_err(storage_error)
            }
        }
    }

    fn validate_consistency(&self) -> Result<()> {
        if self.get(COORDINATOR_MANIFEST_KEY)? != Some(self.domain.manifest_bytes()) {
            return Err(persistence(
                "coordinator persistence manifest schema or chain domain mismatch",
            ));
        }
        let wal_count = self.read_counter(COORDINATOR_WAL_COUNT_KEY)?;
        let checkpoint_offset = self.read_counter(COORDINATOR_CHECKPOINT_OFFSET_KEY)?;
        ensure_wal_capacity(wal_count)?;
        if checkpoint_offset > wal_count {
            return Err(persistence(format!(
                "checkpoint WAL offset {checkpoint_offset} exceeds WAL count {wal_count}"
            )));
        }

        let checkpoint = self.get(COORDINATOR_CHECKPOINT_KEY)?;
        match (checkpoint_offset, checkpoint) {
            (0, None) => {}
            (0, Some(_)) => {
                return Err(persistence(
                    "checkpoint record exists with a zero checkpoint WAL offset",
                ));
            }
            (_, None) => {
                return Err(persistence(
                    "checkpoint WAL offset exists without a checkpoint record",
                ));
            }
            (_, Some(record)) => {
                let state = decode_checkpoint_record(&record)?;
                let marker_index = checkpoint_offset - 1;
                let marker = self.read_wal_entry_u64(marker_index)?;
                if marker
                    != (CoordinatorWalEntry::CheckpointSaved {
                        last_checkpoint_height: state.last_checkpoint_height,
                    })
                {
                    return Err(persistence(
                        "latest checkpoint does not match its WAL checkpoint marker",
                    ));
                }
            }
        }

        for index in 0..wal_count {
            self.read_wal_entry_u64(index)?;
        }
        if self.get(&coordinator_wal_key(wal_count))?.is_some() {
            return Err(persistence(format!(
                "WAL contains an uncommitted or corrupt tail at offset {wal_count}"
            )));
        }
        if let Some(record) = self.get(COORDINATOR_REPLICATION_PROGRESS_KEY)? {
            let progress = decode_replication_progress_record(&record)?;
            if progress.source().domain() != self.domain {
                return Err(persistence(
                    "coordinator replication progress chain domain mismatch",
                ));
            }
            ensure_wal_capacity(
                u64::try_from(progress.next_source_wal_offset())
                    .map_err(|_| persistence("replication source WAL offset does not fit u64"))?,
            )?;
        }
        Ok(())
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.engine
            .get(COORDINATOR_REDB_COLUMN_FAMILY, key)
            .map_err(storage_error)
    }

    fn read_counter(&self, key: &[u8]) -> Result<u64> {
        let bytes = self
            .get(key)?
            .ok_or_else(|| persistence("coordinator persistence counter is missing"))?;
        let bytes: [u8; 8] = bytes
            .try_into()
            .map_err(|_| persistence("coordinator persistence counter has invalid length"))?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn read_wal_entry_u64(&self, index: u64) -> Result<CoordinatorWalEntry> {
        let record = self
            .get(&coordinator_wal_key(index))?
            .ok_or_else(|| persistence(format!("coordinator WAL entry {index} is missing")))?;
        decode_wal_record(&record)
    }

    fn commit_records_atomic(
        &mut self,
        checkpoint: Option<&CoordinatorPersistentState>,
        wal_entries: &[CoordinatorWalEntry],
        replication_progress: Option<CoordinatorReplicationProgress>,
    ) -> Result<()> {
        if wal_entries.len() > MAX_COORDINATOR_WAL_BATCH_ENTRIES {
            return Err(persistence(format!(
                "coordinator WAL batch has {} entries; limit is {MAX_COORDINATOR_WAL_BATCH_ENTRIES}",
                wal_entries.len()
            )));
        }
        if wal_entries
            .iter()
            .any(|entry| matches!(entry, CoordinatorWalEntry::CheckpointSaved { .. }))
        {
            return Err(persistence(
                "CheckpointSaved is a store-reserved WAL entry and cannot be appended directly",
            ));
        }
        if checkpoint.is_none() && wal_entries.is_empty() && replication_progress.is_none() {
            return Ok(());
        }

        let checkpoint_record = checkpoint.map(encode_checkpoint_record).transpose()?;
        let replication_progress_record = replication_progress
            .as_ref()
            .map(encode_replication_progress_record)
            .transpose()?;
        let mut wal_records = Vec::new();
        wal_records
            .try_reserve(wal_entries.len() + usize::from(checkpoint.is_some()))
            .map_err(|error| persistence(format!("cannot allocate WAL batch: {error}")))?;
        if let Some(state) = checkpoint {
            wal_records.push(encode_wal_record(&CoordinatorWalEntry::CheckpointSaved {
                last_checkpoint_height: state.last_checkpoint_height,
            })?);
        }
        for entry in wal_entries {
            wal_records.push(encode_wal_record(entry)?);
        }

        let current_count = self.read_counter(COORDINATOR_WAL_COUNT_KEY)?;
        ensure_wal_capacity(current_count)?;
        if self.get(&coordinator_wal_key(current_count))?.is_some() {
            return Err(persistence(format!(
                "refusing to append after corrupt WAL tail at offset {current_count}"
            )));
        }
        let additions = u64::try_from(wal_records.len())
            .map_err(|_| persistence("coordinator WAL batch length does not fit u64"))?;
        let new_count = current_count
            .checked_add(additions)
            .ok_or_else(|| persistence("coordinator WAL count overflow"))?;
        ensure_wal_capacity(new_count)?;

        let mut batch = WriteBatch::new();
        for (relative_index, record) in wal_records.into_iter().enumerate() {
            let relative_index = u64::try_from(relative_index)
                .map_err(|_| persistence("coordinator WAL relative index overflow"))?;
            let index = current_count
                .checked_add(relative_index)
                .ok_or_else(|| persistence("coordinator WAL index overflow"))?;
            batch.put(
                COORDINATOR_REDB_COLUMN_FAMILY,
                coordinator_wal_key(index),
                record,
            );
        }
        if let Some(record) = checkpoint_record {
            batch.put(
                COORDINATOR_REDB_COLUMN_FAMILY,
                COORDINATOR_CHECKPOINT_KEY,
                record,
            );
            let checkpoint_offset = current_count
                .checked_add(1)
                .ok_or_else(|| persistence("checkpoint WAL offset overflow"))?;
            batch.put(
                COORDINATOR_REDB_COLUMN_FAMILY,
                COORDINATOR_CHECKPOINT_OFFSET_KEY,
                checkpoint_offset.to_le_bytes(),
            );
        }
        if let Some(record) = replication_progress_record {
            batch.put(
                COORDINATOR_REDB_COLUMN_FAMILY,
                COORDINATOR_REPLICATION_PROGRESS_KEY,
                record,
            );
        }
        batch.put(
            COORDINATOR_REDB_COLUMN_FAMILY,
            COORDINATOR_WAL_COUNT_KEY,
            new_count.to_le_bytes(),
        );
        self.engine.write_batch(batch).map_err(storage_error)
    }

    fn recover_streaming(&self) -> Result<Option<CoordinatorPersistentState>> {
        let checkpoint = self.load_latest_checkpoint()?;
        let mut offset = self.latest_checkpoint_wal_offset()?;
        let count = self.wal_entry_count()?;
        if checkpoint.is_none() && count == 0 {
            return Ok(None);
        }
        let mut state = checkpoint.unwrap_or_else(|| CoordinatorPersistentState::empty(0));
        while offset < count {
            let batch_len = (count - offset).min(MAX_COORDINATOR_WAL_READ_BATCH_ENTRIES);
            let entries = self.wal_entries_from(offset, batch_len)?;
            if entries.len() != batch_len {
                return Err(persistence(
                    "coordinator WAL recovery returned a short batch",
                ));
            }
            state.replay_wal_entries(entries.iter());
            offset += entries.len();
        }
        Ok(Some(state))
    }
}

impl CoordinatorStateStore for RedbCoordinatorStateStore {
    fn commit_atomic(
        &mut self,
        checkpoint: Option<&CoordinatorPersistentState>,
        wal_entries: &[CoordinatorWalEntry],
    ) -> Result<()> {
        if self.replication_progress()?.is_some() {
            return Err(persistence(
                "replication-bound standby rejects ordinary coordinator writes",
            ));
        }
        self.commit_records_atomic(checkpoint, wal_entries, None)
    }

    fn load_latest_checkpoint(&self) -> Result<Option<CoordinatorPersistentState>> {
        self.get(COORDINATOR_CHECKPOINT_KEY)?
            .map(|record| decode_checkpoint_record(&record))
            .transpose()
    }

    fn wal_entry_count(&self) -> Result<usize> {
        let count = self.read_counter(COORDINATOR_WAL_COUNT_KEY)?;
        ensure_wal_capacity(count)?;
        usize::try_from(count).map_err(|_| persistence("coordinator WAL count does not fit usize"))
    }

    fn wal_entries_from(
        &self,
        start_offset: usize,
        max_entries: usize,
    ) -> Result<Vec<CoordinatorWalEntry>> {
        if max_entries > MAX_COORDINATOR_WAL_READ_BATCH_ENTRIES {
            return Err(persistence(format!(
                "coordinator WAL read requested {max_entries} entries; limit is {MAX_COORDINATOR_WAL_READ_BATCH_ENTRIES}"
            )));
        }
        let count = self.wal_entry_count()?;
        if start_offset > count {
            return Err(persistence(format!(
                "WAL start offset {start_offset} exceeds log length {count}"
            )));
        }
        let end = start_offset.saturating_add(max_entries).min(count);
        let mut entries = Vec::new();
        entries
            .try_reserve(end - start_offset)
            .map_err(|error| persistence(format!("cannot allocate WAL read batch: {error}")))?;
        for index in start_offset..end {
            let index = u64::try_from(index)
                .map_err(|_| persistence("coordinator WAL index does not fit u64"))?;
            entries.push(self.read_wal_entry_u64(index)?);
        }
        Ok(entries)
    }

    fn latest_checkpoint_wal_offset(&self) -> Result<usize> {
        let offset = self.read_counter(COORDINATOR_CHECKPOINT_OFFSET_KEY)?;
        let count = self.read_counter(COORDINATOR_WAL_COUNT_KEY)?;
        if offset > count {
            return Err(persistence(format!(
                "checkpoint WAL offset {offset} exceeds WAL count {count}"
            )));
        }
        usize::try_from(offset).map_err(|_| persistence("checkpoint WAL offset does not fit usize"))
    }

    fn replication_progress(&self) -> Result<Option<CoordinatorReplicationProgress>> {
        self.get(COORDINATOR_REPLICATION_PROGRESS_KEY)?
            .map(|record| decode_replication_progress_record(&record))
            .transpose()
    }

    fn commit_replication_atomic(
        &mut self,
        batch: &CoordinatorReplicationBatch,
    ) -> Result<CoordinatorReplicationProgress> {
        if batch.source.domain() != self.domain {
            return Err(persistence(
                "replication source chain domain does not match standby store domain",
            ));
        }
        let current = self.replication_progress()?;
        let current_checkpoint = self.load_latest_checkpoint()?;
        if current.is_none()
            && batch.checkpoint.is_none()
            && (self.wal_entry_count()? != 0 || current_checkpoint.is_some())
        {
            return Err(persistence(
                "cannot bind replication source to a non-empty standby without a checkpoint jump",
            ));
        }
        let progress = validate_replication_batch(current, current_checkpoint.as_ref(), batch)?;
        self.commit_records_atomic(
            batch.checkpoint.as_ref(),
            &batch.wal_entries,
            Some(progress),
        )?;
        Ok(progress)
    }

    fn replication_availability(&self) -> CoordinatorReplicationAvailability {
        CoordinatorReplicationAvailability::Experimental
    }

    fn recover_latest_state(&self) -> Result<Option<CoordinatorPersistentState>> {
        self.recover_streaming()
    }

    fn availability(&self) -> CoordinatorStateStoreAvailability {
        CoordinatorStateStoreAvailability::ProductionDurable
    }

    fn validate_for_production(&self) -> Result<()> {
        self.validate_consistency()?;
        if self.replication_progress()?.is_some() {
            return Err(persistence(
                "replication-bound standby is experimental until source authentication and promotion fencing are implemented",
            ));
        }
        Ok(())
    }
}

pub(crate) fn coordinator_wal_key(index: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(COORDINATOR_WAL_KEY_PREFIX.len() + 8);
    key.extend_from_slice(COORDINATOR_WAL_KEY_PREFIX);
    key.extend_from_slice(&index.to_be_bytes());
    key
}

fn ensure_wal_capacity(count: u64) -> Result<()> {
    let limit = u64::try_from(MAX_COORDINATOR_WAL_ENTRIES)
        .map_err(|_| persistence("coordinator WAL capacity does not fit u64"))?;
    if count > limit {
        return Err(persistence(format!(
            "coordinator WAL count {count} exceeds capacity {MAX_COORDINATOR_WAL_ENTRIES}"
        )));
    }
    Ok(())
}

fn storage_error(error: nuls_storage::StorageError) -> ComputePoolError {
    match error {
        nuls_storage::StorageError::IndeterminateCommit(message) => {
            ComputePoolError::PersistenceIndeterminate(format!(
                "redb coordinator commit status is unknown: {message}"
            ))
        }
        nuls_storage::StorageError::NeedsRecovery => ComputePoolError::PersistenceIndeterminate(
            "redb coordinator store is poisoned and must be reopened".to_owned(),
        ),
        error => persistence(format!("redb coordinator storage failure: {error}")),
    }
}

fn persistence(message: impl Into<String>) -> ComputePoolError {
    ComputePoolError::PersistenceError(message.into())
}

fn encode_checkpoint_record(state: &CoordinatorPersistentState) -> Result<Vec<u8>> {
    let payload = encode_state(state)?;
    encode_record(
        CHECKPOINT_RECORD_KIND,
        &payload,
        MAX_COORDINATOR_CHECKPOINT_PAYLOAD_BYTES,
    )
}

fn decode_checkpoint_record(record: &[u8]) -> Result<CoordinatorPersistentState> {
    let payload = decode_record(
        record,
        CHECKPOINT_RECORD_KIND,
        MAX_COORDINATOR_CHECKPOINT_PAYLOAD_BYTES,
    )?;
    decode_state(payload)
}

fn encode_wal_record(entry: &CoordinatorWalEntry) -> Result<Vec<u8>> {
    let payload = encode_wal_entry(entry)?;
    encode_record(WAL_RECORD_KIND, &payload, MAX_COORDINATOR_WAL_PAYLOAD_BYTES)
}

fn decode_wal_record(record: &[u8]) -> Result<CoordinatorWalEntry> {
    let payload = decode_record(record, WAL_RECORD_KIND, MAX_COORDINATOR_WAL_PAYLOAD_BYTES)?;
    decode_wal_entry(payload)
}

fn encode_replication_progress_record(
    progress: &CoordinatorReplicationProgress,
) -> Result<Vec<u8>> {
    let source = progress.source();
    let mut payload = Vec::with_capacity(REPLICATION_PROGRESS_PAYLOAD_BYTES);
    write_u16(&mut payload, COORDINATOR_REPLICATION_PROGRESS_VERSION);
    write_u16(&mut payload, source.domain().chain_id());
    payload.extend_from_slice(&source.domain().genesis_hash());
    payload.extend_from_slice(&source.primary_identity());
    write_u64(&mut payload, source.primary_epoch());
    write_u64(
        &mut payload,
        u64::try_from(progress.next_source_wal_offset())
            .map_err(|_| persistence("replication source WAL offset does not fit u64"))?,
    );
    if payload.len() != REPLICATION_PROGRESS_PAYLOAD_BYTES {
        return Err(persistence(
            "coordinator replication progress encoded to an unexpected length",
        ));
    }
    encode_record(
        REPLICATION_PROGRESS_RECORD_KIND,
        &payload,
        REPLICATION_PROGRESS_PAYLOAD_BYTES,
    )
}

fn decode_replication_progress_record(record: &[u8]) -> Result<CoordinatorReplicationProgress> {
    let payload = decode_record(
        record,
        REPLICATION_PROGRESS_RECORD_KIND,
        REPLICATION_PROGRESS_PAYLOAD_BYTES,
    )?;
    if payload.len() != REPLICATION_PROGRESS_PAYLOAD_BYTES {
        return Err(persistence(format!(
            "coordinator replication progress payload has {} bytes; expected {REPLICATION_PROGRESS_PAYLOAD_BYTES}",
            payload.len()
        )));
    }
    let mut decoder = Decoder::new(payload);
    let version = decoder.u16()?;
    if version != COORDINATOR_REPLICATION_PROGRESS_VERSION {
        return Err(persistence(format!(
            "unsupported coordinator replication progress version {version}"
        )));
    }
    let domain = CoordinatorPersistenceDomain::new(decoder.u16()?, decoder.array()?)?;
    let source = CoordinatorReplicationSource::new(domain, decoder.array()?, decoder.u64()?)?;
    let next_source_wal_offset = usize::try_from(decoder.u64()?)
        .map_err(|_| persistence("replication source WAL offset does not fit usize"))?;
    decoder.finish()?;
    ensure_wal_capacity(
        u64::try_from(next_source_wal_offset)
            .map_err(|_| persistence("replication source WAL offset does not fit u64"))?,
    )?;
    Ok(CoordinatorReplicationProgress::new(
        source,
        next_source_wal_offset,
    ))
}

fn encode_record(kind: u8, payload: &[u8], payload_limit: usize) -> Result<Vec<u8>> {
    if payload.len() > payload_limit {
        return Err(persistence(format!(
            "coordinator record payload has {} bytes; limit is {payload_limit}",
            payload.len()
        )));
    }
    let payload_len = u32::try_from(payload.len())
        .map_err(|_| persistence("coordinator record payload length does not fit u32"))?;
    let checksum = record_checksum(kind, payload_len, payload);
    let mut record = Vec::with_capacity(RECORD_HEADER_BYTES + payload.len());
    record.extend_from_slice(&COORDINATOR_RECORD_MAGIC);
    record.extend_from_slice(&COORDINATOR_RECORD_VERSION.to_le_bytes());
    record.push(kind);
    record.extend_from_slice(&payload_len.to_le_bytes());
    record.extend_from_slice(&checksum);
    record.extend_from_slice(payload);
    Ok(record)
}

fn decode_record(record: &[u8], expected_kind: u8, payload_limit: usize) -> Result<&[u8]> {
    if record.len() < RECORD_HEADER_BYTES {
        return Err(persistence("coordinator record header is truncated"));
    }
    if record.len() > RECORD_HEADER_BYTES.saturating_add(payload_limit) {
        return Err(persistence(format!(
            "coordinator record exceeds {} byte limit",
            RECORD_HEADER_BYTES + payload_limit
        )));
    }
    let mut reader = NulsReader::new(record);
    let magic = reader.read_array::<8>().map_err(codec_error)?;
    if magic != COORDINATOR_RECORD_MAGIC {
        return Err(persistence("coordinator record magic mismatch"));
    }
    let version = reader.read_u16().map_err(codec_error)?;
    if version != COORDINATOR_RECORD_VERSION {
        return Err(persistence(format!(
            "unsupported coordinator record version {version}"
        )));
    }
    let kind = reader.read_u8().map_err(codec_error)?;
    if kind != expected_kind {
        return Err(persistence(format!(
            "coordinator record kind {kind} does not match expected kind {expected_kind}"
        )));
    }
    let payload_len = reader.read_u32().map_err(codec_error)?;
    let payload_len = usize::try_from(payload_len)
        .map_err(|_| persistence("coordinator record length does not fit usize"))?;
    if payload_len > payload_limit {
        return Err(persistence(format!(
            "coordinator record payload has {payload_len} bytes; limit is {payload_limit}"
        )));
    }
    let checksum = reader
        .read_array::<{ NulsHash::LENGTH }>()
        .map_err(codec_error)?;
    let expected_len = RECORD_HEADER_BYTES
        .checked_add(payload_len)
        .ok_or_else(|| persistence("coordinator record length overflow"))?;
    if record.len() != expected_len {
        return Err(persistence(format!(
            "coordinator record length {} does not match header {expected_len}",
            record.len()
        )));
    }
    let payload = &record[RECORD_HEADER_BYTES..];
    if checksum != record_checksum(kind, payload_len as u32, payload) {
        return Err(persistence("coordinator record checksum mismatch"));
    }
    Ok(payload)
}

fn record_checksum(kind: u8, payload_len: u32, payload: &[u8]) -> [u8; NulsHash::LENGTH] {
    let mut input =
        Vec::with_capacity(COORDINATOR_RECORD_CHECKSUM_DOMAIN.len() + 2 + 1 + 4 + payload.len());
    input.extend_from_slice(COORDINATOR_RECORD_CHECKSUM_DOMAIN);
    input.extend_from_slice(&COORDINATOR_RECORD_VERSION.to_le_bytes());
    input.push(kind);
    input.extend_from_slice(&payload_len.to_le_bytes());
    input.extend_from_slice(payload);
    NulsHash::digest(input).into_bytes()
}

fn encode_state(state: &CoordinatorPersistentState) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    write_u16(&mut out, COORDINATOR_STATE_PAYLOAD_VERSION);
    write_u64(&mut out, state.last_checkpoint_height);
    encode_vec(&mut out, &state.providers, encode_provider_record)?;
    ensure_checkpoint_size(&out)?;
    encode_vec(&mut out, &state.current_epoch_shares, encode_share)?;
    ensure_checkpoint_size(&out)?;
    encode_vec(&mut out, &state.pending_rewards, encode_pending_reward)?;
    ensure_checkpoint_size(&out)?;
    encode_vec(&mut out, &state.active_challenges, encode_active_challenge)?;
    ensure_checkpoint_size(&out)?;
    encode_vec(
        &mut out,
        &state.partial_computation_results,
        encode_partial_result,
    )?;
    ensure_checkpoint_size(&out)?;
    encode_vec(
        &mut out,
        &state.provider_performance_scores,
        encode_provider_performance,
    )?;
    ensure_checkpoint_size(&out)?;
    encode_vec(&mut out, &state.pplns_share_history, encode_pplns_share)?;
    ensure_checkpoint_size(&out)?;
    encode_vec(&mut out, &state.blacklist_entries, encode_blacklist_entry)?;
    ensure_checkpoint_size(&out)?;
    Ok(out)
}

fn decode_state(payload: &[u8]) -> Result<CoordinatorPersistentState> {
    let mut decoder = Decoder::new(payload);
    let version = decoder.u16()?;
    if version != COORDINATOR_STATE_PAYLOAD_VERSION {
        return Err(persistence(format!(
            "unsupported coordinator checkpoint payload version {version}"
        )));
    }
    let last_checkpoint_height = decoder.u64()?;
    let providers = decode_vec(&mut decoder, decode_provider_record)?;
    let current_epoch_shares = decode_vec(&mut decoder, decode_share)?;
    let pending_rewards = decode_vec(&mut decoder, decode_pending_reward)?;
    let active_challenges = decode_vec(&mut decoder, decode_active_challenge)?;
    let partial_computation_results = decode_vec(&mut decoder, decode_partial_result)?;
    let provider_performance_scores = decode_vec(&mut decoder, decode_provider_performance)?;
    let pplns_share_history = decode_vec(&mut decoder, decode_pplns_share)?;
    let blacklist_entries = decode_vec(&mut decoder, decode_blacklist_entry)?;
    decoder.finish()?;
    Ok(CoordinatorPersistentState {
        providers,
        current_epoch_shares,
        pending_rewards,
        active_challenges,
        partial_computation_results,
        provider_performance_scores,
        pplns_share_history,
        blacklist_entries,
        last_checkpoint_height,
    })
}

fn encode_wal_entry(entry: &CoordinatorWalEntry) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    write_u16(&mut out, COORDINATOR_WAL_PAYLOAD_VERSION);
    match entry {
        CoordinatorWalEntry::CheckpointSaved {
            last_checkpoint_height,
        } => {
            write_u8(&mut out, 0);
            write_u64(&mut out, *last_checkpoint_height);
        }
        CoordinatorWalEntry::ProviderRecorded(record) => {
            write_u8(&mut out, 1);
            encode_provider_record(&mut out, record)?;
        }
        CoordinatorWalEntry::ActiveChallengeRecorded(challenge) => {
            write_u8(&mut out, 2);
            encode_active_challenge(&mut out, challenge)?;
        }
        CoordinatorWalEntry::ActiveChallengeCleared { challenge_id } => {
            write_u8(&mut out, 3);
            out.extend_from_slice(challenge_id);
        }
        CoordinatorWalEntry::ShareRecorded(share) => {
            write_u8(&mut out, 4);
            encode_share(&mut out, share)?;
        }
        CoordinatorWalEntry::PendingRewardRecorded(reward) => {
            write_u8(&mut out, 5);
            encode_pending_reward(&mut out, reward)?;
        }
        CoordinatorWalEntry::PartialResultRecorded(result) => {
            write_u8(&mut out, 6);
            encode_partial_result(&mut out, result)?;
        }
        CoordinatorWalEntry::ProviderPerformanceRecorded(record) => {
            write_u8(&mut out, 7);
            encode_provider_performance(&mut out, record)?;
        }
        CoordinatorWalEntry::BlacklistRecorded(entry) => {
            write_u8(&mut out, 8);
            encode_blacklist_entry(&mut out, entry)?;
        }
    }
    if out.len() > MAX_COORDINATOR_WAL_PAYLOAD_BYTES {
        return Err(persistence(format!(
            "coordinator WAL payload has {} bytes; limit is {MAX_COORDINATOR_WAL_PAYLOAD_BYTES}",
            out.len()
        )));
    }
    Ok(out)
}

fn decode_wal_entry(payload: &[u8]) -> Result<CoordinatorWalEntry> {
    let mut decoder = Decoder::new(payload);
    let version = decoder.u16()?;
    if version != COORDINATOR_WAL_PAYLOAD_VERSION {
        return Err(persistence(format!(
            "unsupported coordinator WAL payload version {version}"
        )));
    }
    let entry = match decoder.u8()? {
        0 => CoordinatorWalEntry::CheckpointSaved {
            last_checkpoint_height: decoder.u64()?,
        },
        1 => CoordinatorWalEntry::ProviderRecorded(decode_provider_record(&mut decoder)?),
        2 => CoordinatorWalEntry::ActiveChallengeRecorded(decode_active_challenge(&mut decoder)?),
        3 => CoordinatorWalEntry::ActiveChallengeCleared {
            challenge_id: decoder.array()?,
        },
        4 => CoordinatorWalEntry::ShareRecorded(decode_share(&mut decoder)?),
        5 => CoordinatorWalEntry::PendingRewardRecorded(decode_pending_reward(&mut decoder)?),
        6 => CoordinatorWalEntry::PartialResultRecorded(decode_partial_result(&mut decoder)?),
        7 => CoordinatorWalEntry::ProviderPerformanceRecorded(decode_provider_performance(
            &mut decoder,
        )?),
        8 => CoordinatorWalEntry::BlacklistRecorded(decode_blacklist_entry(&mut decoder)?),
        tag => {
            return Err(persistence(format!(
                "unknown coordinator WAL entry tag {tag}"
            )))
        }
    };
    decoder.finish()?;
    Ok(entry)
}

fn encode_provider_record(out: &mut Vec<u8>, record: &ProviderRecord) -> Result<()> {
    out.extend_from_slice(&record.provider_id);
    out.extend_from_slice(record.owner.as_bytes());
    encode_string(out, &record.endpoint, MAX_PROVIDER_ENDPOINT_BYTES)?;
    encode_hardware(out, &record.hardware)?;
    write_u8(out, encode_hardware_tier(record.tier));
    write_u8(out, encode_provider_status(record.status));
    write_u64(out, record.total_accepted_shares);
    write_u128(out, record.total_settled_reward);
    write_u128(out, record.stake_amount);
    write_u64(out, record.verified_tflops_x100);
    write_u64(out, record.last_heartbeat_height);
    write_u64(out, record.last_rebenchmark_epoch);
    Ok(())
}

fn decode_provider_record(decoder: &mut Decoder<'_>) -> Result<ProviderRecord> {
    let provider_id = decoder.array()?;
    let owner = Address::from_bytes(decoder.array::<ADDRESS_LENGTH>()?).map_err(codec_error)?;
    let endpoint = decoder.string(MAX_PROVIDER_ENDPOINT_BYTES)?;
    let hardware = decode_hardware(decoder)?;
    let tier = decode_hardware_tier(decoder.u8()?)?;
    let status = decode_provider_status(decoder.u8()?)?;
    Ok(ProviderRecord {
        provider_id,
        owner,
        endpoint,
        hardware,
        tier,
        status,
        total_accepted_shares: decoder.u64()?,
        total_settled_reward: decoder.u128()?,
        stake_amount: decoder.u128()?,
        verified_tflops_x100: decoder.u64()?,
        last_heartbeat_height: decoder.u64()?,
        last_rebenchmark_epoch: decoder.u64()?,
    })
}

fn encode_hardware(out: &mut Vec<u8>, hardware: &HardwareInfo) -> Result<()> {
    match &hardware.backend {
        BackendType::Cpu => write_u8(out, 0),
        BackendType::Cuda => write_u8(out, 1),
        BackendType::Metal => write_u8(out, 2),
        BackendType::Rocm => write_u8(out, 3),
        BackendType::Other(name) => {
            write_u8(out, 4);
            encode_string(out, name, MAX_BACKEND_NAME_BYTES)?;
        }
    }
    encode_string(out, &hardware.device_name, MAX_DEVICE_NAME_BYTES)?;
    write_u8(out, hardware.gpu_count);
    write_u32(out, hardware.total_vram_mb);
    write_u32(out, hardware.current_vram_usage_mb);
    write_u64(out, hardware.fp16_tflops_x100);
    Ok(())
}

fn decode_hardware(decoder: &mut Decoder<'_>) -> Result<HardwareInfo> {
    let backend = match decoder.u8()? {
        0 => BackendType::Cpu,
        1 => BackendType::Cuda,
        2 => BackendType::Metal,
        3 => BackendType::Rocm,
        4 => BackendType::Other(decoder.string(MAX_BACKEND_NAME_BYTES)?),
        tag => return Err(persistence(format!("unknown hardware backend tag {tag}"))),
    };
    let device_name = decoder.string(MAX_DEVICE_NAME_BYTES)?;
    let gpu_count = decoder.u8()?;
    let total_vram_mb = decoder.u32()?;
    let current_vram_usage_mb = decoder.u32()?;
    let fp16_tflops_x100 = decoder.u64()?;
    if current_vram_usage_mb > total_vram_mb {
        return Err(persistence(
            "persisted current VRAM usage exceeds total VRAM",
        ));
    }
    Ok(HardwareInfo {
        backend,
        device_name,
        gpu_count,
        total_vram_mb,
        current_vram_usage_mb,
        fp16_tflops_x100,
    })
}

fn encode_share(out: &mut Vec<u8>, share: &Share) -> Result<()> {
    out.extend_from_slice(&share.provider_id);
    out.extend_from_slice(&share.task_id);
    write_u64(out, share.epoch);
    write_u64(out, share.height);
    write_u64(out, share.difficulty);
    write_bool(out, share.accepted);
    Ok(())
}

fn decode_share(decoder: &mut Decoder<'_>) -> Result<Share> {
    Ok(Share {
        provider_id: decoder.array()?,
        task_id: decoder.array()?,
        epoch: decoder.u64()?,
        height: decoder.u64()?,
        difficulty: decoder.u64()?,
        accepted: decoder.boolean()?,
    })
}

fn encode_pending_reward(out: &mut Vec<u8>, reward: &PendingReward) -> Result<()> {
    out.extend_from_slice(&reward.provider_id);
    write_u64(out, reward.epoch);
    write_u128(out, reward.amount);
    Ok(())
}

fn decode_pending_reward(decoder: &mut Decoder<'_>) -> Result<PendingReward> {
    Ok(PendingReward {
        provider_id: decoder.array()?,
        epoch: decoder.u64()?,
        amount: decoder.u128()?,
    })
}

fn encode_active_challenge(out: &mut Vec<u8>, challenge: &ActiveChallengeState) -> Result<()> {
    out.extend_from_slice(&challenge.challenge_id);
    encode_u32_vec(
        out,
        &challenge.pending_partitions,
        MAX_CHALLENGE_PARTITIONS,
        "pending challenge partitions",
    )?;
    encode_hash_vec(
        out,
        &challenge.assigned_providers,
        MAX_CHALLENGE_PROVIDERS,
        "assigned challenge providers",
    )?;
    write_u64(out, challenge.assigned_height);
    write_u64(out, challenge.deadline_height);
    write_u64(out, challenge.timeout_ms);
    Ok(())
}

fn decode_active_challenge(decoder: &mut Decoder<'_>) -> Result<ActiveChallengeState> {
    Ok(ActiveChallengeState {
        challenge_id: decoder.array()?,
        pending_partitions: decoder.u32_vec(MAX_CHALLENGE_PARTITIONS)?,
        assigned_providers: decoder.hash_vec(MAX_CHALLENGE_PROVIDERS)?,
        assigned_height: decoder.u64()?,
        deadline_height: decoder.u64()?,
        timeout_ms: decoder.u64()?,
    })
}

fn encode_partial_result(out: &mut Vec<u8>, result: &PartialComputationResult) -> Result<()> {
    out.extend_from_slice(&result.challenge_id);
    write_u32(out, result.partition_id);
    out.extend_from_slice(&result.provider_id);
    out.extend_from_slice(&result.result_hash);
    encode_hash_vec(
        out,
        &result.intermediate_hashes,
        MAX_INTERMEDIATE_HASHES,
        "partial-result intermediate hashes",
    )?;
    write_u32(out, result.row_range_start);
    write_u32(out, result.row_range_end);
    write_u32(out, result.computation_time_ms);
    write_u64(out, result.received_at);
    Ok(())
}

fn decode_partial_result(decoder: &mut Decoder<'_>) -> Result<PartialComputationResult> {
    Ok(PartialComputationResult {
        challenge_id: decoder.array()?,
        partition_id: decoder.u32()?,
        provider_id: decoder.array()?,
        result_hash: decoder.array()?,
        intermediate_hashes: decoder.hash_vec(MAX_INTERMEDIATE_HASHES)?,
        row_range_start: decoder.u32()?,
        row_range_end: decoder.u32()?,
        computation_time_ms: decoder.u32()?,
        received_at: decoder.u64()?,
    })
}

fn encode_provider_performance(
    out: &mut Vec<u8>,
    record: &ProviderPerformanceRecord,
) -> Result<()> {
    out.extend_from_slice(&record.provider_id);
    write_u64(out, record.avg_latency_ms);
    write_u64(out, record.p99_latency_ms);
    write_u16(out, record.success_rate_bps);
    write_u64(out, record.composite_score);
    write_u8(out, record.consecutive_failures);
    write_bool(out, record.circuit_open);
    write_u64(out, record.total_tasks_completed);
    write_u64(out, record.last_updated_epoch);
    Ok(())
}

fn decode_provider_performance(decoder: &mut Decoder<'_>) -> Result<ProviderPerformanceRecord> {
    let record = ProviderPerformanceRecord {
        provider_id: decoder.array()?,
        avg_latency_ms: decoder.u64()?,
        p99_latency_ms: decoder.u64()?,
        success_rate_bps: decoder.u16()?,
        composite_score: decoder.u64()?,
        consecutive_failures: decoder.u8()?,
        circuit_open: decoder.boolean()?,
        total_tasks_completed: decoder.u64()?,
        last_updated_epoch: decoder.u64()?,
    };
    if record.success_rate_bps > 10_000 {
        return Err(persistence(
            "persisted provider success rate exceeds 10000 bps",
        ));
    }
    Ok(record)
}

fn encode_pplns_share(out: &mut Vec<u8>, share: &PplnsShareRecord) -> Result<()> {
    out.extend_from_slice(&share.provider_id);
    out.extend_from_slice(&share.task_id);
    write_u64(out, share.epoch);
    write_u64(out, share.block_height);
    write_u64(out, share.share_weight);
    write_u64(out, share.challenge_difficulty);
    write_bool(out, share.accepted);
    Ok(())
}

fn decode_pplns_share(decoder: &mut Decoder<'_>) -> Result<PplnsShareRecord> {
    Ok(PplnsShareRecord {
        provider_id: decoder.array()?,
        task_id: decoder.array()?,
        epoch: decoder.u64()?,
        block_height: decoder.u64()?,
        share_weight: decoder.u64()?,
        challenge_difficulty: decoder.u64()?,
        accepted: decoder.boolean()?,
    })
}

fn encode_blacklist_entry(out: &mut Vec<u8>, entry: &BlacklistPersistEntry) -> Result<()> {
    out.extend_from_slice(&entry.provider_id);
    write_u32(out, entry.consecutive_blacklists);
    write_u64(out, entry.blacklisted_at_secs);
    write_u64(out, entry.ttl_secs);
    write_u8(out, encode_blacklist_reason(entry.reason));
    Ok(())
}

fn decode_blacklist_entry(decoder: &mut Decoder<'_>) -> Result<BlacklistPersistEntry> {
    Ok(BlacklistPersistEntry {
        provider_id: decoder.array()?,
        consecutive_blacklists: decoder.u32()?,
        blacklisted_at_secs: decoder.u64()?,
        ttl_secs: decoder.u64()?,
        reason: decode_blacklist_reason(decoder.u8()?)?,
    })
}

fn encode_vec<T>(
    out: &mut Vec<u8>,
    items: &[T],
    encode_item: fn(&mut Vec<u8>, &T) -> Result<()>,
) -> Result<()> {
    if items.len() > MAX_COORDINATOR_COLLECTION_ITEMS {
        return Err(persistence(format!(
            "coordinator collection has {} items; limit is {MAX_COORDINATOR_COLLECTION_ITEMS}",
            items.len()
        )));
    }
    write_var_u64(out, items.len() as u64);
    for item in items {
        encode_item(out, item)?;
        ensure_checkpoint_size(out)?;
    }
    Ok(())
}

fn decode_vec<T>(
    decoder: &mut Decoder<'_>,
    decode_item: fn(&mut Decoder<'_>) -> Result<T>,
) -> Result<Vec<T>> {
    let count = decoder.count(MAX_COORDINATOR_COLLECTION_ITEMS)?;
    let mut items = Vec::new();
    items
        .try_reserve(count)
        .map_err(|error| persistence(format!("cannot allocate coordinator collection: {error}")))?;
    for _ in 0..count {
        items.push(decode_item(decoder)?);
    }
    Ok(items)
}

fn encode_u32_vec(out: &mut Vec<u8>, items: &[u32], max_items: usize, label: &str) -> Result<()> {
    ensure_item_count(items.len(), max_items, label)?;
    write_var_u64(out, items.len() as u64);
    for value in items {
        write_u32(out, *value);
    }
    Ok(())
}

fn encode_hash_vec(
    out: &mut Vec<u8>,
    items: &[[u8; NulsHash::LENGTH]],
    max_items: usize,
    label: &str,
) -> Result<()> {
    ensure_item_count(items.len(), max_items, label)?;
    write_var_u64(out, items.len() as u64);
    for value in items {
        out.extend_from_slice(value);
    }
    Ok(())
}

fn ensure_item_count(actual: usize, max: usize, label: &str) -> Result<()> {
    if actual > max {
        return Err(persistence(format!(
            "{label} has {actual} items; limit is {max}"
        )));
    }
    Ok(())
}

fn encode_string(out: &mut Vec<u8>, value: &str, max_bytes: usize) -> Result<()> {
    if value.len() > max_bytes {
        return Err(persistence(format!(
            "coordinator string has {} bytes; limit is {max_bytes}",
            value.len()
        )));
    }
    write_var_bytes(out, value.as_bytes());
    Ok(())
}

fn write_bool(out: &mut Vec<u8>, value: bool) {
    write_u8(out, u8::from(value));
}

fn ensure_checkpoint_size(bytes: &[u8]) -> Result<()> {
    if bytes.len() > MAX_COORDINATOR_CHECKPOINT_PAYLOAD_BYTES {
        return Err(persistence(format!(
            "coordinator checkpoint payload has {} bytes; limit is {MAX_COORDINATOR_CHECKPOINT_PAYLOAD_BYTES}",
            bytes.len()
        )));
    }
    Ok(())
}

fn encode_hardware_tier(tier: HardwareTier) -> u8 {
    match tier {
        HardwareTier::Tier0Cpu => 0,
        HardwareTier::Tier1EntryGpu => 1,
        HardwareTier::Tier2MidGpu => 2,
        HardwareTier::Tier3HighGpu => 3,
        HardwareTier::Tier4MultiGpu => 4,
    }
}

fn decode_hardware_tier(tag: u8) -> Result<HardwareTier> {
    match tag {
        0 => Ok(HardwareTier::Tier0Cpu),
        1 => Ok(HardwareTier::Tier1EntryGpu),
        2 => Ok(HardwareTier::Tier2MidGpu),
        3 => Ok(HardwareTier::Tier3HighGpu),
        4 => Ok(HardwareTier::Tier4MultiGpu),
        _ => Err(persistence(format!("unknown hardware tier tag {tag}"))),
    }
}

fn encode_provider_status(status: ProviderStatus) -> u8 {
    match status {
        ProviderStatus::Idle => 0,
        ProviderStatus::Busy => 1,
        ProviderStatus::Stale => 2,
        ProviderStatus::Disconnected => 3,
    }
}

fn decode_provider_status(tag: u8) -> Result<ProviderStatus> {
    match tag {
        0 => Ok(ProviderStatus::Idle),
        1 => Ok(ProviderStatus::Busy),
        2 => Ok(ProviderStatus::Stale),
        3 => Ok(ProviderStatus::Disconnected),
        _ => Err(persistence(format!("unknown provider status tag {tag}"))),
    }
}

fn encode_blacklist_reason(reason: BlacklistReason) -> u8 {
    match reason {
        BlacklistReason::InvalidShare => 0,
        BlacklistReason::ConsecutiveFailures => 1,
        BlacklistReason::BenchmarkMismatch => 2,
        BlacklistReason::OperatorAction => 3,
    }
}

fn decode_blacklist_reason(tag: u8) -> Result<BlacklistReason> {
    match tag {
        0 => Ok(BlacklistReason::InvalidShare),
        1 => Ok(BlacklistReason::ConsecutiveFailures),
        2 => Ok(BlacklistReason::BenchmarkMismatch),
        3 => Ok(BlacklistReason::OperatorAction),
        _ => Err(persistence(format!("unknown blacklist reason tag {tag}"))),
    }
}

fn codec_error(error: impl std::fmt::Display) -> ComputePoolError {
    persistence(format!("invalid coordinator persistence encoding: {error}"))
}

struct Decoder<'a> {
    reader: NulsReader<'a>,
}

impl<'a> Decoder<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self {
            reader: NulsReader::new(bytes),
        }
    }

    fn u8(&mut self) -> Result<u8> {
        self.reader.read_u8().map_err(codec_error)
    }

    fn u16(&mut self) -> Result<u16> {
        self.reader.read_u16().map_err(codec_error)
    }

    fn u32(&mut self) -> Result<u32> {
        self.reader.read_u32().map_err(codec_error)
    }

    fn u64(&mut self) -> Result<u64> {
        self.reader.read_u64().map_err(codec_error)
    }

    fn u128(&mut self) -> Result<u128> {
        self.reader.read_u128().map_err(codec_error)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.reader.read_array().map_err(codec_error)
    }

    fn boolean(&mut self) -> Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            tag => Err(persistence(format!("invalid persisted boolean tag {tag}"))),
        }
    }

    fn count(&mut self, max: usize) -> Result<usize> {
        let count = self.reader.read_var_u64().map_err(codec_error)?;
        let count = usize::try_from(count)
            .map_err(|_| persistence("coordinator collection count does not fit usize"))?;
        if count > max {
            return Err(persistence(format!(
                "coordinator collection count {count} exceeds limit {max}"
            )));
        }
        Ok(count)
    }

    fn string(&mut self, max_bytes: usize) -> Result<String> {
        let bytes = self.reader.read_var_bytes(max_bytes).map_err(codec_error)?;
        String::from_utf8(bytes).map_err(codec_error)
    }

    fn u32_vec(&mut self, max_items: usize) -> Result<Vec<u32>> {
        let count = self.count(max_items)?;
        let mut items = Vec::new();
        items.try_reserve(count).map_err(|error| {
            persistence(format!("cannot allocate persisted u32 collection: {error}"))
        })?;
        for _ in 0..count {
            items.push(self.u32()?);
        }
        Ok(items)
    }

    fn hash_vec(&mut self, max_items: usize) -> Result<Vec<[u8; NulsHash::LENGTH]>> {
        let count = self.count(max_items)?;
        let mut items = Vec::new();
        items.try_reserve(count).map_err(|error| {
            persistence(format!(
                "cannot allocate persisted hash collection: {error}"
            ))
        })?;
        for _ in 0..count {
            items.push(self.array()?);
        }
        Ok(items)
    }

    fn finish(self) -> Result<()> {
        if self.reader.is_finished() {
            Ok(())
        } else {
            Err(persistence(
                "coordinator persistence payload has trailing bytes",
            ))
        }
    }
}
