//! Storage engine abstractions and in-memory test implementation.

pub mod historical_snapshot;
#[cfg(test)]
mod overlay_tests;

pub use historical_snapshot::{
    HistoricalSnapshotChunk, HistoricalSnapshotManifest, HistoricalSnapshotStore,
    HISTORICAL_SNAPSHOT_CF, SNAPSHOT_MANIFEST_VERSION,
};

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{Read, Seek, SeekFrom, Write};
use std::mem::size_of;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use nuls_core::serialize::{write_var_bytes, write_var_u64, NulsReader};
use nuls_core::NulsHash;
use redb::{ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};
use thiserror::Error;

pub type Result<T> = std::result::Result<T, StorageError>;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum StorageError {
    #[error("storage lock poisoned")]
    LockPoisoned,
    #[error("storage I/O failed: {0}")]
    Io(String),
    #[error("storage database is already open: {0}")]
    AlreadyOpen(String),
    #[error("storage commit result is indeterminate: {0}")]
    IndeterminateCommit(String),
    #[error("storage engine requires reopen and recovery")]
    NeedsRecovery,
    #[error("storage snapshot is too large: {actual} bytes exceeds {limit} byte limit")]
    SnapshotTooLarge { actual: u64, limit: u64 },
    #[error("storage data corrupted: {0}")]
    Corrupted(String),
    #[error("state proof does not match key")]
    ProofKeyMismatch,
    #[error("state proof does not match value")]
    ProofValueMismatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageBackend {
    RustDisk,
    Redb,
    Memory,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageConfig {
    pub backend: StorageBackend,
}

/// Deterministic inventory proven equal on both sides of an offline migration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageMigrationReport {
    /// Number of column families, including empty column families.
    pub column_family_count: u64,
    /// Total number of key/value records across all column families.
    pub record_count: u64,
    /// Order-stable digest over every column family, key, and value.
    pub digest: NulsHash,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            backend: StorageBackend::Memory,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteOp {
    Put {
        cf: String,
        key: Vec<u8>,
        value: Vec<u8>,
    },
    Delete {
        cf: String,
        key: Vec<u8>,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WriteBatch {
    ops: Vec<WriteOp>,
}

impl WriteBatch {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn put(
        &mut self,
        cf: impl Into<String>,
        key: impl Into<Vec<u8>>,
        value: impl Into<Vec<u8>>,
    ) {
        self.ops.push(WriteOp::Put {
            cf: cf.into(),
            key: key.into(),
            value: value.into(),
        });
    }

    pub fn delete(&mut self, cf: impl Into<String>, key: impl Into<Vec<u8>>) {
        self.ops.push(WriteOp::Delete {
            cf: cf.into(),
            key: key.into(),
        });
    }

    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    pub fn len(&self) -> usize {
        self.ops.len()
    }

    pub fn ops(&self) -> &[WriteOp] {
        &self.ops
    }
}

pub type StorageIterator = Box<dyn Iterator<Item = (Vec<u8>, Vec<u8>)> + Send>;

pub trait StorageSnapshot: Send + Sync {
    fn get(&self, cf: &str, key: &[u8]) -> Result<Option<Vec<u8>>>;
    fn iterator(&self, cf: &str, prefix: &[u8]) -> StorageIterator;
}

pub trait StorageEngine: Send + Sync {
    fn open(path: &Path, config: &StorageConfig) -> Result<Self>
    where
        Self: Sized;

    fn get(&self, cf: &str, key: &[u8]) -> Result<Option<Vec<u8>>>;
    fn put(&self, cf: &str, key: &[u8], value: &[u8]) -> Result<()>;
    fn delete(&self, cf: &str, key: &[u8]) -> Result<()>;
    fn write_batch(&self, batch: WriteBatch) -> Result<()>;
    fn iterator(&self, cf: &str, prefix: &[u8]) -> StorageIterator;
    fn create_snapshot(&self) -> Result<Box<dyn StorageSnapshot>>;
    fn compact(&self, cf: &str) -> Result<()>;
    fn backup(&self, path: &Path) -> Result<()>;
}

type Tables = BTreeMap<String, BTreeMap<Vec<u8>, Vec<u8>>>;

const SNAPSHOT_MAGIC: [u8; 8] = *b"NULSSTRG";
const SNAPSHOT_VERSION: u16 = 1;
const SNAPSHOT_CHECKSUM_DOMAIN: &[u8] = b"nuls-storage-snapshot-checksum-v1";
const SNAPSHOT_VERSION_OFFSET: usize = SNAPSHOT_MAGIC.len();
const SNAPSHOT_PAYLOAD_LENGTH_OFFSET: usize = SNAPSHOT_VERSION_OFFSET + size_of::<u16>();
const SNAPSHOT_CHECKSUM_OFFSET: usize = SNAPSHOT_PAYLOAD_LENGTH_OFFSET + size_of::<u64>();
const SNAPSHOT_HEADER_LEN: usize = SNAPSHOT_CHECKSUM_OFFSET + NulsHash::LENGTH;
const MAX_SNAPSHOT_FILE_BYTES: u64 = 1024 * 1024 * 1024;

const REDB_DATA_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("nuls_mars_kv_v1");
const REDB_METADATA_TABLE: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("nuls_mars_metadata_v1");
const REDB_SCHEMA_KEY: &[u8] = b"storage_schema";
const REDB_SCHEMA_VALUE: &[u8] = b"NULS-MARS-REDB-V1";
const REDB_CF_CATALOG_PREFIX: &[u8] = b"column_family\0";
const REDB_CF_CATALOG_VALUE: &[u8] = b"present-v1";
const MIGRATION_DIGEST_DOMAIN: &[u8] = b"nuls-storage-migration-inventory-v1";
const REDB_CACHE_SIZE_BYTES: usize = 64 * 1024 * 1024;
static REDB_BACKUP_COUNTER: AtomicU64 = AtomicU64::new(1);

fn read_snapshot_file_with_limit(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let file = File::open(path).map_err(|err| StorageError::Io(err.to_string()))?;
    let file_length = file
        .metadata()
        .map_err(|err| StorageError::Io(err.to_string()))?
        .len();
    if file_length > limit {
        return Err(StorageError::SnapshotTooLarge {
            actual: file_length,
            limit,
        });
    }

    let read_limit = limit
        .checked_add(1)
        .ok_or_else(|| StorageError::Io("snapshot read limit overflow".to_owned()))?;
    let mut bytes = Vec::new();
    file.take(read_limit)
        .read_to_end(&mut bytes)
        .map_err(|err| StorageError::Io(err.to_string()))?;
    let actual = u64::try_from(bytes.len()).map_err(|_| StorageError::SnapshotTooLarge {
        actual: u64::MAX,
        limit,
    })?;
    if actual > limit {
        return Err(StorageError::SnapshotTooLarge { actual, limit });
    }
    Ok(bytes)
}

fn snapshot_temp_path(path: &Path) -> PathBuf {
    let mut path = path.as_os_str().to_os_string();
    path.push(".tmp");
    PathBuf::from(path)
}

fn snapshot_lock_path(path: &Path) -> PathBuf {
    let mut path = path.as_os_str().to_os_string();
    path.push(".lock");
    PathBuf::from(path)
}

fn private_open_options() -> OpenOptions {
    let options = OpenOptions::new();
    #[cfg(unix)]
    let options = {
        let mut options = options;
        options.mode(0o600);
        options
    };
    options
}

#[cfg(unix)]
fn enforce_private_permissions(file: &File) -> Result<()> {
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|err| StorageError::Io(err.to_string()))
}

#[cfg(not(unix))]
fn enforce_private_permissions(_file: &File) -> Result<()> {
    Ok(())
}

fn snapshot_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

#[cfg(unix)]
fn sync_directory(path: &Path) -> Result<()> {
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|err| StorageError::Io(err.to_string()))
}

#[cfg(not(unix))]
fn sync_directory(_path: &Path) -> Result<()> {
    Err(StorageError::Io(
        "durable snapshot publication requires parent-directory sync support".to_owned(),
    ))
}

fn encode_tables(tables: &Tables) -> Vec<u8> {
    let mut out = Vec::new();
    write_var_u64(&mut out, tables.len() as u64);
    for (cf, entries) in tables {
        write_var_bytes(&mut out, cf.as_bytes());
        write_var_u64(&mut out, entries.len() as u64);
        for (key, value) in entries {
            write_var_bytes(&mut out, key);
            write_var_bytes(&mut out, value);
        }
    }
    out
}

fn decode_tables(bytes: &[u8]) -> Result<Tables> {
    let mut reader = NulsReader::new(bytes);
    let cf_count = reader
        .read_var_u64()
        .map_err(|err| StorageError::Corrupted(err.to_string()))? as usize;
    let mut tables = BTreeMap::new();
    for _ in 0..cf_count {
        let cf = reader
            .read_var_bytes(bytes.len())
            .map_err(|err| StorageError::Corrupted(err.to_string()))?;
        let cf = String::from_utf8(cf).map_err(|err| StorageError::Corrupted(err.to_string()))?;
        let entry_count = reader
            .read_var_u64()
            .map_err(|err| StorageError::Corrupted(err.to_string()))?
            as usize;
        let mut entries = BTreeMap::new();
        for _ in 0..entry_count {
            let key = reader
                .read_var_bytes(bytes.len())
                .map_err(|err| StorageError::Corrupted(err.to_string()))?;
            let value = reader
                .read_var_bytes(bytes.len())
                .map_err(|err| StorageError::Corrupted(err.to_string()))?;
            entries.insert(key, value);
        }
        tables.insert(cf, entries);
    }
    if !reader.is_finished() {
        return Err(StorageError::Corrupted(
            "trailing bytes in storage file".to_owned(),
        ));
    }
    Ok(tables)
}

fn snapshot_checksum(payload_length: u64, payload: &[u8]) -> NulsHash {
    let mut checksum_input = Vec::new();
    checksum_input.extend_from_slice(SNAPSHOT_CHECKSUM_DOMAIN);
    checksum_input.extend_from_slice(&SNAPSHOT_MAGIC);
    checksum_input.extend_from_slice(&SNAPSHOT_VERSION.to_be_bytes());
    checksum_input.extend_from_slice(&payload_length.to_be_bytes());
    checksum_input.extend_from_slice(payload);
    NulsHash::digest(checksum_input)
}

fn encode_snapshot(tables: &Tables) -> Result<Vec<u8>> {
    let payload = encode_tables(tables);
    let payload_length = u64::try_from(payload.len())
        .map_err(|_| StorageError::Io("snapshot payload exceeds u64 length".to_owned()))?;
    let snapshot_length = SNAPSHOT_HEADER_LEN
        .checked_add(payload.len())
        .ok_or_else(|| StorageError::Io("snapshot length overflow".to_owned()))?;
    let checksum = snapshot_checksum(payload_length, &payload);

    let mut snapshot = Vec::with_capacity(snapshot_length);
    snapshot.extend_from_slice(&SNAPSHOT_MAGIC);
    snapshot.extend_from_slice(&SNAPSHOT_VERSION.to_be_bytes());
    snapshot.extend_from_slice(&payload_length.to_be_bytes());
    snapshot.extend_from_slice(checksum.as_bytes());
    snapshot.extend_from_slice(&payload);
    Ok(snapshot)
}

fn decode_snapshot(bytes: &[u8]) -> Result<Tables> {
    if bytes.len() < SNAPSHOT_HEADER_LEN {
        return Err(StorageError::Corrupted(
            "snapshot header is truncated".to_owned(),
        ));
    }
    if bytes[..SNAPSHOT_MAGIC.len()] != SNAPSHOT_MAGIC {
        return Err(StorageError::Corrupted(
            "snapshot magic does not match".to_owned(),
        ));
    }

    let version = u16::from_be_bytes([
        bytes[SNAPSHOT_VERSION_OFFSET],
        bytes[SNAPSHOT_VERSION_OFFSET + 1],
    ]);
    if version != SNAPSHOT_VERSION {
        return Err(StorageError::Corrupted(format!(
            "unsupported snapshot version {version}"
        )));
    }

    let mut payload_length_bytes = [0_u8; size_of::<u64>()];
    payload_length_bytes
        .copy_from_slice(&bytes[SNAPSHOT_PAYLOAD_LENGTH_OFFSET..SNAPSHOT_CHECKSUM_OFFSET]);
    let payload_length = u64::from_be_bytes(payload_length_bytes);
    let payload_length = usize::try_from(payload_length).map_err(|_| {
        StorageError::Corrupted("snapshot payload length exceeds platform limits".to_owned())
    })?;
    let expected_length = SNAPSHOT_HEADER_LEN
        .checked_add(payload_length)
        .ok_or_else(|| StorageError::Corrupted("snapshot length overflow".to_owned()))?;
    if bytes.len() < expected_length {
        return Err(StorageError::Corrupted(
            "snapshot payload is truncated".to_owned(),
        ));
    }
    if bytes.len() > expected_length {
        return Err(StorageError::Corrupted(
            "trailing bytes after snapshot payload".to_owned(),
        ));
    }

    let stored_checksum = &bytes[SNAPSHOT_CHECKSUM_OFFSET..SNAPSHOT_HEADER_LEN];
    let payload = &bytes[SNAPSHOT_HEADER_LEN..expected_length];
    let calculated_checksum = snapshot_checksum(payload_length as u64, payload);
    if stored_checksum != calculated_checksum.as_bytes() {
        return Err(StorageError::Corrupted(
            "snapshot checksum does not match".to_owned(),
        ));
    }

    decode_tables(payload)
}

#[derive(Debug)]
pub struct RustDiskEngine {
    path: PathBuf,
    _lock_file: File,
    poisoned: AtomicBool,
    tables: RwLock<Arc<Tables>>,
}

impl RustDiskEngine {
    fn new(path: PathBuf, lock_file: File, tables: Tables) -> Self {
        Self {
            path,
            _lock_file: lock_file,
            poisoned: AtomicBool::new(false),
            tables: RwLock::new(Arc::new(tables)),
        }
    }

    pub fn db_path(&self) -> &Path {
        &self.path
    }

    fn read_tables(&self) -> Result<std::sync::RwLockReadGuard<'_, Arc<Tables>>> {
        let tables = self.tables.read().map_err(|_| StorageError::LockPoisoned)?;
        self.ensure_healthy()?;
        Ok(tables)
    }

    fn write_tables(&self) -> Result<std::sync::RwLockWriteGuard<'_, Arc<Tables>>> {
        let tables = self
            .tables
            .write()
            .map_err(|_| StorageError::LockPoisoned)?;
        self.ensure_healthy()?;
        Ok(tables)
    }

    fn ensure_healthy(&self) -> Result<()> {
        if self.poisoned.load(Ordering::Acquire) {
            return Err(StorageError::NeedsRecovery);
        }
        Ok(())
    }

    fn indeterminate_commit(&self, error: StorageError) -> StorageError {
        self.poisoned.store(true, Ordering::Release);
        StorageError::IndeterminateCommit(error.to_string())
    }

    fn persist_tables(&self, tables: &Tables) -> Result<()> {
        self.persist_tables_with_before_publish(tables, || Ok(()))
    }

    fn persist_tables_with_before_publish<F>(
        &self,
        tables: &Tables,
        before_publish: F,
    ) -> Result<()>
    where
        F: FnOnce() -> Result<()>,
    {
        self.persist_tables_with_publish_hooks(tables, before_publish, || Ok(()))
    }

    fn persist_tables_with_publish_hooks<F, G>(
        &self,
        tables: &Tables,
        before_publish: F,
        after_publish: G,
    ) -> Result<()>
    where
        F: FnOnce() -> Result<()>,
        G: FnOnce() -> Result<()>,
    {
        self.ensure_healthy()?;
        let parent = snapshot_parent(&self.path);
        fs::create_dir_all(parent).map_err(|err| StorageError::Io(err.to_string()))?;
        let bytes = encode_snapshot(tables)?;
        let temp_path = snapshot_temp_path(&self.path);
        let mut temp_options = private_open_options();
        let mut file = temp_options
            .create(true)
            .truncate(true)
            .write(true)
            .open(&temp_path)
            .map_err(|err| StorageError::Io(err.to_string()))?;
        enforce_private_permissions(&file)?;
        file.write_all(&bytes)
            .map_err(|err| StorageError::Io(err.to_string()))?;
        file.flush()
            .map_err(|err| StorageError::Io(err.to_string()))?;
        file.sync_all()
            .map_err(|err| StorageError::Io(err.to_string()))?;
        before_publish()?;
        drop(file);
        fs::rename(&temp_path, &self.path).map_err(|err| StorageError::Io(err.to_string()))?;
        if let Err(error) = after_publish() {
            return Err(self.indeterminate_commit(error));
        }
        if let Err(error) = sync_directory(parent) {
            return Err(self.indeterminate_commit(error));
        }
        Ok(())
    }
}

impl StorageEngine for RustDiskEngine {
    fn open(path: &Path, config: &StorageConfig) -> Result<Self> {
        if config.backend != StorageBackend::RustDisk {
            return Err(StorageError::Io(
                "cannot open RustDiskEngine with a different backend".to_owned(),
            ));
        }
        let path = path.to_path_buf();
        let parent = snapshot_parent(&path);
        fs::create_dir_all(parent).map_err(|err| StorageError::Io(err.to_string()))?;
        let lock_path = snapshot_lock_path(&path);
        let mut lock_options = private_open_options();
        let lock_file = lock_options
            .create(true)
            .read(true)
            .write(true)
            .open(&lock_path)
            .map_err(|err| StorageError::Io(err.to_string()))?;
        match lock_file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                return Err(StorageError::AlreadyOpen(path.display().to_string()));
            }
            Err(TryLockError::Error(err)) => {
                return Err(StorageError::Io(err.to_string()));
            }
        }
        enforce_private_permissions(&lock_file)?;
        let tables = if path.exists() {
            let bytes = read_snapshot_file_with_limit(&path, MAX_SNAPSHOT_FILE_BYTES)?;
            decode_snapshot(&bytes)?
        } else {
            BTreeMap::new()
        };
        Ok(Self::new(path, lock_file, tables))
    }

    fn get(&self, cf: &str, key: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(self
            .read_tables()?
            .get(cf)
            .and_then(|table| table.get(key).cloned()))
    }

    fn put(&self, cf: &str, key: &[u8], value: &[u8]) -> Result<()> {
        let mut tables = self.write_tables()?;
        let mut candidate = (**tables).clone();
        candidate
            .entry(cf.to_owned())
            .or_default()
            .insert(key.to_vec(), value.to_vec());
        self.persist_tables(&candidate)?;
        *tables = Arc::new(candidate);
        Ok(())
    }

    fn delete(&self, cf: &str, key: &[u8]) -> Result<()> {
        let mut tables = self.write_tables()?;
        let mut candidate = (**tables).clone();
        if let Some(table) = candidate.get_mut(cf) {
            table.remove(key);
        }
        self.persist_tables(&candidate)?;
        *tables = Arc::new(candidate);
        Ok(())
    }

    fn write_batch(&self, batch: WriteBatch) -> Result<()> {
        let mut tables = self.write_tables()?;
        let mut candidate = (**tables).clone();
        for op in batch.ops {
            match op {
                WriteOp::Put { cf, key, value } => {
                    candidate.entry(cf).or_default().insert(key, value);
                }
                WriteOp::Delete { cf, key } => {
                    if let Some(table) = candidate.get_mut(&cf) {
                        table.remove(&key);
                    }
                }
            }
        }
        self.persist_tables(&candidate)?;
        *tables = Arc::new(candidate);
        Ok(())
    }

    fn iterator(&self, cf: &str, prefix: &[u8]) -> StorageIterator {
        let items = self
            .read_tables()
            .ok()
            .and_then(|tables| tables.get(cf).cloned())
            .unwrap_or_default()
            .into_iter()
            .filter(move |(key, _)| key.starts_with(prefix))
            .collect::<Vec<_>>();
        Box::new(items.into_iter())
    }

    fn create_snapshot(&self) -> Result<Box<dyn StorageSnapshot>> {
        Ok(Box::new(SharedTablesSnapshot {
            tables: Arc::clone(&*self.read_tables()?),
        }))
    }

    fn compact(&self, _cf: &str) -> Result<()> {
        self.ensure_healthy()
    }

    fn backup(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|err| StorageError::Io(err.to_string()))?;
        }
        let tables = self.read_tables()?;
        let bytes = encode_snapshot(&tables)?;
        let mut backup_options = private_open_options();
        let mut file = backup_options
            .create(true)
            .truncate(true)
            .write(true)
            .open(path)
            .map_err(|err| StorageError::Io(err.to_string()))?;
        enforce_private_permissions(&file)?;
        file.write_all(&bytes)
            .map_err(|err| StorageError::Io(err.to_string()))
    }
}

fn redb_storage_error(error: redb::StorageError) -> StorageError {
    let message = error.to_string();
    match error {
        redb::StorageError::Corrupted(message) => StorageError::Corrupted(message),
        redb::StorageError::Io(error) if error.kind() == std::io::ErrorKind::InvalidData => {
            StorageError::Corrupted(error.to_string())
        }
        redb::StorageError::PreviousIo | redb::StorageError::DatabaseClosed => {
            StorageError::NeedsRecovery
        }
        redb::StorageError::LockPoisoned(_) => StorageError::LockPoisoned,
        _ => StorageError::Io(message),
    }
}

fn redb_database_error(path: &Path, error: redb::DatabaseError) -> StorageError {
    let message = error.to_string();
    match error {
        redb::DatabaseError::DatabaseAlreadyOpen => {
            StorageError::AlreadyOpen(path.display().to_string())
        }
        redb::DatabaseError::Storage(error) => redb_storage_error(error),
        redb::DatabaseError::UpgradeRequired(version) => StorageError::Corrupted(format!(
            "redb file format version {version} requires an explicit offline migration"
        )),
        _ => StorageError::Io(message),
    }
}

fn redb_runtime_error(error: redb::Error) -> StorageError {
    let message = error.to_string();
    match error {
        redb::Error::Corrupted(message) => StorageError::Corrupted(message),
        redb::Error::Io(error) if error.kind() == std::io::ErrorKind::InvalidData => {
            StorageError::Corrupted(error.to_string())
        }
        redb::Error::PreviousIo | redb::Error::DatabaseClosed => StorageError::NeedsRecovery,
        redb::Error::LockPoisoned(_) => StorageError::LockPoisoned,
        redb::Error::TableTypeMismatch { .. }
        | redb::Error::TableIsMultimap(_)
        | redb::Error::TableIsNotMultimap(_)
        | redb::Error::TypeDefinitionChanged { .. }
        | redb::Error::TableDoesNotExist(_)
        | redb::Error::TableExists(_) => StorageError::Corrupted(message),
        redb::Error::DatabaseAlreadyOpen => StorageError::AlreadyOpen("redb database".to_owned()),
        _ => StorageError::Io(message),
    }
}

fn map_redb_error<E>(error: E) -> StorageError
where
    E: Into<redb::Error>,
{
    redb_runtime_error(error.into())
}

fn redb_open_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    #[cfg(unix)]
    {
        options
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    }
    options
}

fn enforce_private_redb_file(file: &File, path: &Path) -> Result<()> {
    let metadata = file
        .metadata()
        .map_err(|error| StorageError::Io(error.to_string()))?;
    if !metadata.file_type().is_file() {
        return Err(StorageError::Corrupted(format!(
            "redb path {} is not a regular file",
            path.display()
        )));
    }
    #[cfg(not(unix))]
    {
        return Err(StorageError::Io(
            "private redb file permissions are not implemented on this platform".to_owned(),
        ));
    }
    #[cfg(unix)]
    {
        if metadata.uid() != unsafe { libc::geteuid() } {
            return Err(StorageError::Io(format!(
                "redb path {} is not owned by the effective user",
                path.display()
            )));
        }
        enforce_private_permissions(file)
    }
}

fn open_private_redb_file(path: &Path) -> Result<File> {
    let parent = snapshot_parent(path);
    fs::create_dir_all(parent).map_err(|error| StorageError::Io(error.to_string()))?;

    let mut create_options = redb_open_options();
    let file = match create_options.create_new(true).open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => redb_open_options()
            .open(path)
            .map_err(|error| StorageError::Io(error.to_string()))?,
        Err(error) => return Err(StorageError::Io(error.to_string())),
    };
    enforce_private_redb_file(&file, path)?;

    let file_length = file
        .metadata()
        .map_err(|error| StorageError::Io(error.to_string()))?
        .len();
    if file_length >= SNAPSHOT_MAGIC.len() as u64 {
        let mut reader = file
            .try_clone()
            .map_err(|error| StorageError::Io(error.to_string()))?;
        reader
            .seek(SeekFrom::Start(0))
            .map_err(|error| StorageError::Io(error.to_string()))?;
        let mut magic = [0u8; SNAPSHOT_MAGIC.len()];
        reader
            .read_exact(&mut magic)
            .map_err(|error| StorageError::Io(error.to_string()))?;
        if magic == SNAPSHOT_MAGIC {
            return Err(StorageError::Corrupted(
                "legacy NULSSTRG snapshot cannot be opened as redb; explicit migration is required"
                    .to_owned(),
            ));
        }
    }

    Ok(file)
}

fn initialize_or_validate_redb_schema(database: &redb::Database) -> Result<()> {
    let read_transaction = database.begin_read().map_err(map_redb_error)?;
    let table_count = read_transaction
        .list_tables()
        .map_err(map_redb_error)?
        .count();
    if table_count == 0 {
        drop(read_transaction);
        let mut write_transaction = database.begin_write().map_err(map_redb_error)?;
        configure_redb_write_transaction(&mut write_transaction)?;
        {
            let mut metadata = write_transaction
                .open_table(REDB_METADATA_TABLE)
                .map_err(map_redb_error)?;
            metadata
                .insert(REDB_SCHEMA_KEY, REDB_SCHEMA_VALUE)
                .map_err(map_redb_error)?;
        }
        {
            let _data = write_transaction
                .open_table(REDB_DATA_TABLE)
                .map_err(map_redb_error)?;
        }
        write_transaction.commit().map_err(|error| {
            StorageError::IndeterminateCommit(format!(
                "cannot initialize redb storage schema: {error}"
            ))
        })?;
        return Ok(());
    }

    let metadata = read_transaction
        .open_table(REDB_METADATA_TABLE)
        .map_err(|error| {
            StorageError::Corrupted(format!(
                "redb metadata table is missing or invalid: {error}"
            ))
        })?;
    let schema = metadata.get(REDB_SCHEMA_KEY).map_err(map_redb_error)?;
    if schema.as_ref().map(|value| value.value()) != Some(REDB_SCHEMA_VALUE) {
        return Err(StorageError::Corrupted(
            "redb storage schema marker is missing or unsupported".to_owned(),
        ));
    }
    let _data = read_transaction
        .open_table(REDB_DATA_TABLE)
        .map_err(|error| {
            StorageError::Corrupted(format!("redb data table is missing or invalid: {error}"))
        })?;
    Ok(())
}

fn configure_redb_write_transaction(transaction: &mut redb::WriteTransaction) -> Result<()> {
    transaction
        .set_durability(redb::Durability::Immediate)
        .map_err(map_redb_error)?;
    transaction.set_quick_repair(true);
    Ok(())
}

fn encode_redb_namespace(cf: &str) -> Result<Vec<u8>> {
    let length = u32::try_from(cf.len())
        .map_err(|_| StorageError::Io("column-family name exceeds u32 length".to_owned()))?;
    let mut encoded = Vec::with_capacity(size_of::<u32>() + cf.len());
    encoded.extend_from_slice(&length.to_be_bytes());
    encoded.extend_from_slice(cf.as_bytes());
    Ok(encoded)
}

fn encode_redb_key(cf: &str, key: &[u8]) -> Result<Vec<u8>> {
    let mut encoded = encode_redb_namespace(cf)?;
    encoded
        .try_reserve(key.len())
        .map_err(|error| StorageError::Io(format!("cannot allocate redb key: {error}")))?;
    encoded.extend_from_slice(key);
    Ok(encoded)
}

fn encode_redb_cf_catalog_key(cf: &str) -> Result<Vec<u8>> {
    let namespace = encode_redb_namespace(cf)?;
    let mut key = Vec::with_capacity(REDB_CF_CATALOG_PREFIX.len() + namespace.len());
    key.extend_from_slice(REDB_CF_CATALOG_PREFIX);
    key.extend_from_slice(&namespace);
    Ok(key)
}

fn decode_redb_cf_catalog_key(key: &[u8]) -> Result<String> {
    let namespace = key
        .strip_prefix(REDB_CF_CATALOG_PREFIX)
        .ok_or_else(|| StorageError::Corrupted("invalid redb CF catalog key prefix".to_owned()))?;
    if namespace.len() < size_of::<u32>() {
        return Err(StorageError::Corrupted(
            "truncated redb CF catalog key".to_owned(),
        ));
    }
    let mut length_bytes = [0u8; size_of::<u32>()];
    length_bytes.copy_from_slice(&namespace[..size_of::<u32>()]);
    let length = usize::try_from(u32::from_be_bytes(length_bytes))
        .map_err(|_| StorageError::Corrupted("invalid redb CF catalog length".to_owned()))?;
    let name = &namespace[size_of::<u32>()..];
    if name.len() != length {
        return Err(StorageError::Corrupted(
            "redb CF catalog length does not match its key".to_owned(),
        ));
    }
    std::str::from_utf8(name)
        .map(str::to_owned)
        .map_err(|error| StorageError::Corrupted(format!("redb CF name is not UTF-8: {error}")))
}

struct MigrationInventoryBuilder {
    column_family_count: u64,
    record_count: u64,
    digest: NulsHash,
}

impl MigrationInventoryBuilder {
    fn new() -> Self {
        Self {
            column_family_count: 0,
            record_count: 0,
            digest: NulsHash::digest(MIGRATION_DIGEST_DOMAIN),
        }
    }

    fn add_column_family(&mut self, cf: &str) -> Result<()> {
        self.column_family_count = self
            .column_family_count
            .checked_add(1)
            .ok_or_else(|| StorageError::Io("migration column-family count overflow".to_owned()))?;
        let mut input = Vec::with_capacity(
            MIGRATION_DIGEST_DOMAIN.len() + NulsHash::LENGTH + 1 + cf.len() + size_of::<u64>(),
        );
        input.extend_from_slice(MIGRATION_DIGEST_DOMAIN);
        input.extend_from_slice(self.digest.as_bytes());
        input.push(0);
        write_var_bytes(&mut input, cf.as_bytes());
        self.digest = NulsHash::digest(input);
        Ok(())
    }

    fn add_record(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        self.record_count = self
            .record_count
            .checked_add(1)
            .ok_or_else(|| StorageError::Io("migration record count overflow".to_owned()))?;
        let capacity = MIGRATION_DIGEST_DOMAIN
            .len()
            .checked_add(NulsHash::LENGTH + 1 + size_of::<u64>() * 2)
            .and_then(|capacity| capacity.checked_add(key.len()))
            .and_then(|capacity| capacity.checked_add(value.len()))
            .ok_or_else(|| StorageError::Io("migration digest input overflow".to_owned()))?;
        let mut input = Vec::with_capacity(capacity);
        input.extend_from_slice(MIGRATION_DIGEST_DOMAIN);
        input.extend_from_slice(self.digest.as_bytes());
        input.push(1);
        write_var_bytes(&mut input, key);
        write_var_bytes(&mut input, value);
        self.digest = NulsHash::digest(input);
        Ok(())
    }

    fn finish(self) -> StorageMigrationReport {
        StorageMigrationReport {
            column_family_count: self.column_family_count,
            record_count: self.record_count,
            digest: self.digest,
        }
    }
}

fn tables_migration_inventory(tables: &Tables) -> Result<StorageMigrationReport> {
    let mut families = Vec::with_capacity(tables.len());
    for (cf, entries) in tables {
        families.push((encode_redb_namespace(cf)?, cf.as_str(), entries));
    }
    families.sort_by(|left, right| left.0.cmp(&right.0));

    let mut inventory = MigrationInventoryBuilder::new();
    for (_, cf, entries) in families {
        inventory.add_column_family(cf)?;
        for (key, value) in entries {
            inventory.add_record(key, value)?;
        }
    }
    Ok(inventory.finish())
}

fn lexicographic_prefix_end(prefix: &[u8]) -> Option<Vec<u8>> {
    let mut end = prefix.to_vec();
    let index = end.iter().rposition(|byte| *byte != u8::MAX)?;
    end[index] = end[index].saturating_add(1);
    end.truncate(index + 1);
    Some(end)
}

fn collect_redb_prefix(
    transaction: &redb::ReadTransaction,
    cf: &str,
    prefix: &[u8],
) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let namespace = encode_redb_namespace(cf)?;
    let start = encode_redb_key(cf, prefix)?;
    let end = lexicographic_prefix_end(&start);
    let table = transaction
        .open_table(REDB_DATA_TABLE)
        .map_err(map_redb_error)?;
    let range = match end.as_ref() {
        Some(end) => table
            .range(start.as_slice()..end.as_slice())
            .map_err(map_redb_error)?,
        None => table.range(start.as_slice()..).map_err(map_redb_error)?,
    };
    let mut items = Vec::new();
    for item in range {
        let (key, value) = item.map_err(map_redb_error)?;
        let key = key.value();
        let Some(key) = key.strip_prefix(namespace.as_slice()) else {
            return Err(StorageError::Corrupted(
                "redb range returned a key outside its column-family namespace".to_owned(),
            ));
        };
        items.push((key.to_vec(), value.value().to_vec()));
    }
    Ok(items)
}

#[derive(Debug)]
pub struct RedbEngine {
    path: PathBuf,
    database: Mutex<redb::Database>,
    poisoned: AtomicBool,
}

impl RedbEngine {
    pub fn db_path(&self) -> &Path {
        &self.path
    }

    fn ensure_healthy(&self) -> Result<()> {
        if self.poisoned.load(Ordering::Acquire) {
            return Err(StorageError::NeedsRecovery);
        }
        Ok(())
    }

    fn read_transaction(&self) -> Result<redb::ReadTransaction> {
        self.ensure_healthy()?;
        self.database
            .lock()
            .map_err(|_| StorageError::LockPoisoned)?
            .begin_read()
            .map_err(map_redb_error)
    }

    fn commit(&self, transaction: redb::WriteTransaction) -> Result<()> {
        transaction.commit().map_err(|error| {
            self.poisoned.store(true, Ordering::Release);
            StorageError::IndeterminateCommit(error.to_string())
        })
    }

    fn copy_consistent_snapshot_to(&self, target: &RedbEngine) -> Result<()> {
        let source_transaction = self.read_transaction()?;
        let source_metadata = source_transaction
            .open_table(REDB_METADATA_TABLE)
            .map_err(map_redb_error)?;
        let source_table = source_transaction
            .open_table(REDB_DATA_TABLE)
            .map_err(map_redb_error)?;
        let target_database = target
            .database
            .lock()
            .map_err(|_| StorageError::LockPoisoned)?;
        let mut target_transaction = target_database.begin_write().map_err(map_redb_error)?;
        configure_redb_write_transaction(&mut target_transaction)?;
        {
            let mut target_metadata = target_transaction
                .open_table(REDB_METADATA_TABLE)
                .map_err(map_redb_error)?;
            for item in source_metadata.iter().map_err(map_redb_error)? {
                let (key, value) = item.map_err(map_redb_error)?;
                target_metadata
                    .insert(key.value(), value.value())
                    .map_err(map_redb_error)?;
            }
        }
        {
            let mut target_table = target_transaction
                .open_table(REDB_DATA_TABLE)
                .map_err(map_redb_error)?;
            for item in source_table.iter().map_err(map_redb_error)? {
                let (key, value) = item.map_err(map_redb_error)?;
                target_table
                    .insert(key.value(), value.value())
                    .map_err(map_redb_error)?;
            }
        }
        target_transaction.commit().map_err(|error| {
            StorageError::IndeterminateCommit(format!("cannot commit redb backup: {error}"))
        })
    }
}

fn populate_redb_from_tables(target: &RedbEngine, tables: &Tables) -> Result<()> {
    target.ensure_healthy()?;
    let database = target
        .database
        .lock()
        .map_err(|_| StorageError::LockPoisoned)?;
    let mut transaction = database.begin_write().map_err(map_redb_error)?;
    configure_redb_write_transaction(&mut transaction)?;
    {
        let mut metadata = transaction
            .open_table(REDB_METADATA_TABLE)
            .map_err(map_redb_error)?;
        for cf in tables.keys() {
            let catalog_key = encode_redb_cf_catalog_key(cf)?;
            metadata
                .insert(catalog_key.as_slice(), REDB_CF_CATALOG_VALUE)
                .map_err(map_redb_error)?;
        }
    }
    {
        let mut data = transaction
            .open_table(REDB_DATA_TABLE)
            .map_err(map_redb_error)?;
        for (cf, entries) in tables {
            for (key, value) in entries {
                let encoded_key = encode_redb_key(cf, key)?;
                data.insert(encoded_key.as_slice(), value.as_slice())
                    .map_err(map_redb_error)?;
            }
        }
    }
    target.commit(transaction)
}

fn redb_migration_inventory(engine: &RedbEngine) -> Result<StorageMigrationReport> {
    let transaction = engine.read_transaction()?;
    let metadata = transaction
        .open_table(REDB_METADATA_TABLE)
        .map_err(map_redb_error)?;
    let catalog_end = lexicographic_prefix_end(REDB_CF_CATALOG_PREFIX).ok_or_else(|| {
        StorageError::Corrupted("redb CF catalog prefix has no finite range".to_owned())
    })?;
    let mut families = Vec::new();
    for item in metadata
        .range(REDB_CF_CATALOG_PREFIX..catalog_end.as_slice())
        .map_err(map_redb_error)?
    {
        let (key, value) = item.map_err(map_redb_error)?;
        if value.value() != REDB_CF_CATALOG_VALUE {
            return Err(StorageError::Corrupted(
                "redb CF catalog value is invalid".to_owned(),
            ));
        }
        let cf = decode_redb_cf_catalog_key(key.value())?;
        families.push((encode_redb_namespace(&cf)?, cf));
    }
    families.sort_by(|left, right| left.0.cmp(&right.0));
    if families
        .windows(2)
        .any(|pair| pair[0].0.as_slice() == pair[1].0.as_slice())
    {
        return Err(StorageError::Corrupted(
            "duplicate redb CF catalog entries".to_owned(),
        ));
    }

    let data = transaction
        .open_table(REDB_DATA_TABLE)
        .map_err(map_redb_error)?;
    let stored_record_count = data.len().map_err(map_redb_error)?;
    let mut inventory = MigrationInventoryBuilder::new();
    for (namespace, cf) in families {
        inventory.add_column_family(&cf)?;
        let end = lexicographic_prefix_end(&namespace).ok_or_else(|| {
            StorageError::Corrupted("redb CF namespace has no finite range".to_owned())
        })?;
        for item in data
            .range(namespace.as_slice()..end.as_slice())
            .map_err(map_redb_error)?
        {
            let (key, value) = item.map_err(map_redb_error)?;
            let raw_key = key
                .value()
                .strip_prefix(namespace.as_slice())
                .ok_or_else(|| {
                    StorageError::Corrupted(
                        "redb migration inventory found a key outside its CF".to_owned(),
                    )
                })?;
            inventory.add_record(raw_key, value.value())?;
        }
    }
    let report = inventory.finish();
    if report.record_count != stored_record_count {
        return Err(StorageError::Corrupted(format!(
            "redb migration inventory catalog covers {} of {stored_record_count} records",
            report.record_count
        )));
    }
    Ok(report)
}

impl StorageEngine for RedbEngine {
    fn open(path: &Path, config: &StorageConfig) -> Result<Self> {
        if config.backend != StorageBackend::Redb {
            return Err(StorageError::Io(
                "cannot open RedbEngine with a different backend".to_owned(),
            ));
        }
        let path = path.to_path_buf();
        let file = open_private_redb_file(&path)?;
        let mut builder = redb::Database::builder();
        builder.set_cache_size(REDB_CACHE_SIZE_BYTES);
        let database = builder
            .create_file(file)
            .map_err(|error| redb_database_error(&path, error))?;
        initialize_or_validate_redb_schema(&database)?;
        Ok(Self {
            path,
            database: Mutex::new(database),
            poisoned: AtomicBool::new(false),
        })
    }

    fn get(&self, cf: &str, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let encoded_key = encode_redb_key(cf, key)?;
        let transaction = self.read_transaction()?;
        let table = transaction
            .open_table(REDB_DATA_TABLE)
            .map_err(map_redb_error)?;
        let value = table.get(encoded_key.as_slice()).map_err(map_redb_error)?;
        Ok(value.map(|value| value.value().to_vec()))
    }

    fn put(&self, cf: &str, key: &[u8], value: &[u8]) -> Result<()> {
        let mut batch = WriteBatch::new();
        batch.put(cf, key, value);
        self.write_batch(batch)
    }

    fn delete(&self, cf: &str, key: &[u8]) -> Result<()> {
        let mut batch = WriteBatch::new();
        batch.delete(cf, key);
        self.write_batch(batch)
    }

    fn write_batch(&self, batch: WriteBatch) -> Result<()> {
        self.ensure_healthy()?;
        if batch.is_empty() {
            return Ok(());
        }
        let database = self
            .database
            .lock()
            .map_err(|_| StorageError::LockPoisoned)?;
        let mut transaction = database.begin_write().map_err(map_redb_error)?;
        configure_redb_write_transaction(&mut transaction)?;
        let mut column_families = batch
            .ops
            .iter()
            .map(|operation| match operation {
                WriteOp::Put { cf, .. } | WriteOp::Delete { cf, .. } => cf.as_str(),
            })
            .collect::<Vec<_>>();
        column_families.sort_unstable();
        column_families.dedup();
        {
            let mut metadata = transaction
                .open_table(REDB_METADATA_TABLE)
                .map_err(map_redb_error)?;
            for cf in column_families {
                let catalog_key = encode_redb_cf_catalog_key(cf)?;
                metadata
                    .insert(catalog_key.as_slice(), REDB_CF_CATALOG_VALUE)
                    .map_err(map_redb_error)?;
            }
        }
        {
            let mut table = transaction
                .open_table(REDB_DATA_TABLE)
                .map_err(map_redb_error)?;
            for operation in batch.ops {
                match operation {
                    WriteOp::Put { cf, key, value } => {
                        let key = encode_redb_key(&cf, &key)?;
                        table
                            .insert(key.as_slice(), value.as_slice())
                            .map_err(map_redb_error)?;
                    }
                    WriteOp::Delete { cf, key } => {
                        let key = encode_redb_key(&cf, &key)?;
                        table.remove(key.as_slice()).map_err(map_redb_error)?;
                    }
                }
            }
        }
        self.commit(transaction)
    }

    fn iterator(&self, cf: &str, prefix: &[u8]) -> StorageIterator {
        let items = self
            .read_transaction()
            .and_then(|transaction| collect_redb_prefix(&transaction, cf, prefix))
            .unwrap_or_else(|error| panic!("redb iterator failed closed: {error}"));
        Box::new(items.into_iter())
    }

    fn create_snapshot(&self) -> Result<Box<dyn StorageSnapshot>> {
        Ok(Box::new(RedbSnapshot {
            transaction: self.read_transaction()?,
        }))
    }

    fn compact(&self, _cf: &str) -> Result<()> {
        self.ensure_healthy()?;
        self.database
            .lock()
            .map_err(|_| StorageError::LockPoisoned)?
            .compact()
            .map(|_| ())
            .map_err(map_redb_error)
    }

    fn backup(&self, path: &Path) -> Result<()> {
        self.ensure_healthy()?;
        match fs::symlink_metadata(path) {
            Ok(_) => {
                return Err(StorageError::Io(format!(
                    "refusing to overwrite redb backup {}",
                    path.display()
                )));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(StorageError::Io(error.to_string())),
        }
        let parent = snapshot_parent(path);
        fs::create_dir_all(parent).map_err(|error| StorageError::Io(error.to_string()))?;
        let temp_path = parent.join(format!(
            ".nuls-redb-backup-{}-{}",
            std::process::id(),
            REDB_BACKUP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let result = (|| {
            let mut reserve_options = redb_open_options();
            let reserved = reserve_options
                .create_new(true)
                .open(&temp_path)
                .map_err(|error| {
                    StorageError::Io(format!("cannot reserve redb backup path: {error}"))
                })?;
            enforce_private_redb_file(&reserved, &temp_path)?;
            reserved
                .sync_all()
                .map_err(|error| StorageError::Io(error.to_string()))?;
            drop(reserved);
            let target = RedbEngine::open(
                &temp_path,
                &StorageConfig {
                    backend: StorageBackend::Redb,
                },
            )?;
            self.copy_consistent_snapshot_to(&target)?;
            drop(target);

            let validated = RedbEngine::open(
                &temp_path,
                &StorageConfig {
                    backend: StorageBackend::Redb,
                },
            )?;
            drop(validated);
            fs::hard_link(&temp_path, path).map_err(|error| {
                StorageError::Io(format!(
                    "cannot publish redb backup without overwrite: {error}"
                ))
            })?;
            sync_directory(parent).map_err(|error| {
                StorageError::IndeterminateCommit(format!(
                    "redb backup {} may have been published but the directory sync failed: {error}",
                    path.display()
                ))
            })?;

            if fs::remove_file(&temp_path).is_ok() {
                let _ = sync_directory(parent);
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp_path);
        }
        result
    }
}

#[derive(Debug)]
pub struct RedbSnapshot {
    transaction: redb::ReadTransaction,
}

impl StorageSnapshot for RedbSnapshot {
    fn get(&self, cf: &str, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let encoded_key = encode_redb_key(cf, key)?;
        let table = self
            .transaction
            .open_table(REDB_DATA_TABLE)
            .map_err(map_redb_error)?;
        let value = table.get(encoded_key.as_slice()).map_err(map_redb_error)?;
        Ok(value.map(|value| value.value().to_vec()))
    }

    fn iterator(&self, cf: &str, prefix: &[u8]) -> StorageIterator {
        let items = collect_redb_prefix(&self.transaction, cf, prefix)
            .unwrap_or_else(|error| panic!("redb snapshot iterator failed closed: {error}"));
        Box::new(items.into_iter())
    }
}

fn reserve_private_redb_temp_file(
    parent: &Path,
    label: &str,
    destination: &Path,
) -> Result<(PathBuf, File)> {
    for _ in 0..128 {
        let path = parent.join(format!(
            ".nuls-redb-{label}-{}-{}",
            std::process::id(),
            REDB_BACKUP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        if path == destination {
            continue;
        }
        let mut options = redb_open_options();
        match options.create_new(true).open(&path) {
            Ok(file) => {
                let prepared = enforce_private_redb_file(&file, &path).and_then(|()| {
                    file.sync_all()
                        .map_err(|error| StorageError::Io(error.to_string()))
                });
                if let Err(error) = prepared {
                    drop(file);
                    let _ = fs::remove_file(&path);
                    return Err(error);
                }
                return Ok((path, file));
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(StorageError::Io(error.to_string())),
        }
    }
    Err(StorageError::Io(format!(
        "cannot reserve a private redb {label} temporary file"
    )))
}

fn publish_new_redb_file(temp_path: &Path, destination: &Path) -> Result<()> {
    fs::hard_link(temp_path, destination).map_err(|error| {
        StorageError::Io(format!(
            "cannot atomically publish redb file {} without overwrite: {error}",
            destination.display()
        ))
    })?;
    let parent = snapshot_parent(destination);
    sync_directory(parent).map_err(|error| {
        StorageError::IndeterminateCommit(format!(
            "redb file {} may have been published but the directory sync failed: {error}",
            destination.display()
        ))
    })?;
    if fs::remove_file(temp_path).is_ok() {
        let _ = sync_directory(parent);
    }
    Ok(())
}

/// Migrates a locked `NULSSTRG` snapshot into a verified, newly published redb file.
///
/// The source is never replaced or modified. The destination must not exist and is published
/// atomically only after a deterministic inventory of the reopened redb file matches the source.
pub fn migrate_legacy_rust_disk_snapshot_to_redb(
    source: &Path,
    destination: &Path,
) -> Result<StorageMigrationReport> {
    if source == destination || snapshot_lock_path(source) == destination {
        return Err(StorageError::Io(
            "legacy source and redb destination must be different paths".to_owned(),
        ));
    }
    let source_metadata = fs::symlink_metadata(source)
        .map_err(|error| StorageError::Io(format!("cannot inspect legacy source: {error}")))?;
    if !source_metadata.file_type().is_file() {
        return Err(StorageError::Corrupted(format!(
            "legacy source {} is not a regular file",
            source.display()
        )));
    }
    match fs::symlink_metadata(destination) {
        Ok(_) => {
            return Err(StorageError::Io(format!(
                "refusing to overwrite redb migration destination {}",
                destination.display()
            )));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(StorageError::Io(error.to_string())),
    }

    let source_engine = RustDiskEngine::open(
        source,
        &StorageConfig {
            backend: StorageBackend::RustDisk,
        },
    )?;
    let source_tables = source_engine.read_tables()?;
    let source_report = tables_migration_inventory(&source_tables)?;

    let parent = snapshot_parent(destination);
    fs::create_dir_all(parent).map_err(|error| StorageError::Io(error.to_string()))?;
    let (temp_path, reserved) = reserve_private_redb_temp_file(parent, "migration", destination)?;
    drop(reserved);

    let result = (|| {
        let target = RedbEngine::open(
            &temp_path,
            &StorageConfig {
                backend: StorageBackend::Redb,
            },
        )?;
        populate_redb_from_tables(&target, &source_tables)?;
        drop(target);

        let verified = RedbEngine::open(
            &temp_path,
            &StorageConfig {
                backend: StorageBackend::Redb,
            },
        )?;
        let target_report = redb_migration_inventory(&verified)?;
        drop(verified);
        if target_report != source_report {
            return Err(StorageError::Corrupted(format!(
                "redb migration verification mismatch: source {source_report:?}, target {target_report:?}"
            )));
        }

        publish_new_redb_file(&temp_path, destination)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    result.map(|()| source_report)
}

#[derive(Default)]
pub struct MemoryEngine {
    tables: RwLock<Tables>,
    base: Option<Arc<dyn StorageSnapshot>>,
    deleted: RwLock<BTreeMap<String, std::collections::BTreeSet<Vec<u8>>>>,
}

impl std::fmt::Debug for MemoryEngine {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MemoryEngine")
            .field("has_snapshot_base", &self.base.is_some())
            .finish_non_exhaustive()
    }
}

impl MemoryEngine {
    pub fn new() -> Self {
        Self::default()
    }

    /// An isolated copy-on-write view. Point reads stay on one immutable
    /// storage snapshot; writes and deletions never reach the backing store.
    pub fn overlay(snapshot: Box<dyn StorageSnapshot>) -> Self {
        Self::overlay_shared(Arc::from(snapshot))
    }

    pub fn overlay_shared(snapshot: Arc<dyn StorageSnapshot>) -> Self {
        Self {
            base: Some(snapshot),
            ..Self::default()
        }
    }

    fn read_tables(&self) -> Result<std::sync::RwLockReadGuard<'_, Tables>> {
        self.tables.read().map_err(|_| StorageError::LockPoisoned)
    }

    fn write_tables(&self) -> Result<std::sync::RwLockWriteGuard<'_, Tables>> {
        self.tables.write().map_err(|_| StorageError::LockPoisoned)
    }
}

impl StorageEngine for MemoryEngine {
    fn open(_path: &Path, config: &StorageConfig) -> Result<Self> {
        if config.backend != StorageBackend::Memory {
            return Err(StorageError::Io(
                "cannot open MemoryEngine with non-memory backend".to_owned(),
            ));
        }
        Ok(Self::new())
    }

    fn get(&self, cf: &str, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let tables = self.read_tables()?;
        if let Some(value) = tables.get(cf).and_then(|table| table.get(key)) {
            return Ok(Some(value.clone()));
        }
        if self
            .deleted
            .read()
            .map_err(|_| StorageError::LockPoisoned)?
            .get(cf)
            .is_some_and(|keys| keys.contains(key))
        {
            return Ok(None);
        }
        self.base
            .as_ref()
            .map(|base| base.get(cf, key))
            .unwrap_or(Ok(None))
    }

    fn put(&self, cf: &str, key: &[u8], value: &[u8]) -> Result<()> {
        let mut batch = WriteBatch::new();
        batch.put(cf, key, value);
        self.write_batch(batch)
    }

    fn delete(&self, cf: &str, key: &[u8]) -> Result<()> {
        let mut batch = WriteBatch::new();
        batch.delete(cf, key);
        self.write_batch(batch)
    }

    fn write_batch(&self, batch: WriteBatch) -> Result<()> {
        let mut tables = self.write_tables()?;
        let mut deleted = self
            .deleted
            .write()
            .map_err(|_| StorageError::LockPoisoned)?;
        for op in batch.ops {
            match op {
                WriteOp::Put { cf, key, value } => {
                    if let Some(keys) = deleted.get_mut(&cf) {
                        keys.remove(&key);
                    }
                    tables.entry(cf).or_default().insert(key, value);
                }
                WriteOp::Delete { cf, key } => {
                    if let Some(table) = tables.get_mut(&cf) {
                        table.remove(&key);
                    }
                    if self.base.is_some() {
                        deleted.entry(cf).or_default().insert(key);
                    }
                }
            }
        }
        Ok(())
    }

    fn iterator(&self, cf: &str, prefix: &[u8]) -> StorageIterator {
        let Ok(tables) = self.read_tables() else {
            return Box::new(std::iter::empty());
        };
        let Ok(deleted) = self.deleted.read() else {
            return Box::new(std::iter::empty());
        };
        overlay_iterator(self.base.as_deref(), &tables, &deleted, cf, prefix)
    }

    fn create_snapshot(&self) -> Result<Box<dyn StorageSnapshot>> {
        let tables = self.read_tables()?;
        let deleted = self
            .deleted
            .read()
            .map_err(|_| StorageError::LockPoisoned)?;
        Ok(Box::new(OverlaySnapshot {
            base: self.base.clone(),
            tables: tables.clone(),
            deleted: deleted.clone(),
        }))
    }

    fn compact(&self, _cf: &str) -> Result<()> {
        Ok(())
    }

    fn backup(&self, _path: &Path) -> Result<()> {
        Ok(())
    }
}

fn overlay_iterator(
    base: Option<&dyn StorageSnapshot>,
    tables: &Tables,
    deleted: &BTreeMap<String, std::collections::BTreeSet<Vec<u8>>>,
    cf: &str,
    prefix: &[u8],
) -> StorageIterator {
    let mut values: BTreeMap<Vec<u8>, Vec<u8>> = base
        .map(|snapshot| snapshot.iterator(cf, prefix).collect())
        .unwrap_or_default();
    if let Some(keys) = deleted.get(cf) {
        for key in keys {
            values.remove(key);
        }
    }
    if let Some(table) = tables.get(cf) {
        for (key, value) in table.range(prefix.to_vec()..) {
            if !key.starts_with(prefix) {
                break;
            }
            values.insert(key.clone(), value.clone());
        }
    }
    Box::new(values.into_iter())
}

struct OverlaySnapshot {
    base: Option<Arc<dyn StorageSnapshot>>,
    tables: Tables,
    deleted: BTreeMap<String, std::collections::BTreeSet<Vec<u8>>>,
}

impl StorageSnapshot for OverlaySnapshot {
    fn get(&self, cf: &str, key: &[u8]) -> Result<Option<Vec<u8>>> {
        if let Some(value) = self.tables.get(cf).and_then(|table| table.get(key)) {
            return Ok(Some(value.clone()));
        }
        if self.deleted.get(cf).is_some_and(|keys| keys.contains(key)) {
            return Ok(None);
        }
        self.base
            .as_ref()
            .map(|base| base.get(cf, key))
            .unwrap_or(Ok(None))
    }
    fn iterator(&self, cf: &str, prefix: &[u8]) -> StorageIterator {
        overlay_iterator(
            self.base.as_deref(),
            &self.tables,
            &self.deleted,
            cf,
            prefix,
        )
    }
}

#[derive(Debug, Clone)]
pub struct MemorySnapshot {
    tables: Tables,
}

struct SharedTablesSnapshot {
    tables: Arc<Tables>,
}

impl StorageSnapshot for SharedTablesSnapshot {
    fn get(&self, cf: &str, key: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(self
            .tables
            .get(cf)
            .and_then(|table| table.get(key).cloned()))
    }
    fn iterator(&self, cf: &str, prefix: &[u8]) -> StorageIterator {
        let items = self
            .tables
            .get(cf)
            .map(|table| {
                table
                    .range(prefix.to_vec()..)
                    .take_while(|(key, _)| key.starts_with(prefix))
                    .map(|(key, value)| (key.clone(), value.clone()))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        Box::new(items.into_iter())
    }
}

impl StorageSnapshot for MemorySnapshot {
    fn get(&self, cf: &str, key: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(self
            .tables
            .get(cf)
            .and_then(|table| table.get(key).cloned()))
    }

    fn iterator(&self, cf: &str, prefix: &[u8]) -> StorageIterator {
        let items = self
            .tables
            .get(cf)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(move |(key, _)| key.starts_with(prefix))
            .collect::<Vec<_>>();
        Box::new(items.into_iter())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateProof {
    entries: Vec<(Vec<u8>, Vec<u8>)>,
}

impl StateProof {
    pub fn from_entries(entries: Vec<(Vec<u8>, Vec<u8>)>) -> Self {
        Self { entries }
    }

    pub fn entries(&self) -> &[(Vec<u8>, Vec<u8>)] {
        &self.entries
    }
}

pub trait StateCommitment: Send + Sync {
    fn root(&self) -> NulsHash;
    fn get_proof(&self, key: &[u8]) -> Result<StateProof>;
    fn verify_proof(root: &NulsHash, key: &[u8], value: &[u8], proof: &StateProof) -> Result<bool>;
    fn update(&mut self, key: &[u8], value: &[u8]) -> Result<()>;
    fn delete(&mut self, key: &[u8]) -> Result<()>;
    fn commit(&mut self) -> Result<NulsHash>;
}

#[derive(Debug, Clone, Default)]
pub struct DeterministicStateCommitment {
    entries: BTreeMap<Vec<u8>, Vec<u8>>,
    root: NulsHash,
}

impl DeterministicStateCommitment {
    pub fn new() -> Self {
        Self::default()
    }

    fn calculate_root(entries: &BTreeMap<Vec<u8>, Vec<u8>>) -> NulsHash {
        let mut bytes = Vec::new();
        write_var_u64(&mut bytes, entries.len() as u64);
        for (key, value) in entries {
            write_var_bytes(&mut bytes, key);
            write_var_bytes(&mut bytes, value);
        }
        NulsHash::digest(bytes)
    }
}

impl StateCommitment for DeterministicStateCommitment {
    fn root(&self) -> NulsHash {
        self.root
    }

    fn get_proof(&self, _key: &[u8]) -> Result<StateProof> {
        Ok(StateProof {
            entries: self
                .entries
                .iter()
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect(),
        })
    }

    fn verify_proof(root: &NulsHash, key: &[u8], value: &[u8], proof: &StateProof) -> Result<bool> {
        let entries = proof
            .entries
            .iter()
            .cloned()
            .collect::<BTreeMap<Vec<u8>, Vec<u8>>>();
        if entries.get(key).ok_or(StorageError::ProofKeyMismatch)? != value {
            return Err(StorageError::ProofValueMismatch);
        }
        Ok(Self::calculate_root(&entries) == *root)
    }

    fn update(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        self.entries.insert(key.to_vec(), value.to_vec());
        Ok(())
    }

    fn delete(&mut self, key: &[u8]) -> Result<()> {
        self.entries.remove(key);
        Ok(())
    }

    fn commit(&mut self) -> Result<NulsHash> {
        self.root = Self::calculate_root(&self.entries);
        Ok(self.root)
    }
}

#[derive(Debug, Clone)]
pub struct CommittedStorageAccessor<E, C> {
    engine: Arc<E>,
    commitment: Arc<Mutex<C>>,
    state_cf: String,
    pending_mutations: Vec<(Vec<u8>, Option<Vec<u8>>)>,
}

impl<E, C> CommittedStorageAccessor<E, C>
where
    E: StorageEngine,
    C: StateCommitment,
{
    pub fn new(engine: Arc<E>, commitment: Arc<Mutex<C>>, state_cf: impl Into<String>) -> Self {
        Self {
            engine,
            commitment,
            state_cf: state_cf.into(),
            pending_mutations: Vec::new(),
        }
    }

    pub fn get(&self, cf: &str, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.engine.get(cf, key)
    }

    pub fn put(&mut self, cf: &str, key: &[u8], value: &[u8]) -> Result<()> {
        self.engine.put(cf, key, value)?;
        if cf == self.state_cf {
            self.pending_mutations
                .push((key.to_vec(), Some(value.to_vec())));
        }
        Ok(())
    }

    pub fn delete(&mut self, cf: &str, key: &[u8]) -> Result<()> {
        self.engine.delete(cf, key)?;
        if cf == self.state_cf {
            self.pending_mutations.push((key.to_vec(), None));
        }
        Ok(())
    }

    pub fn pending_mutations_len(&self) -> usize {
        self.pending_mutations.len()
    }

    pub fn flush_to_commitment(&mut self) -> Result<NulsHash> {
        let mut commitment = self
            .commitment
            .lock()
            .map_err(|_| StorageError::LockPoisoned)?;
        for (key, value) in self.pending_mutations.drain(..) {
            match value {
                Some(value) => commitment.update(&key, &value)?,
                None => commitment.delete(&key)?,
            }
        }
        commitment.commit()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::io::{Seek, SeekFrom};
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;
    #[cfg(unix)]
    use std::thread;
    #[cfg(unix)]
    use std::time::Duration;
    use std::time::{SystemTime, UNIX_EPOCH};

    const LOCK_PROBE_PATH_ENV: &str = "NULS_STORAGE_LOCK_PROBE_PATH";
    const LOCK_PROBE_ACTION_ENV: &str = "NULS_STORAGE_LOCK_PROBE_ACTION";
    #[cfg(unix)]
    const REDB_PROBE_PATH_ENV: &str = "NULS_STORAGE_REDB_PROBE_PATH";
    #[cfg(unix)]
    const REDB_PROBE_ACTION_ENV: &str = "NULS_STORAGE_REDB_PROBE_ACTION";
    #[cfg(unix)]
    const REDB_PROBE_READY_ENV: &str = "NULS_STORAGE_REDB_PROBE_READY";

    fn temp_file_path(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        std::env::temp_dir().join(format!("nuls-storage-{label}-{nanos}.db"))
    }

    fn redb_config() -> StorageConfig {
        StorageConfig {
            backend: StorageBackend::Redb,
        }
    }

    #[cfg(unix)]
    fn wait_for_probe_ready(path: &Path) {
        for _ in 0..500 {
            if path.exists() {
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("redb crash probe did not become ready: {path:?}");
    }

    #[test]
    fn memory_engine_get_put_delete_round_trips_by_column_family() {
        let engine = MemoryEngine::new();

        engine.put("accounts", b"alice", b"10").unwrap();
        engine.put("blocks", b"alice", b"block").unwrap();

        assert_eq!(
            engine.get("accounts", b"alice").unwrap(),
            Some(b"10".to_vec())
        );
        assert_eq!(
            engine.get("blocks", b"alice").unwrap(),
            Some(b"block".to_vec())
        );
        assert_eq!(engine.get("accounts", b"bob").unwrap(), None);

        engine.delete("accounts", b"alice").unwrap();
        assert_eq!(engine.get("accounts", b"alice").unwrap(), None);
        assert_eq!(
            engine.get("blocks", b"alice").unwrap(),
            Some(b"block".to_vec())
        );
    }

    #[test]
    fn write_batch_applies_puts_and_deletes_atomically_under_one_lock() {
        let engine = MemoryEngine::new();
        engine.put("state", b"a", b"old").unwrap();

        let mut batch = WriteBatch::new();
        batch.put("state", b"a".to_vec(), b"new".to_vec());
        batch.put("state", b"b".to_vec(), b"2".to_vec());
        batch.delete("state", b"missing".to_vec());
        engine.write_batch(batch).unwrap();

        assert_eq!(engine.get("state", b"a").unwrap(), Some(b"new".to_vec()));
        assert_eq!(engine.get("state", b"b").unwrap(), Some(b"2".to_vec()));
    }

    #[test]
    fn iterator_returns_prefix_matches_in_key_order() {
        let engine = MemoryEngine::new();
        engine.put("state", b"acct:2", b"two").unwrap();
        engine.put("state", b"acct:1", b"one").unwrap();
        engine.put("state", b"block:1", b"block").unwrap();

        let items = engine.iterator("state", b"acct:").collect::<Vec<_>>();

        assert_eq!(
            items,
            vec![
                (b"acct:1".to_vec(), b"one".to_vec()),
                (b"acct:2".to_vec(), b"two".to_vec())
            ]
        );
    }

    #[test]
    fn snapshot_is_isolated_from_later_writes() {
        let engine = MemoryEngine::new();
        engine.put("state", b"alice", b"10").unwrap();
        let snapshot = engine.create_snapshot().unwrap();

        engine.put("state", b"alice", b"20").unwrap();

        assert_eq!(
            snapshot.get("state", b"alice").unwrap(),
            Some(b"10".to_vec())
        );
        assert_eq!(engine.get("state", b"alice").unwrap(), Some(b"20".to_vec()));
    }

    #[test]
    fn deterministic_state_commitment_root_is_order_independent() {
        let mut a = DeterministicStateCommitment::new();
        a.update(b"b", b"2").unwrap();
        a.update(b"a", b"1").unwrap();
        let root_a = a.commit().unwrap();

        let mut b = DeterministicStateCommitment::new();
        b.update(b"a", b"1").unwrap();
        b.update(b"b", b"2").unwrap();
        let root_b = b.commit().unwrap();

        assert_eq!(root_a, root_b);
    }

    #[test]
    fn deterministic_state_proof_verifies_against_root() {
        let mut commitment = DeterministicStateCommitment::new();
        commitment.update(b"alice", b"10").unwrap();
        commitment.update(b"bob", b"20").unwrap();
        let root = commitment.commit().unwrap();
        let proof = commitment.get_proof(b"alice").unwrap();

        assert!(
            DeterministicStateCommitment::verify_proof(&root, b"alice", b"10", &proof).unwrap()
        );
        assert_eq!(
            DeterministicStateCommitment::verify_proof(&root, b"alice", b"11", &proof).unwrap_err(),
            StorageError::ProofValueMismatch
        );
    }

    #[test]
    fn committed_accessor_buffers_state_mutations_until_flush() {
        let engine = Arc::new(MemoryEngine::new());
        let commitment = Arc::new(Mutex::new(DeterministicStateCommitment::new()));
        let mut accessor =
            CommittedStorageAccessor::new(engine.clone(), commitment.clone(), "state");

        accessor.put("state", b"alice", b"10").unwrap();
        accessor.put("metadata", b"height", b"1").unwrap();

        assert_eq!(accessor.pending_mutations_len(), 1);
        assert_eq!(engine.get("state", b"alice").unwrap(), Some(b"10".to_vec()));
        assert_eq!(commitment.lock().unwrap().root(), NulsHash::default());

        let root = accessor.flush_to_commitment().unwrap();
        assert_ne!(root, NulsHash::default());
        assert_eq!(accessor.pending_mutations_len(), 0);
    }

    #[test]
    fn engine_open_rejects_mismatched_backend_modes() {
        let mem_config = StorageConfig {
            backend: StorageBackend::Memory,
        };
        let disk_config = StorageConfig {
            backend: StorageBackend::RustDisk,
        };
        let redb_config = redb_config();
        let path = temp_file_path("open-mode");

        assert!(MemoryEngine::open(&path, &mem_config).is_ok());
        assert!(MemoryEngine::open(&path, &disk_config).is_err());
        assert!(MemoryEngine::open(&path, &redb_config).is_err());
        assert!(RustDiskEngine::open(&path, &mem_config).is_err());
        assert!(RustDiskEngine::open(&path, &redb_config).is_err());
        assert!(RedbEngine::open(&path, &mem_config).is_err());
        assert!(RedbEngine::open(&path, &disk_config).is_err());

        let _ = fs::remove_file(path);
    }

    #[test]
    fn rust_disk_engine_exclusively_owns_its_database_path() {
        let path = temp_file_path("exclusive-owner");
        let config = StorageConfig {
            backend: StorageBackend::RustDisk,
        };
        let first = RustDiskEngine::open(&path, &config).unwrap();

        let second = RustDiskEngine::open(&path, &config);
        assert!(
            second.is_err(),
            "a second owner unexpectedly opened {path:?}"
        );

        // Release every competing open result before closing the owner. On platforms
        // with process-scoped advisory locks, a retained contender can otherwise
        // keep the lock inode alive through the reopen assertion.
        drop(second);
        drop(first);
        let reopened = RustDiskEngine::open(&path, &config);
        assert!(
            reopened.is_ok(),
            "dropping the owner did not release the database lock: {reopened:?}"
        );

        drop(reopened);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(snapshot_lock_path(&path));
    }

    #[test]
    fn rust_disk_engine_lock_process_probe() {
        let Some(path) = std::env::var_os(LOCK_PROBE_PATH_ENV).map(PathBuf::from) else {
            return;
        };
        let action = std::env::var(LOCK_PROBE_ACTION_ENV).unwrap();
        let config = StorageConfig {
            backend: StorageBackend::RustDisk,
        };
        match action.as_str() {
            "expect_locked" => assert!(matches!(
                RustDiskEngine::open(&path, &config),
                Err(StorageError::AlreadyOpen(_))
            )),
            "open_and_exit" => {
                let _owner = RustDiskEngine::open(&path, &config).unwrap();
            }
            other => panic!("unknown storage lock probe action: {other}"),
        }
    }

    #[test]
    fn rust_disk_engine_lock_is_cross_process_and_released_on_exit() {
        let path = temp_file_path("exclusive-process-owner");
        let config = StorageConfig {
            backend: StorageBackend::RustDisk,
        };
        let owner = RustDiskEngine::open(&path, &config).unwrap();
        let test_binary = std::env::current_exe().unwrap();

        let locked_probe = Command::new(&test_binary)
            .args([
                "--exact",
                "tests::rust_disk_engine_lock_process_probe",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(LOCK_PROBE_PATH_ENV, &path)
            .env(LOCK_PROBE_ACTION_ENV, "expect_locked")
            .status()
            .unwrap();
        assert!(locked_probe.success());

        drop(owner);
        let exit_probe = Command::new(&test_binary)
            .args([
                "--exact",
                "tests::rust_disk_engine_lock_process_probe",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(LOCK_PROBE_PATH_ENV, &path)
            .env(LOCK_PROBE_ACTION_ENV, "open_and_exit")
            .status()
            .unwrap();
        assert!(exit_probe.success());

        let reopened = RustDiskEngine::open(&path, &config);
        assert!(
            reopened.is_ok(),
            "child process exit did not release the database lock: {reopened:?}"
        );
        drop(reopened);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(snapshot_lock_path(&path));
    }

    #[test]
    fn corrupted_snapshot_is_rejected_without_partial_state() {
        let source_path = temp_file_path("corruption-source");
        let invalid_magic_path = temp_file_path("corruption-magic");
        let unsupported_version_path = temp_file_path("corruption-version");
        let bit_flipped_path = temp_file_path("corruption-bit-flip");
        let truncated_path = temp_file_path("corruption-truncated");
        let trailing_path = temp_file_path("corruption-trailing");
        let config = StorageConfig {
            backend: StorageBackend::RustDisk,
        };
        let engine = RustDiskEngine::open(&source_path, &config).unwrap();
        engine.put("state", b"a", b"checksum-target-value").unwrap();
        engine.put("state", b"b", b"stable-value").unwrap();
        let committed_bytes = fs::read(&source_path).unwrap();
        assert_eq!(
            &committed_bytes[..SNAPSHOT_MAGIC.len()],
            SNAPSHOT_MAGIC.as_slice()
        );
        assert_eq!(
            &committed_bytes[SNAPSHOT_VERSION_OFFSET..SNAPSHOT_PAYLOAD_LENGTH_OFFSET],
            SNAPSHOT_VERSION.to_be_bytes().as_slice()
        );

        let mut invalid_magic = committed_bytes.clone();
        invalid_magic[0] ^= 0x01;
        fs::write(&invalid_magic_path, invalid_magic).unwrap();

        let mut unsupported_version = committed_bytes.clone();
        unsupported_version[SNAPSHOT_VERSION_OFFSET..SNAPSHOT_PAYLOAD_LENGTH_OFFSET]
            .copy_from_slice(&(SNAPSHOT_VERSION + 1).to_be_bytes());
        fs::write(&unsupported_version_path, unsupported_version).unwrap();

        let mut bit_flipped = committed_bytes.clone();
        let value_offset = bit_flipped
            .windows(b"checksum-target-value".len())
            .position(|window| window == b"checksum-target-value")
            .expect("persisted value must be present in the snapshot payload");
        bit_flipped[value_offset] ^= 0x01;
        fs::write(&bit_flipped_path, bit_flipped).unwrap();

        fs::write(
            &truncated_path,
            &committed_bytes[..committed_bytes.len() - 1],
        )
        .unwrap();

        let mut trailing = committed_bytes.clone();
        trailing.extend_from_slice(b"trailing-garbage");
        fs::write(&trailing_path, trailing).unwrap();

        for corrupted_path in [
            &invalid_magic_path,
            &unsupported_version_path,
            &bit_flipped_path,
            &truncated_path,
            &trailing_path,
        ] {
            let result = RustDiskEngine::open(corrupted_path, &config);
            assert!(
                matches!(result, Err(StorageError::Corrupted(_))),
                "corrupted snapshot unexpectedly opened: {result:?}"
            );
        }

        assert_eq!(
            engine.get("state", b"a").unwrap(),
            Some(b"checksum-target-value".to_vec())
        );
        assert_eq!(
            engine.get("state", b"b").unwrap(),
            Some(b"stable-value".to_vec())
        );

        for path in [
            source_path,
            invalid_magic_path,
            unsupported_version_path,
            bit_flipped_path,
            truncated_path,
            trailing_path,
        ] {
            let _ = fs::remove_file(path);
        }
    }

    #[test]
    fn oversized_snapshot_is_rejected_before_an_unbounded_read() {
        let path = temp_file_path("oversized-snapshot");
        let test_limit = 1024_u64;
        let file = File::create(&path).unwrap();
        file.set_len(test_limit + 1).unwrap();
        drop(file);

        let result = read_snapshot_file_with_limit(&path, test_limit);
        assert_eq!(
            result,
            Err(StorageError::SnapshotTooLarge {
                actual: test_limit + 1,
                limit: test_limit,
            })
        );

        let _ = fs::remove_file(path);
    }

    #[test]
    fn unversioned_snapshot_is_rejected_instead_of_guessed_as_legacy() {
        let path = temp_file_path("unversioned");
        let config = StorageConfig {
            backend: StorageBackend::RustDisk,
        };
        let mut tables = Tables::new();
        tables
            .entry("state".to_owned())
            .or_default()
            .insert(b"a".to_vec(), b"legacy".to_vec());
        fs::write(&path, encode_tables(&tables)).unwrap();

        let result = RustDiskEngine::open(&path, &config);
        assert!(matches!(result, Err(StorageError::Corrupted(_))));

        let _ = fs::remove_file(path);
    }

    #[test]
    fn failed_disk_batch_does_not_publish_in_memory() {
        let path = temp_file_path("failed-persist");
        let config = StorageConfig {
            backend: StorageBackend::RustDisk,
        };
        let engine = RustDiskEngine::open(&path, &config).unwrap();

        fs::create_dir(&path).unwrap();

        let mut batch = WriteBatch::new();
        batch.put("state", b"a".to_vec(), b"1".to_vec());
        batch.put("state", b"b".to_vec(), b"2".to_vec());

        assert!(engine.write_batch(batch).is_err());
        assert_eq!(engine.get("state", b"a").unwrap(), None);
        assert_eq!(engine.get("state", b"b").unwrap(), None);

        let _ = fs::remove_dir(path);
        let _ = fs::remove_file(snapshot_temp_path(engine.db_path()));
    }

    #[test]
    fn failed_snapshot_commit_preserves_last_committed_state_on_reopen() {
        let path = temp_file_path("snapshot-before-publish");
        let temp_path = snapshot_temp_path(&path);
        let config = StorageConfig {
            backend: StorageBackend::RustDisk,
        };
        let engine = RustDiskEngine::open(&path, &config).unwrap();
        engine.put("state", b"a", b"old").unwrap();
        let committed_bytes = fs::read(&path).unwrap();

        let mut candidate = (**engine.read_tables().unwrap()).clone();
        candidate
            .entry("state".to_owned())
            .or_default()
            .insert(b"a".to_vec(), b"new".to_vec());
        candidate
            .entry("state".to_owned())
            .or_default()
            .insert(b"b".to_vec(), b"2".to_vec());

        let result = engine.persist_tables_with_before_publish(&candidate, || {
            Err(StorageError::Io(
                "injected failure before snapshot publication".to_owned(),
            ))
        });
        assert!(result.is_err());
        assert_eq!(engine.get("state", b"a").unwrap(), Some(b"old".to_vec()));
        assert_eq!(fs::read(&path).unwrap(), committed_bytes);
        assert!(temp_path.exists());
        let pending_tables = decode_snapshot(&fs::read(&temp_path).unwrap()).unwrap();
        assert_eq!(
            pending_tables
                .get("state")
                .and_then(|state| state.get(b"a".as_slice()))
                .map(Vec::as_slice),
            Some(b"new".as_slice())
        );
        drop(engine);

        let reopened = RustDiskEngine::open(&path, &config).unwrap();
        assert_eq!(reopened.get("state", b"a").unwrap(), Some(b"old".to_vec()));
        assert_eq!(reopened.get("state", b"b").unwrap(), None);

        let _ = fs::remove_file(path);
        let _ = fs::remove_file(temp_path);
    }

    #[test]
    fn failure_after_snapshot_rename_poison_engine_until_reopen() {
        let path = temp_file_path("snapshot-after-publish");
        let backup_path = temp_file_path("snapshot-after-publish-backup");
        let config = StorageConfig {
            backend: StorageBackend::RustDisk,
        };
        let engine = RustDiskEngine::open(&path, &config).unwrap();
        engine.put("state", b"a", b"old").unwrap();

        let mut candidate = (**engine.read_tables().unwrap()).clone();
        candidate
            .entry("state".to_owned())
            .or_default()
            .insert(b"a".to_vec(), b"new".to_vec());
        let result = engine.persist_tables_with_publish_hooks(
            &candidate,
            || Ok(()),
            || {
                Err(StorageError::Io(
                    "injected failure after snapshot publication".to_owned(),
                ))
            },
        );
        assert!(matches!(result, Err(StorageError::IndeterminateCommit(_))));

        assert_eq!(engine.get("state", b"a"), Err(StorageError::NeedsRecovery));
        assert_eq!(
            engine.put("state", b"b", b"unsafe"),
            Err(StorageError::NeedsRecovery)
        );
        assert_eq!(
            engine.delete("state", b"a"),
            Err(StorageError::NeedsRecovery)
        );
        let mut batch = WriteBatch::new();
        batch.put("state", b"c".to_vec(), b"unsafe".to_vec());
        assert_eq!(engine.write_batch(batch), Err(StorageError::NeedsRecovery));
        assert!(matches!(
            engine.create_snapshot(),
            Err(StorageError::NeedsRecovery)
        ));
        assert_eq!(engine.compact("state"), Err(StorageError::NeedsRecovery));
        assert_eq!(
            engine.backup(&backup_path),
            Err(StorageError::NeedsRecovery)
        );

        drop(engine);
        let reopened = RustDiskEngine::open(&path, &config).unwrap();
        assert_eq!(reopened.get("state", b"a").unwrap(), Some(b"new".to_vec()));
        drop(reopened);

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(snapshot_lock_path(&path));
        let _ = fs::remove_file(backup_path);
    }

    #[cfg(unix)]
    #[test]
    fn rust_disk_engine_creates_private_storage_files() {
        let path = temp_file_path("private-files");
        let backup_path = temp_file_path("private-files-backup");
        let temp_path = snapshot_temp_path(&path);
        let lock_path = snapshot_lock_path(&path);
        let config = StorageConfig {
            backend: StorageBackend::RustDisk,
        };
        let engine = RustDiskEngine::open(&path, &config).unwrap();
        engine.put("state", b"secret", b"value").unwrap();
        engine.backup(&backup_path).unwrap();

        let mut candidate = (**engine.read_tables().unwrap()).clone();
        candidate
            .entry("state".to_owned())
            .or_default()
            .insert(b"pending".to_vec(), b"value".to_vec());
        let result = engine.persist_tables_with_before_publish(&candidate, || {
            Err(StorageError::Io(
                "leave the private temp file in place for inspection".to_owned(),
            ))
        });
        assert!(result.is_err());

        for private_path in [&path, &temp_path, &backup_path, &lock_path] {
            let mode = fs::metadata(private_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "unexpected mode for {private_path:?}");
        }

        drop(engine);
        for path in [path, temp_path, backup_path, lock_path] {
            let _ = fs::remove_file(path);
        }
    }

    #[test]
    fn rust_disk_engine_persists_across_reopen_and_supports_prefix_iteration() {
        let path = temp_file_path("persist");
        let config = StorageConfig {
            backend: StorageBackend::RustDisk,
        };

        let engine = RustDiskEngine::open(&path, &config).unwrap();
        engine.put("state", b"acct:2", b"two").unwrap();
        engine.put("state", b"acct:1", b"one").unwrap();
        engine.put("meta", b"height", b"12").unwrap();
        drop(engine);

        let reopened = RustDiskEngine::open(&path, &config).unwrap();
        assert_eq!(
            reopened.get("state", b"acct:1").unwrap(),
            Some(b"one".to_vec())
        );
        assert_eq!(
            reopened.get("meta", b"height").unwrap(),
            Some(b"12".to_vec())
        );
        let items = reopened.iterator("state", b"acct:").collect::<Vec<_>>();
        assert_eq!(
            items,
            vec![
                (b"acct:1".to_vec(), b"one".to_vec()),
                (b"acct:2".to_vec(), b"two".to_vec())
            ]
        );

        let _ = fs::remove_file(path);
    }

    #[test]
    fn rust_disk_engine_backup_writes_full_snapshot_file() {
        let path = temp_file_path("backup-src");
        let backup = temp_file_path("backup-dst");
        let config = StorageConfig {
            backend: StorageBackend::RustDisk,
        };

        let engine = RustDiskEngine::open(&path, &config).unwrap();
        engine.put("state", b"alice", b"100").unwrap();
        engine.put("state", b"bob", b"200").unwrap();
        engine.backup(&backup).unwrap();

        let restored = RustDiskEngine::open(&backup, &config).unwrap();
        assert_eq!(
            restored.get("state", b"alice").unwrap(),
            Some(b"100".to_vec())
        );
        assert_eq!(
            restored.get("state", b"bob").unwrap(),
            Some(b"200".to_vec())
        );

        let _ = fs::remove_file(path);
        let _ = fs::remove_file(backup);
    }

    #[cfg(unix)]
    #[test]
    fn legacy_snapshot_migration_preserves_every_cf_record_and_source() {
        let source = temp_file_path("migration-source");
        let destination = temp_file_path("migration-destination");
        let second_destination = temp_file_path("migration-destination-two");
        let mut tables = Tables::new();
        tables.insert("empty".to_owned(), BTreeMap::new());
        tables
            .entry("accounts".to_owned())
            .or_default()
            .insert(b"bob".to_vec(), b"20".to_vec());
        tables
            .entry("accounts".to_owned())
            .or_default()
            .insert(b"alice".to_vec(), b"10".to_vec());
        tables
            .entry("blocks".to_owned())
            .or_default()
            .insert(vec![0, 0xff, 1], vec![9, 8, 7]);
        tables
            .entry("state".to_owned())
            .or_default()
            .insert(b"height".to_vec(), b"42".to_vec());
        fs::write(&source, encode_snapshot(&tables).unwrap()).unwrap();
        let source_before = fs::read(&source).unwrap();
        let source_mode_before = fs::metadata(&source).unwrap().permissions().mode() & 0o777;

        let report = migrate_legacy_rust_disk_snapshot_to_redb(&source, &destination).unwrap();
        assert_eq!(report.column_family_count, 4);
        assert_eq!(report.record_count, 4);
        assert_ne!(report.digest, NulsHash::default());
        assert_eq!(fs::read(&source).unwrap(), source_before);
        assert_eq!(
            fs::metadata(&source).unwrap().permissions().mode() & 0o777,
            source_mode_before
        );
        assert_eq!(
            fs::metadata(&destination).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let migrated = RedbEngine::open(&destination, &redb_config()).unwrap();
        assert_eq!(
            migrated.get("accounts", b"alice").unwrap(),
            Some(b"10".to_vec())
        );
        assert_eq!(
            migrated.get("accounts", b"bob").unwrap(),
            Some(b"20".to_vec())
        );
        assert_eq!(
            migrated.get("blocks", &[0, 0xff, 1]).unwrap(),
            Some(vec![9, 8, 7])
        );
        assert_eq!(
            migrated.get("state", b"height").unwrap(),
            Some(b"42".to_vec())
        );
        assert_eq!(redb_migration_inventory(&migrated).unwrap(), report);
        drop(migrated);

        let second_report =
            migrate_legacy_rust_disk_snapshot_to_redb(&source, &second_destination).unwrap();
        assert_eq!(second_report, report);
        assert_eq!(fs::read(&source).unwrap(), source_before);

        for cleanup in [source, destination, second_destination] {
            let _ = fs::remove_file(&cleanup);
            let _ = fs::remove_file(snapshot_lock_path(&cleanup));
        }
    }

    #[cfg(unix)]
    #[test]
    fn legacy_snapshot_migration_rejects_alias_and_existing_destination() {
        let source = temp_file_path("migration-reject-source");
        let destination = temp_file_path("migration-reject-destination");
        let tables = Tables::new();
        fs::write(&source, encode_snapshot(&tables).unwrap()).unwrap();
        let source_before = fs::read(&source).unwrap();

        assert!(migrate_legacy_rust_disk_snapshot_to_redb(&source, &source).is_err());
        assert_eq!(fs::read(&source).unwrap(), source_before);

        fs::write(&destination, b"do-not-overwrite").unwrap();
        assert!(migrate_legacy_rust_disk_snapshot_to_redb(&source, &destination).is_err());
        assert_eq!(fs::read(&destination).unwrap(), b"do-not-overwrite");
        assert_eq!(fs::read(&source).unwrap(), source_before);

        for cleanup in [source, destination] {
            let _ = fs::remove_file(&cleanup);
            let _ = fs::remove_file(snapshot_lock_path(&cleanup));
        }
    }

    #[cfg(unix)]
    #[test]
    fn legacy_snapshot_migration_rejects_corruption_and_active_source() {
        let corrupt_source = temp_file_path("migration-corrupt-source");
        let corrupt_destination = temp_file_path("migration-corrupt-destination");
        fs::write(&corrupt_source, b"NULSSTRG-corrupt").unwrap();
        assert!(matches!(
            migrate_legacy_rust_disk_snapshot_to_redb(&corrupt_source, &corrupt_destination),
            Err(StorageError::Corrupted(_))
        ));
        assert!(!corrupt_destination.exists());

        let active_source = temp_file_path("migration-active-source");
        let active_destination = temp_file_path("migration-active-destination");
        fs::write(&active_source, encode_snapshot(&Tables::new()).unwrap()).unwrap();
        let active = RustDiskEngine::open(
            &active_source,
            &StorageConfig {
                backend: StorageBackend::RustDisk,
            },
        )
        .unwrap();
        assert!(matches!(
            migrate_legacy_rust_disk_snapshot_to_redb(&active_source, &active_destination),
            Err(StorageError::AlreadyOpen(_))
        ));
        assert!(!active_destination.exists());
        drop(active);

        for cleanup in [
            corrupt_source,
            corrupt_destination,
            active_source,
            active_destination,
        ] {
            let _ = fs::remove_file(&cleanup);
            let _ = fs::remove_file(snapshot_lock_path(&cleanup));
        }
    }

    #[cfg(not(unix))]
    #[test]
    fn redb_fails_closed_when_private_permissions_cannot_be_enforced() {
        let path = temp_file_path("redb-private-unsupported");
        assert!(matches!(
            RedbEngine::open(&path, &redb_config()),
            Err(StorageError::Io(_))
        ));
        let _ = fs::remove_file(path);
    }

    #[cfg(unix)]
    #[test]
    fn redb_engine_round_trips_atomic_batches_and_ordered_prefixes() {
        let path = temp_file_path("redb-round-trip");
        let engine = RedbEngine::open(&path, &redb_config()).unwrap();
        engine.put("state", b"acct:2", b"old-two").unwrap();
        engine.put("other", b"acct:1", b"other").unwrap();

        let mut batch = WriteBatch::new();
        batch.put("state", b"acct:1", b"one");
        batch.put("state", b"acct:2", b"two");
        batch.put("state", b"block:1", b"block");
        batch.delete("state", b"missing");
        engine.write_batch(batch).unwrap();

        assert_eq!(
            engine.get("state", b"acct:1").unwrap(),
            Some(b"one".to_vec())
        );
        assert_eq!(
            engine.get("state", b"acct:2").unwrap(),
            Some(b"two".to_vec())
        );
        assert_eq!(
            engine.iterator("state", b"acct:").collect::<Vec<_>>(),
            vec![
                (b"acct:1".to_vec(), b"one".to_vec()),
                (b"acct:2".to_vec(), b"two".to_vec()),
            ]
        );
        assert_eq!(
            engine.get("other", b"acct:1").unwrap(),
            Some(b"other".to_vec())
        );

        engine.delete("state", b"acct:1").unwrap();
        assert_eq!(engine.get("state", b"acct:1").unwrap(), None);
        drop(engine);

        let reopened = RedbEngine::open(&path, &redb_config()).unwrap();
        assert_eq!(
            reopened.get("state", b"acct:2").unwrap(),
            Some(b"two".to_vec())
        );
        drop(reopened);
        let _ = fs::remove_file(path);
    }

    #[cfg(unix)]
    #[test]
    fn redb_snapshot_is_a_consistent_mvcc_view() {
        let path = temp_file_path("redb-snapshot");
        let engine = RedbEngine::open(&path, &redb_config()).unwrap();
        engine.put("state", b"a", b"before").unwrap();
        engine.put("state", b"b", b"stable").unwrap();
        let snapshot = engine.create_snapshot().unwrap();

        let mut batch = WriteBatch::new();
        batch.put("state", b"a", b"after");
        batch.delete("state", b"b");
        engine.write_batch(batch).unwrap();

        assert_eq!(
            snapshot.get("state", b"a").unwrap(),
            Some(b"before".to_vec())
        );
        assert_eq!(
            snapshot.get("state", b"b").unwrap(),
            Some(b"stable".to_vec())
        );
        assert_eq!(
            snapshot.iterator("state", b"").collect::<Vec<_>>(),
            vec![
                (b"a".to_vec(), b"before".to_vec()),
                (b"b".to_vec(), b"stable".to_vec()),
            ]
        );
        assert_eq!(engine.get("state", b"a").unwrap(), Some(b"after".to_vec()));
        assert_eq!(engine.get("state", b"b").unwrap(), None);

        assert!(engine.compact("state").is_err());
        drop(snapshot);
        engine.compact("state").unwrap();
        drop(engine);
        let _ = fs::remove_file(path);
    }

    #[cfg(unix)]
    #[test]
    fn redb_backup_is_consistent_and_reopenable_and_compaction_preserves_data() {
        let path = temp_file_path("redb-backup-source");
        let backup = temp_file_path("redb-backup-target");
        let engine = RedbEngine::open(&path, &redb_config()).unwrap();
        engine.put("state", b"alice", b"100").unwrap();
        engine.put("state", b"bob", b"200").unwrap();
        engine.delete("state", b"bob").unwrap();

        engine.compact("state").unwrap();
        engine.backup(&backup).unwrap();
        assert!(engine.backup(&backup).is_err());

        let restored = RedbEngine::open(&backup, &redb_config()).unwrap();
        assert_eq!(
            restored.get("state", b"alice").unwrap(),
            Some(b"100".to_vec())
        );
        assert_eq!(restored.get("state", b"bob").unwrap(), None);

        drop(restored);
        drop(engine);
        let _ = fs::remove_file(path);
        let _ = fs::remove_file(backup);
    }

    #[cfg(unix)]
    #[test]
    fn redb_rejects_legacy_nulsstrg_and_damaged_database_files() {
        let legacy_path = temp_file_path("redb-legacy-reject");
        let corrupt_path = temp_file_path("redb-corrupt-reject");
        let mut tables = Tables::new();
        tables
            .entry("state".to_owned())
            .or_default()
            .insert(b"a".to_vec(), b"legacy".to_vec());
        fs::write(&legacy_path, encode_snapshot(&tables).unwrap()).unwrap();

        assert!(matches!(
            RedbEngine::open(&legacy_path, &redb_config()),
            Err(StorageError::Corrupted(_))
        ));

        let engine = RedbEngine::open(&corrupt_path, &redb_config()).unwrap();
        engine.put("state", b"a", b"committed").unwrap();
        drop(engine);
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&corrupt_path)
            .unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();
        file.write_all(b"BROKEN!!").unwrap();
        file.sync_all().unwrap();
        drop(file);

        assert!(matches!(
            RedbEngine::open(&corrupt_path, &redb_config()),
            Err(StorageError::Corrupted(_))
        ));

        let _ = fs::remove_file(legacy_path);
        let _ = fs::remove_file(corrupt_path);
    }

    #[cfg(unix)]
    #[test]
    fn redb_iterator_errors_fail_closed_instead_of_appearing_empty() {
        let path = temp_file_path("redb-iterator-fail-closed");
        let engine = RedbEngine::open(&path, &redb_config()).unwrap();
        engine.poisoned.store(true, Ordering::Release);

        let failed_closed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            drop(engine.iterator("state", b""));
        }));
        assert!(failed_closed.is_err());

        drop(engine);
        let _ = fs::remove_file(path);
    }

    #[cfg(unix)]
    #[test]
    fn redb_database_and_backup_files_are_private() {
        let path = temp_file_path("redb-private");
        let backup = temp_file_path("redb-private-backup");
        let engine = RedbEngine::open(&path, &redb_config()).unwrap();
        engine.put("state", b"secret", b"value").unwrap();
        engine.backup(&backup).unwrap();

        for private_path in [&path, &backup] {
            assert_eq!(
                fs::metadata(private_path).unwrap().permissions().mode() & 0o777,
                0o600,
                "unexpected permissions for {private_path:?}"
            );
        }

        drop(engine);
        let _ = fs::remove_file(path);
        let _ = fs::remove_file(backup);
    }

    #[cfg(unix)]
    #[test]
    fn redb_crash_process_probe() {
        let Some(path) = std::env::var_os(REDB_PROBE_PATH_ENV).map(PathBuf::from) else {
            return;
        };
        let action = std::env::var(REDB_PROBE_ACTION_ENV).unwrap();
        let ready = PathBuf::from(std::env::var_os(REDB_PROBE_READY_ENV).unwrap());
        match action.as_str() {
            "uncommitted" => {
                let engine = RedbEngine::open(&path, &redb_config()).unwrap();
                let database = engine.database.lock().unwrap();
                let mut transaction = database.begin_write().unwrap();
                configure_redb_write_transaction(&mut transaction).unwrap();
                {
                    let mut table = transaction.open_table(REDB_DATA_TABLE).unwrap();
                    table
                        .insert(
                            encode_redb_key("state", b"a").unwrap().as_slice(),
                            b"new".as_slice(),
                        )
                        .unwrap();
                    table
                        .insert(
                            encode_redb_key("state", b"b").unwrap().as_slice(),
                            b"two".as_slice(),
                        )
                        .unwrap();
                }
                fs::write(&ready, b"ready").unwrap();
                thread::park();
                drop(transaction);
            }
            "committed" => {
                let engine = RedbEngine::open(&path, &redb_config()).unwrap();
                let mut batch = WriteBatch::new();
                batch.put("state", b"a", b"new");
                batch.put("state", b"b", b"two");
                engine.write_batch(batch).unwrap();
                fs::write(&ready, b"ready").unwrap();
                thread::park();
            }
            "expect_locked" => {
                assert!(matches!(
                    RedbEngine::open(&path, &redb_config()),
                    Err(StorageError::AlreadyOpen(_))
                ));
            }
            other => panic!("unknown redb crash probe action: {other}"),
        }
    }

    #[cfg(unix)]
    #[test]
    fn redb_lock_is_cross_process_and_crash_recovery_is_batch_atomic() {
        let path = temp_file_path("redb-process-crash");
        let uncommitted_ready = temp_file_path("redb-uncommitted-ready");
        let committed_ready = temp_file_path("redb-committed-ready");
        let engine = RedbEngine::open(&path, &redb_config()).unwrap();
        engine.put("state", b"a", b"old").unwrap();
        let test_binary = std::env::current_exe().unwrap();

        let locked_probe = Command::new(&test_binary)
            .args([
                "--exact",
                "tests::redb_crash_process_probe",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(REDB_PROBE_PATH_ENV, &path)
            .env(REDB_PROBE_ACTION_ENV, "expect_locked")
            .env(REDB_PROBE_READY_ENV, &uncommitted_ready)
            .status()
            .unwrap();
        assert!(locked_probe.success());
        drop(engine);

        let mut uncommitted = Command::new(&test_binary)
            .args([
                "--exact",
                "tests::redb_crash_process_probe",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(REDB_PROBE_PATH_ENV, &path)
            .env(REDB_PROBE_ACTION_ENV, "uncommitted")
            .env(REDB_PROBE_READY_ENV, &uncommitted_ready)
            .spawn()
            .unwrap();
        wait_for_probe_ready(&uncommitted_ready);
        uncommitted.kill().unwrap();
        let _ = uncommitted.wait().unwrap();

        let recovered = RedbEngine::open(&path, &redb_config()).unwrap();
        assert_eq!(recovered.get("state", b"a").unwrap(), Some(b"old".to_vec()));
        assert_eq!(recovered.get("state", b"b").unwrap(), None);
        drop(recovered);

        let mut committed = Command::new(&test_binary)
            .args([
                "--exact",
                "tests::redb_crash_process_probe",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(REDB_PROBE_PATH_ENV, &path)
            .env(REDB_PROBE_ACTION_ENV, "committed")
            .env(REDB_PROBE_READY_ENV, &committed_ready)
            .spawn()
            .unwrap();
        wait_for_probe_ready(&committed_ready);
        committed.kill().unwrap();
        let _ = committed.wait().unwrap();

        let recovered = RedbEngine::open(&path, &redb_config()).unwrap();
        assert_eq!(recovered.get("state", b"a").unwrap(), Some(b"new".to_vec()));
        assert_eq!(recovered.get("state", b"b").unwrap(), Some(b"two".to_vec()));

        drop(recovered);
        for cleanup in [path, uncommitted_ready, committed_ready] {
            let _ = fs::remove_file(cleanup);
        }
    }
}
