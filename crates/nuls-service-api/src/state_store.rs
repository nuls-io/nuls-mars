//! Durable snapshot stores for the canonical read model.
//!
//! File snapshots stream zstd-compressed canonical JSON, accepting legacy JSON
//! at the same path. PostgreSQL retains its existing JSON row format and limit.
//! Neither implementation is the planned normalized PostgreSQL query model.
//! They provide crash recovery and a clean migration boundary without exposing
//! a local path, database URL, or credentials to browsers.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use postgres::{config::Host, Client, Config, NoTls};

use crate::CanonicalIndex;

// The PostgreSQL TEXT store retains its existing schema/size contract.
const MAX_STATE_SNAPSHOT_BYTES: u64 = 1024 * 1024 * 1024;
// File capacity is explicit, not a claim that the resident index fits production
// memory. This default admits the existing 1,051,475,224-byte legacy snapshot.
const DEFAULT_MAX_DECODED_SNAPSHOT_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const MAX_CONFIGURED_DECODED_SNAPSHOT_BYTES: u64 = 64 * 1024 * 1024 * 1024;
const SNAPSHOT_LIMIT_ENV: &str = "NULS_SERVICE_API_MAX_DECODED_SNAPSHOT_BYTES";
const SNAPSHOT_BUFFER_BYTES: usize = 64 * 1024;
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];
const TEMP_CREATE_ATTEMPTS: usize = 128;
static TEMP_FILE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn decoded_snapshot_limit(value: Option<&str>) -> Result<u64, String> {
    let Some(value) = value else {
        return Ok(DEFAULT_MAX_DECODED_SNAPSHOT_BYTES);
    };
    let limit = value
        .parse::<u64>()
        .ok()
        .filter(|_| !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))
        .filter(|limit| {
            (MAX_STATE_SNAPSHOT_BYTES..=MAX_CONFIGURED_DECODED_SNAPSHOT_BYTES).contains(limit)
        })
        .ok_or_else(|| {
            format!("{SNAPSHOT_LIMIT_ENV} must be decimal bytes between 1073741824 and 68719476736")
        })?;
    Ok(limit)
}

// Unlike Read::take, exceeding the limit is an error rather than apparent EOF.
struct BoundedReader<R> {
    inner: R,
    remaining: u64,
}

impl<R: Read> Read for BoundedReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        if self.remaining == 0 {
            let mut probe = [0];
            return match self.inner.read(&mut probe)? {
                0 => Ok(0),
                _ => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "decoded snapshot exceeds limit",
                )),
            };
        }
        let allowed = buffer
            .len()
            .min(usize::try_from(self.remaining).unwrap_or(usize::MAX));
        let read = self.inner.read(&mut buffer[..allowed])?;
        self.remaining -= read as u64;
        Ok(read)
    }
}

struct BoundedWriter<W> {
    inner: W,
    remaining: u64,
}

impl<W: Write> Write for BoundedWriter<W> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if buffer.len() as u64 > self.remaining {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "decoded snapshot exceeds limit",
            ));
        }
        let written = self.inner.write(buffer)?;
        self.remaining -= written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn temporary_path(path: &Path) -> PathBuf {
    path.with_file_name(format!(
        ".{}.nuls-service-api-{}-{}.tmp",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("state"),
        std::process::id(),
        TEMP_FILE_SEQUENCE.fetch_add(1, Ordering::Relaxed),
    ))
}

// Only paths successfully created by this operation are eligible for cleanup.
struct OwnedTemporaryPath(PathBuf);

impl Drop for OwnedTemporaryPath {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn create_temporary_file(
    mut next_path: impl FnMut() -> PathBuf,
) -> io::Result<(OwnedTemporaryPath, File)> {
    for _ in 0..TEMP_CREATE_ATTEMPTS {
        let path = next_path();
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&path) {
            Ok(file) => return Ok((OwnedTemporaryPath(path), file)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "snapshot temporary name attempts exhausted",
    ))
}

fn backup_existing_snapshot(path: &Path) -> io::Result<Option<OwnedTemporaryPath>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "snapshot is not a regular file",
            ))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    }
    for _ in 0..TEMP_CREATE_ATTEMPTS {
        let backup = temporary_path(path);
        match fs::hard_link(path, &backup) {
            Ok(()) => return Ok(Some(OwnedTemporaryPath(backup))),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "snapshot backup name attempts exhausted",
    ))
}

fn replace_snapshot(
    path: &Path,
    temporary: &OwnedTemporaryPath,
    mut sync_directory: impl FnMut() -> io::Result<()>,
) -> Result<(), String> {
    // A hard link costs no history copy and permits rollback if the directory
    // fsync after rename fails. Never remove another operation's collision.
    let backup = backup_existing_snapshot(path)
        .map_err(|_| "prior state snapshot could not be protected".to_owned())?;
    sync_directory()
        .map_err(|_| "state snapshot directory could not be synchronized".to_owned())?;
    fs::rename(&temporary.0, path)
        .map_err(|_| "state snapshot could not be atomically replaced".to_owned())?;
    if sync_directory().is_err() {
        let restored = match &backup {
            Some(backup) => fs::rename(&backup.0, path),
            None => fs::remove_file(path),
        };
        if restored.is_err() {
            // Keep the protected prior inode for manual recovery.
            if let Some(backup) = backup {
                std::mem::forget(backup);
            }
            return Err("state snapshot directory sync and rollback failed; protected prior snapshot retained alongside state file".to_owned());
        }
        let _ = sync_directory();
        return Err("state snapshot directory sync failed; prior snapshot restored".to_owned());
    }
    drop(backup);
    // The replacement is already durable. Cleanup failure cannot invalidate
    // that commit; at worst a recoverable backup link survives a crash.
    let _ = sync_directory();
    Ok(())
}

/// Persistence boundary shared by the polling worker and cache-through reads.
/// It stores only `CanonicalIndex` snapshots; list/detail query rows remain an
/// explicit future PostgreSQL migration rather than an implicit side effect.
pub trait CanonicalStateStore: Send + Sync {
    fn load(&self) -> Result<Option<CanonicalIndex>, String>;
    fn save(&self, index: &CanonicalIndex) -> Result<(), String>;
}

#[derive(Debug)]
pub struct FileStateStore {
    path: PathBuf,
    write_lock: Mutex<()>,
    max_decoded_bytes: u64,
}

impl FileStateStore {
    pub fn new(path: impl Into<PathBuf>) -> Result<Self, String> {
        let max_decoded_bytes = match std::env::var(SNAPSHOT_LIMIT_ENV) {
            Ok(value) => decoded_snapshot_limit(Some(&value))?,
            Err(std::env::VarError::NotPresent) => decoded_snapshot_limit(None)?,
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(format!("{SNAPSHOT_LIMIT_ENV} must be decimal bytes"));
            }
        };
        let path = path.into();
        if path.as_os_str().is_empty() || path.file_name().is_none() {
            return Err("state file path is invalid".to_owned());
        }
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        if !parent.is_dir() {
            return Err("state file parent directory does not exist".to_owned());
        }
        match fs::symlink_metadata(&path) {
            Ok(metadata) if !metadata.is_file() => {
                return Err("state file path must be a regular file".to_owned());
            }
            Err(error) if error.kind() != io::ErrorKind::NotFound => {
                return Err("state file metadata could not be read".to_owned());
            }
            _ => {}
        }
        Ok(Self {
            path,
            write_lock: Mutex::new(()),
            max_decoded_bytes,
        })
    }

    pub fn load(&self) -> Result<Option<CanonicalIndex>, String> {
        let file = match File::open(&self.path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err("state file could not be read".to_owned()),
        };
        let metadata = match file.metadata() {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err("state file metadata could not be read".to_owned()),
        };
        if !metadata.is_file() {
            return Err("state file is not an acceptable regular snapshot".to_owned());
        }
        let mut reader = BufReader::with_capacity(SNAPSHOT_BUFFER_BYTES, file);
        let compressed = reader
            .fill_buf()
            .map_err(|_| "state file could not be read".to_owned())?
            .starts_with(&ZSTD_MAGIC);
        let decoded: Box<dyn Read> = if compressed {
            let mut decoder = zstd::stream::read::Decoder::with_buffer(reader)
                .map_err(|_| "state snapshot decompressor could not be initialized".to_owned())?;
            // Bound decoder workspace independently of the decoded byte limit.
            decoder
                .window_log_max(27)
                .map_err(|_| "state snapshot decompressor could not be configured".to_owned())?;
            Box::new(decoder)
        } else {
            Box::new(reader)
        };
        CanonicalIndex::from_snapshot_reader(BufReader::with_capacity(
            SNAPSHOT_BUFFER_BYTES,
            BoundedReader {
                inner: decoded,
                remaining: self.max_decoded_bytes,
            },
        ))
        .map(Some)
        .map_err(|_| "state file does not contain a valid canonical snapshot".to_owned())
    }

    pub fn save(&self, index: &CanonicalIndex) -> Result<(), String> {
        let _guard = self
            .write_lock
            .lock()
            .map_err(|_| "state file writer lock is unavailable".to_owned())?;
        let parent = self.path.parent().unwrap_or_else(|| Path::new("."));
        let directory = File::open(parent)
            .map_err(|_| "state snapshot directory could not be opened".to_owned())?;
        let (temporary, file) = create_temporary_file(|| temporary_path(&self.path))
            .map_err(|_| "state snapshot temporary file could not be created".to_owned())?;
        let mut encoder = zstd::stream::write::Encoder::new(
            BufWriter::with_capacity(SNAPSHOT_BUFFER_BYTES, file),
            3,
        )
        .map_err(|_| "state snapshot compressor could not be initialized".to_owned())?;
        encoder
            .include_checksum(true)
            .map_err(|_| "state snapshot compressor could not be configured".to_owned())?;
        {
            // Buffer JSON before compression; enforce the limit before bytes
            // reach the encoder, not after writing a potentially excessive file.
            let mut writer = BufWriter::with_capacity(
                SNAPSHOT_BUFFER_BYTES,
                BoundedWriter {
                    inner: &mut encoder,
                    remaining: self.max_decoded_bytes,
                },
            );
            index.write_snapshot_json(&mut writer).map_err(|_| {
                "canonical state snapshot serialization failed or exceeded the decoded limit"
                    .to_owned()
            })?;
        }
        let mut writer = encoder
            .finish()
            .map_err(|_| "state snapshot compression could not be completed".to_owned())?;
        writer
            .flush()
            .and_then(|_| writer.get_ref().sync_all())
            .map_err(|_| "state snapshot temporary file could not be synchronized".to_owned())?;
        drop(writer);
        replace_snapshot(&self.path, &temporary, || directory.sync_all())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl CanonicalStateStore for FileStateStore {
    fn load(&self) -> Result<Option<CanonicalIndex>, String> {
        Self::load(self)
    }

    fn save(&self, index: &CanonicalIndex) -> Result<(), String> {
        Self::save(self, index)
    }
}

/// PostgreSQL-backed crash-recovery store. It has one transactional row for
/// the complete service snapshot, so it can be enabled before the normalized
/// query-store migration is complete without creating a second, diverging
/// public read path.
pub struct PostgresSnapshotStore {
    client: Mutex<Client>,
    state_key: String,
}

impl std::fmt::Debug for PostgresSnapshotStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("PostgresSnapshotStore { client: private }")
    }
}

impl PostgresSnapshotStore {
    /// Opens a private, local store after its schema has been explicitly
    /// migrated. A session advisory lock makes snapshot mode single-writer for
    /// one deployment namespace.
    pub fn connect(database_url: &str, deployment_namespace: &str) -> Result<Self, String> {
        if !is_valid_deployment_namespace(deployment_namespace) {
            return Err("PostgreSQL snapshot store namespace is invalid".to_owned());
        }
        let state_key = format!("{}:{deployment_namespace}", crate::SERVICE_NAME);
        let mut client = private_local_client(database_url)?;
        client
            .batch_execute("SET statement_timeout = '5000'; SET lock_timeout = '1000';")
            .map_err(|_| "PostgreSQL snapshot store session could not be configured".to_owned())?;
        let locked: bool = client
            .query_one(
                "SELECT pg_try_advisory_lock(hashtext($1), 60492) AS locked",
                &[&state_key],
            )
            .map_err(|_| "PostgreSQL snapshot store lease could not be acquired".to_owned())?
            .get("locked");
        if !locked {
            return Err("PostgreSQL snapshot store is already owned by another process".to_owned());
        }
        let migrated: bool = client
            .query_one(
                "SELECT to_regclass('explorer.service_state') IS NOT NULL AS migrated",
                &[],
            )
            .map_err(|_| "PostgreSQL snapshot store schema could not be checked".to_owned())?
            .get("migrated");
        if !migrated {
            return Err(
                "PostgreSQL snapshot store is not migrated; run --migrate-state-store first"
                    .to_owned(),
            );
        }
        Ok(Self {
            client: Mutex::new(client),
            state_key,
        })
    }

    /// Explicitly creates the bounded crash-recovery table. This is not the
    /// normalized explorer query-store migration and is never run on service
    /// startup.
    pub fn migrate(database_url: &str) -> Result<(), String> {
        let mut client = private_local_client(database_url)?;
        client
            .batch_execute(
                "CREATE SCHEMA IF NOT EXISTS explorer;\
                 CREATE TABLE IF NOT EXISTS explorer.service_state (\
                    service_name TEXT PRIMARY KEY,\
                    snapshot_json TEXT NOT NULL,\
                    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),\
                    CHECK (octet_length(snapshot_json) <= 1073741824)\
                 );",
            )
            .map_err(|_| "PostgreSQL snapshot store migration failed".to_owned())?;
        Ok(())
    }
}

impl CanonicalStateStore for PostgresSnapshotStore {
    fn load(&self) -> Result<Option<CanonicalIndex>, String> {
        let mut client = self
            .client
            .lock()
            .map_err(|_| "PostgreSQL snapshot store lock is unavailable".to_owned())?;
        let row = client
            .query_opt(
                "SELECT snapshot_json FROM explorer.service_state WHERE service_name = $1",
                &[&self.state_key],
            )
            .map_err(|_| "PostgreSQL snapshot store could not be read".to_owned())?;
        let Some(row) = row else {
            return Ok(None);
        };
        let snapshot: String = row.get("snapshot_json");
        if u64::try_from(snapshot.len()).unwrap_or(u64::MAX) > MAX_STATE_SNAPSHOT_BYTES {
            return Err(
                "PostgreSQL snapshot store contains an oversized canonical snapshot".to_owned(),
            );
        }
        CanonicalIndex::from_snapshot_json(snapshot.as_bytes())
            .map(Some)
            .map_err(|_| {
                "PostgreSQL snapshot store contains an invalid canonical snapshot".to_owned()
            })
    }

    fn save(&self, index: &CanonicalIndex) -> Result<(), String> {
        let snapshot = index
            .snapshot_json()
            .map_err(|_| "canonical state snapshot could not be serialized".to_owned())?;
        if u64::try_from(snapshot.len()).unwrap_or(u64::MAX) > MAX_STATE_SNAPSHOT_BYTES {
            return Err("canonical state snapshot exceeds the service limit".to_owned());
        }
        let mut client = self
            .client
            .lock()
            .map_err(|_| "PostgreSQL snapshot store lock is unavailable".to_owned())?;
        client
            .execute(
                "INSERT INTO explorer.service_state (service_name, snapshot_json)\
                 VALUES ($1, $2)\
                 ON CONFLICT (service_name) DO UPDATE\
                   SET snapshot_json = EXCLUDED.snapshot_json, updated_at = now()",
                &[&self.state_key, &snapshot],
            )
            .map_err(|_| "PostgreSQL snapshot store could not be written".to_owned())?;
        Ok(())
    }
}

pub(crate) fn private_local_client(database_url: &str) -> Result<Client, String> {
    let mut config = database_url
        .parse::<Config>()
        .map_err(|_| "PostgreSQL snapshot store URL is invalid".to_owned())?;
    if !is_local_database_target(&config) {
        return Err("PostgreSQL snapshot store must use a local database target".to_owned());
    }
    config.connect_timeout(Duration::from_secs(5));
    config
        .connect(NoTls)
        .map_err(|_| "PostgreSQL snapshot store connection failed".to_owned())
}

fn is_local_database_target(config: &Config) -> bool {
    let hosts = config.get_hosts();
    let host_addresses = config.get_hostaddrs();
    (!hosts.is_empty() || !host_addresses.is_empty())
        && hosts.iter().all(|host| match host {
            Host::Tcp(host) => host
                .parse::<IpAddr>()
                .is_ok_and(|address| address.is_loopback()),
            #[cfg(unix)]
            Host::Unix(_) => true,
        })
        && host_addresses.iter().all(IpAddr::is_loopback)
}

fn is_valid_deployment_namespace(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'_'
        })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use nuls_api_bridge::BlockView;

    use super::*;
    use crate::IndexFinality;

    static TEST_FILE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    fn test_path() -> PathBuf {
        std::env::temp_dir().join(format!(
            "nuls-service-api-state-store-{}-{}.json",
            std::process::id(),
            TEST_FILE_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ))
    }

    #[test]
    fn state_store_atomically_round_trips_a_canonical_snapshot() {
        let path = test_path();
        let store = FileStateStore::new(&path).unwrap();
        assert!(store.load().unwrap().is_none());
        let index = CanonicalIndex::default();
        index
            .insert_block(
                "mars-testnet",
                BlockView {
                    header: nuls_api_bridge::BlockHeaderView {
                        hash: "aa".to_owned(),
                        parent_hash: "00".to_owned(),
                        state_root: "00".repeat(32),
                        merkle_root: "11".repeat(32),
                        height: 1,
                        time: 1,
                        transaction_count: 0,
                    },
                    body_available: true,
                    transaction_hashes: Vec::new(),
                    transactions: Some(Vec::new()),
                },
                IndexFinality::Observed,
            )
            .unwrap();
        store.save(&index).unwrap();
        assert!(fs::read(&path).unwrap().starts_with(&ZSTD_MAGIC));
        let restored = store.load().unwrap().unwrap();
        assert_eq!(
            restored
                .get_block_at_height("mars-testnet", 1)
                .unwrap()
                .block
                .header
                .hash,
            "0xaa"
        );
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn legacy_json_is_read_without_mutation_then_migrated_on_save() {
        let path = test_path();
        let index = CanonicalIndex::default();
        let legacy = index.snapshot_json().unwrap();
        fs::write(&path, &legacy).unwrap();
        let store = FileStateStore::new(&path).unwrap();
        let restored = store.load().unwrap().unwrap();
        assert_eq!(fs::read(&path).unwrap(), legacy);
        store.save(&restored).unwrap();
        let compressed = fs::read(&path).unwrap();
        assert!(compressed.starts_with(&ZSTD_MAGIC));
        assert_eq!(
            zstd::stream::decode_all(compressed.as_slice()).unwrap(),
            legacy
        );
        assert_eq!(
            store.load().unwrap().unwrap().snapshot_json().unwrap(),
            legacy
        );
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn truncated_compressed_frame_is_rejected_even_after_complete_json() {
        let path = test_path();
        let store = FileStateStore::new(&path).unwrap();
        store.save(&CanonicalIndex::default()).unwrap();
        let compressed = fs::read(&path).unwrap();
        // Remove the checksum/footer: JSON can be complete before this failure.
        for length in [1, 3, compressed.len() / 2, compressed.len() - 1] {
            fs::write(&path, &compressed[..length]).unwrap();
            assert!(store.load().is_err(), "accepted truncation at {length}");
            assert_eq!(fs::read(&path).unwrap(), compressed[..length]);
        }
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn decoded_limit_is_enforced_for_legacy_and_compressed_snapshots() {
        let path = test_path();
        let index = CanonicalIndex::default();
        let legacy = index.snapshot_json().unwrap();
        let mut store = FileStateStore::new(&path).unwrap();
        store.max_decoded_bytes = legacy.len() as u64;
        fs::write(&path, &legacy).unwrap();
        assert!(store.load().unwrap().is_some());
        store.max_decoded_bytes -= 1;
        assert!(store.load().is_err());
        store.max_decoded_bytes += 1;
        store.save(&index).unwrap();
        assert!(store.load().unwrap().is_some());
        store.max_decoded_bytes -= 1;
        assert!(store.load().is_err());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn failed_streamed_save_preserves_prior_legacy_and_compressed_files() {
        let path = test_path();
        let index = CanonicalIndex::default();
        let legacy = index.snapshot_json().unwrap();
        let mut store = FileStateStore::new(&path).unwrap();
        for compressed in [false, true] {
            store.max_decoded_bytes = DEFAULT_MAX_DECODED_SNAPSHOT_BYTES;
            if compressed {
                store.save(&index).unwrap();
            } else {
                fs::write(&path, &legacy).unwrap();
            }
            let prior = fs::read(&path).unwrap();
            store.max_decoded_bytes = legacy.len() as u64 - 1;
            assert!(store.save(&index).is_err());
            assert_eq!(fs::read(&path).unwrap(), prior);
            store.max_decoded_bytes = DEFAULT_MAX_DECODED_SNAPSHOT_BYTES;
            assert!(store.load().unwrap().is_some());
            let prefix = format!(
                ".{}.nuls-service-api-",
                path.file_name().unwrap().to_str().unwrap()
            );
            assert!(!fs::read_dir(path.parent().unwrap()).unwrap().any(|entry| {
                entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with(&prefix)
            }));
        }
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn temporary_collision_is_retried_without_deleting_existing_file() {
        let collision = test_path();
        let fresh = test_path();
        fs::write(&collision, b"prior snapshot must survive").unwrap();
        let mut attempts = 0;
        let (temporary, file) = create_temporary_file(|| {
            attempts += 1;
            if attempts == 1 {
                collision.clone()
            } else {
                fresh.clone()
            }
        })
        .unwrap();
        assert_eq!(attempts, 2);
        drop(file);
        drop(temporary);
        assert!(!fresh.exists());
        assert_eq!(
            fs::read(&collision).unwrap(),
            b"prior snapshot must survive"
        );
        assert!(create_temporary_file(|| collision.clone()).is_err());
        assert_eq!(
            fs::read(&collision).unwrap(),
            b"prior snapshot must survive"
        );
        fs::remove_file(collision).unwrap();
    }

    #[test]
    fn directory_sync_failure_before_or_after_rename_preserves_prior_snapshot() {
        let path = test_path();
        let legacy = CanonicalIndex::default().snapshot_json().unwrap();
        for fail_at in [1, 2] {
            fs::write(&path, &legacy).unwrap();
            let (temporary, mut file) = create_temporary_file(|| temporary_path(&path)).unwrap();
            file.write_all(b"replacement").unwrap();
            file.sync_all().unwrap();
            drop(file);
            let mut sync_calls = 0;
            let result = replace_snapshot(&path, &temporary, || {
                sync_calls += 1;
                if sync_calls == fail_at {
                    Err(io::Error::other("injected directory sync failure"))
                } else {
                    Ok(())
                }
            });
            assert!(result.is_err());
            assert_eq!(fs::read(&path).unwrap(), legacy);
            assert!(FileStateStore::new(&path)
                .unwrap()
                .load()
                .unwrap()
                .is_some());
            drop(temporary);
        }
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn directory_sync_failure_on_first_save_removes_uncommitted_snapshot() {
        let path = test_path();
        let (temporary, mut file) = create_temporary_file(|| temporary_path(&path)).unwrap();
        file.write_all(b"replacement").unwrap();
        drop(file);
        let mut sync_calls = 0;
        assert!(replace_snapshot(&path, &temporary, || {
            sync_calls += 1;
            if sync_calls == 2 {
                Err(io::Error::other("injected directory sync failure"))
            } else {
                Ok(())
            }
        })
        .is_err());
        assert!(!path.exists());
    }

    #[test]
    fn bounded_streams_reject_excess_instead_of_silently_truncating() {
        let mut writer = BoundedWriter {
            inner: Vec::new(),
            remaining: 3,
        };
        writer.write_all(b"abc").unwrap();
        assert!(writer.write_all(b"d").is_err());
        assert_eq!(writer.inner, b"abc");
        let mut reader = BoundedReader {
            inner: &b"abcd"[..],
            remaining: 3,
        };
        assert_eq!(reader.read(&mut []).unwrap(), 0);
        let mut bytes = Vec::new();
        assert!(reader.read_to_end(&mut bytes).is_err());
        assert_eq!(bytes, b"abc");
    }

    #[test]
    fn configured_capacity_is_validated_without_mutating_process_environment() {
        assert_eq!(
            decoded_snapshot_limit(None).unwrap(),
            8 * 1024 * 1024 * 1024
        );
        assert_eq!(
            decoded_snapshot_limit(Some("1073741824")).unwrap(),
            MAX_STATE_SNAPSHOT_BYTES
        );
        assert_eq!(
            decoded_snapshot_limit(Some("68719476736")).unwrap(),
            MAX_CONFIGURED_DECODED_SNAPSHOT_BYTES
        );
        for value in [
            "",
            "0",
            "1073741823",
            "68719476737",
            "8GiB",
            "-1",
            "+1073741824",
            " 1073741824",
            "18446744073709551616",
        ] {
            assert!(
                decoded_snapshot_limit(Some(value)).is_err(),
                "accepted {value}"
            );
        }
        assert!(decoded_snapshot_limit(None).unwrap() > 1_051_475_224);
    }

    #[test]
    fn postgres_store_refuses_non_postgres_urls_without_connecting() {
        let error =
            PostgresSnapshotStore::connect("https://example.invalid/state", "prod").unwrap_err();
        assert_eq!(error, "PostgreSQL snapshot store URL is invalid");
        let remote =
            PostgresSnapshotStore::connect("postgresql://remote.example.invalid/state", "prod")
                .unwrap_err();
        assert_eq!(
            remote,
            "PostgreSQL snapshot store must use a local database target"
        );
    }
}
