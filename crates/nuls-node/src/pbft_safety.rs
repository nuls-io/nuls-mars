//! Durable local-validator PBFT anti-equivocation reservations.
//!
//! A reservation is published and fsynced before the caller is allowed to
//! invoke the signing engine. The manifest makes deletion or truncation fail
//! closed and can roll forward over exactly one fully published reservation
//! after a crash. An internally consistent rollback of the entire directory
//! cannot be detected without an external monotonic anchor.

use std::collections::HashMap;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use nuls_consensus_pbft::PbftPhase;
use nuls_core::NulsHash;
use thiserror::Error;

const MANIFEST_MAGIC: [u8; 8] = *b"PBSFMN02";
const ENTRY_MAGIC: [u8; 8] = *b"PBSFEN02";
const FORMAT_VERSION: u16 = 2;
const PBFT_VALIDATOR_PUBLIC_KEY_BYTES: usize = 2_592;
const MANIFEST_FILE: &str = "manifest.pbfts";
const LOCK_FILE: &str = ".lock";
const ENTRY_PREFIX: &str = "entry-";
const ENTRY_SUFFIX: &str = ".pbfts";
const MANIFEST_CONTENT_BYTES: usize =
    8 + 2 + 2 + NulsHash::LENGTH + PBFT_VALIDATOR_PUBLIC_KEY_BYTES + 8 + NulsHash::LENGTH;
const MANIFEST_BYTES: usize = MANIFEST_CONTENT_BYTES + NulsHash::LENGTH;
const ENTRY_CONTENT_BYTES: usize = 8
    + 2
    + 8
    + 2
    + NulsHash::LENGTH
    + PBFT_VALIDATOR_PUBLIC_KEY_BYTES
    + 8
    + 2
    + 8
    + 8
    + 1
    + NulsHash::LENGTH
    + NulsHash::LENGTH;
const ENTRY_BYTES: usize = ENTRY_CONTENT_BYTES + NulsHash::LENGTH;
const MAX_ENTRIES: usize = 10_000_000;
const MANIFEST_CHECKSUM_DOMAIN: &[u8] = b"NULS-MARS-PBFT-SAFETY-MANIFEST-CHECKSUM-V2";
const ENTRY_CHECKSUM_DOMAIN: &[u8] = b"NULS-MARS-PBFT-SAFETY-ENTRY-CHECKSUM-V2";
const EMPTY_HEAD_DOMAIN: &[u8] = b"NULS-MARS-PBFT-SAFETY-EMPTY-HEAD-V2";
const ENTRY_COMMITMENT_DOMAIN: &[u8] = b"NULS-MARS-PBFT-SAFETY-ENTRY-COMMITMENT-V2";
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

pub type PbftSafetyResult<T> = Result<T, PbftSafetyError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PbftSafetyContext {
    pub chain_id: u16,
    pub genesis_commitment: NulsHash,
    pub validator_public_key: [u8; PBFT_VALIDATOR_PUBLIC_KEY_BYTES],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PbftSafetyReservation {
    pub validator_set_id: u64,
    pub sender_index: u16,
    pub height: u64,
    pub view: u64,
    pub phase: PbftPhase,
    pub value_hash: NulsHash,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PbftReservationOutcome {
    NewlyReserved,
    AlreadyReserved,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PbftDoubleSignConflict {
    pub existing: PbftSafetyReservation,
    pub requested: PbftSafetyReservation,
}

#[derive(Debug, Error)]
pub enum PbftSafetyError {
    #[error("PBFT safety store I/O failed while {operation}: {message}")]
    Io {
        operation: &'static str,
        message: String,
    },
    #[error("PBFT safety store is invalid: {0}")]
    Invalid(String),
    #[error("PBFT safety store is already locked by another process")]
    AlreadyLocked,
    #[error("PBFT safety store entered an indeterminate state and requires restart/recovery")]
    Poisoned,
    #[error("PBFT safety-store mutex is poisoned")]
    LockPoisoned,
    #[error("PBFT signing failed after durable reservation: {0}")]
    Signing(String),
    #[error(
        "PBFT double-sign conflict at height {height} view {view} phase {phase:?}: existing value {existing:?}, requested {requested:?}",
        height = .0.existing.height,
        view = .0.existing.view,
        phase = .0.existing.phase,
        existing = .0.existing.value_hash,
        requested = .0.requested.value_hash
    )]
    DoubleSign(Box<PbftDoubleSignConflict>),
}

pub trait PbftSafetyStore {
    fn reserve(
        &mut self,
        reservation: PbftSafetyReservation,
    ) -> PbftSafetyResult<PbftReservationOutcome>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Slot {
    height: u64,
    view: u64,
    phase: PbftPhase,
}

impl From<PbftSafetyReservation> for Slot {
    fn from(value: PbftSafetyReservation) -> Self {
        Self {
            height: value.height,
            view: value.view,
            phase: value.phase,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Manifest {
    entry_count: u64,
    head: NulsHash,
}

impl Manifest {
    fn empty(context: PbftSafetyContext) -> Self {
        let mut bytes = Vec::with_capacity(
            EMPTY_HEAD_DOMAIN.len() + 2 + NulsHash::LENGTH + context.validator_public_key.len(),
        );
        bytes.extend_from_slice(EMPTY_HEAD_DOMAIN);
        bytes.extend_from_slice(&context.chain_id.to_le_bytes());
        bytes.extend_from_slice(context.genesis_commitment.as_bytes());
        bytes.extend_from_slice(&context.validator_public_key);
        Self {
            entry_count: 0,
            head: NulsHash::digest(bytes),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Entry {
    sequence: u64,
    previous_head: NulsHash,
    reservation: PbftSafetyReservation,
    commitment: NulsHash,
}

#[derive(Debug)]
pub struct DurablePbftSafetyStore {
    directory: PathBuf,
    context: PbftSafetyContext,
    manifest: Manifest,
    reservations: HashMap<Slot, PbftSafetyReservation>,
    poisoned: bool,
    _lock_file: File,
}

impl DurablePbftSafetyStore {
    pub fn open(directory: impl AsRef<Path>, context: PbftSafetyContext) -> PbftSafetyResult<Self> {
        let directory = directory.as_ref();
        validate_configured_path(directory)?;
        ensure_private_directory(directory)?;
        let lock_file = open_and_lock(directory)?;
        cleanup_orphan_temps(directory)?;

        let manifest_path = directory.join(MANIFEST_FILE);
        let stored_manifest = match fs::symlink_metadata(&manifest_path) {
            Ok(_) => Some(decode_manifest(
                &read_fixed_file(&manifest_path, MANIFEST_BYTES)?,
                context,
            )?),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(io_error("inspecting manifest", error)),
        };

        let mut store = Self {
            directory: directory.to_path_buf(),
            context,
            manifest: stored_manifest.unwrap_or_else(|| Manifest::empty(context)),
            reservations: HashMap::new(),
            poisoned: false,
            _lock_file: lock_file,
        };
        let entries = store.load_entries()?;
        if stored_manifest.is_none() {
            if !entries.is_empty() {
                return Err(PbftSafetyError::Invalid(
                    "manifest is missing while durable reservations exist".to_owned(),
                ));
            }
            store.publish_manifest(store.manifest)?;
        } else {
            store.reconcile_manifest(&entries)?;
        }
        store.reservations.try_reserve(entries.len()).map_err(|_| {
            PbftSafetyError::Invalid(
                "cannot allocate bounded PBFT safety reservation index".to_owned(),
            )
        })?;
        for entry in entries {
            if store
                .reservations
                .insert(entry.reservation.into(), entry.reservation)
                .is_some()
            {
                return Err(PbftSafetyError::Invalid(
                    "journal contains duplicate PBFT safety slots".to_owned(),
                ));
            }
        }
        Ok(store)
    }

    /// A restarted validator cannot safely claim it has no prepared lock if
    /// its durable anti-equivocation journal records an earlier Commit at
    /// this height. A Prepare alone is not a prepared quorum. The node must
    /// durably retain the prepared proof before requesting Commit. Recover it
    /// certificate before signing a ViewChange, or halt the view transition.
    pub fn requires_view_change_lock(&self, height: u64, target_view: u64) -> bool {
        self.reservations.values().any(|reservation| {
            reservation.height == height
                && reservation.view < target_view
                && reservation.phase == PbftPhase::Commit
        })
    }

    fn load_entries(&self) -> PbftSafetyResult<Vec<Entry>> {
        let mut entries = Vec::new();
        for item in fs::read_dir(&self.directory)
            .map_err(|error| io_error("enumerating safety store", error))?
        {
            let item = item.map_err(|error| io_error("reading safety-store entry", error))?;
            let name = item.file_name();
            let name = name.to_str().ok_or_else(|| {
                PbftSafetyError::Invalid("safety store contains a non-UTF-8 file name".to_owned())
            })?;
            if name == MANIFEST_FILE || name == LOCK_FILE {
                let metadata = fs::symlink_metadata(item.path())
                    .map_err(|error| io_error("inspecting safety-store metadata", error))?;
                validate_private_file(&metadata, &item.path())?;
                if name == LOCK_FILE && metadata.len() != 0 {
                    return Err(PbftSafetyError::Invalid(
                        "safety-store lock file must be empty".to_owned(),
                    ));
                }
                continue;
            }
            let sequence = parse_entry_name(name)?;
            if entries.len() >= MAX_ENTRIES {
                return Err(PbftSafetyError::Invalid(format!(
                    "safety store exceeds the {MAX_ENTRIES}-entry bound"
                )));
            }
            entries.try_reserve(1).map_err(|_| {
                PbftSafetyError::Invalid(
                    "cannot allocate bounded PBFT safety journal index".to_owned(),
                )
            })?;
            let bytes = read_fixed_file(&item.path(), ENTRY_BYTES)?;
            entries.push(decode_entry(&bytes, sequence, self.context)?);
        }
        entries.sort_unstable_by_key(|entry| entry.sequence);
        for (index, entry) in entries.iter().enumerate() {
            let expected = u64::try_from(index)
                .ok()
                .and_then(|value| value.checked_add(1))
                .ok_or_else(|| PbftSafetyError::Invalid("journal sequence overflow".to_owned()))?;
            if entry.sequence != expected {
                return Err(PbftSafetyError::Invalid(format!(
                    "journal sequence gap: expected {expected}, found {}",
                    entry.sequence
                )));
            }
        }
        Ok(entries)
    }

    fn manifest_for_entries(&self, entries: &[Entry]) -> PbftSafetyResult<Manifest> {
        let mut manifest = Manifest::empty(self.context);
        let mut slots = HashMap::new();
        slots.try_reserve(entries.len()).map_err(|_| {
            PbftSafetyError::Invalid(
                "cannot allocate bounded PBFT safety slot validation index".to_owned(),
            )
        })?;
        for entry in entries {
            if entry.previous_head != manifest.head {
                return Err(PbftSafetyError::Invalid(format!(
                    "journal commitment chain breaks at sequence {}",
                    entry.sequence
                )));
            }
            if slots
                .insert(Slot::from(entry.reservation), entry.reservation)
                .is_some()
            {
                return Err(PbftSafetyError::Invalid(
                    "journal contains duplicate PBFT safety slots".to_owned(),
                ));
            }
            manifest.entry_count = manifest.entry_count.checked_add(1).ok_or_else(|| {
                PbftSafetyError::Invalid("manifest entry count overflow".to_owned())
            })?;
            manifest.head = entry.commitment;
        }
        Ok(manifest)
    }

    fn reconcile_manifest(&mut self, entries: &[Entry]) -> PbftSafetyResult<()> {
        let actual = self.manifest_for_entries(entries)?;
        if actual == self.manifest {
            return Ok(());
        }
        if actual.entry_count != self.manifest.entry_count.saturating_add(1) {
            return Err(PbftSafetyError::Invalid(format!(
                "manifest commits to {} reservations but {} durable reservations exist",
                self.manifest.entry_count, actual.entry_count
            )));
        }
        let prefix_len = usize::try_from(self.manifest.entry_count).map_err(|_| {
            PbftSafetyError::Invalid("manifest entry count does not fit memory bounds".to_owned())
        })?;
        let prefix = entries.get(..prefix_len).ok_or_else(|| {
            PbftSafetyError::Invalid("manifest prefix exceeds journal length".to_owned())
        })?;
        if self.manifest_for_entries(prefix)? != self.manifest {
            return Err(PbftSafetyError::Invalid(
                "durable reservation does not extend the committed manifest prefix".to_owned(),
            ));
        }

        // The entry is durable before the manifest update. A crash may leave
        // exactly this one-record suffix, which is safe to adopt.
        self.publish_manifest(actual)?;
        self.manifest = actual;
        Ok(())
    }

    fn publish_manifest(&self, manifest: Manifest) -> PbftSafetyResult<()> {
        atomic_publish(
            &self.directory,
            &self.directory.join(MANIFEST_FILE),
            &encode_manifest(self.context, manifest),
        )
    }
}

impl PbftSafetyStore for DurablePbftSafetyStore {
    fn reserve(
        &mut self,
        requested: PbftSafetyReservation,
    ) -> PbftSafetyResult<PbftReservationOutcome> {
        if self.poisoned {
            return Err(PbftSafetyError::Poisoned);
        }
        let slot = Slot::from(requested);
        if let Some(existing) = self.reservations.get(&slot).copied() {
            if existing == requested {
                return Ok(PbftReservationOutcome::AlreadyReserved);
            }
            return Err(PbftSafetyError::DoubleSign(Box::new(
                PbftDoubleSignConflict {
                    existing,
                    requested,
                },
            )));
        }
        if self.manifest.entry_count >= MAX_ENTRIES as u64 {
            return Err(PbftSafetyError::Invalid(format!(
                "safety store reached the {MAX_ENTRIES}-entry runtime bound"
            )));
        }
        self.reservations.try_reserve(1).map_err(|_| {
            PbftSafetyError::Invalid("cannot allocate the next PBFT safety reservation".to_owned())
        })?;
        let sequence =
            self.manifest.entry_count.checked_add(1).ok_or_else(|| {
                PbftSafetyError::Invalid("manifest entry count overflow".to_owned())
            })?;
        let entry_bytes = encode_entry(self.context, sequence, self.manifest.head, requested);
        let commitment = entry_commitment(&entry_bytes);
        let next_manifest = Manifest {
            entry_count: sequence,
            head: commitment,
        };
        let entry_path = entry_path(&self.directory, sequence);

        // Any error after publication begins has uncertain durability. Keep
        // this process fail-closed until restart reconciliation succeeds.
        self.poisoned = true;
        atomic_publish(&self.directory, &entry_path, &entry_bytes)?;
        self.publish_manifest(next_manifest)?;
        self.manifest = next_manifest;
        self.reservations.insert(slot, requested);
        self.poisoned = false;
        Ok(PbftReservationOutcome::NewlyReserved)
    }
}

pub fn validate_configured_path(path: &Path) -> PbftSafetyResult<()> {
    if !path.is_absolute() {
        return Err(PbftSafetyError::Invalid(
            "configured safety_store_path must be absolute".to_owned(),
        ));
    }
    if path
        .components()
        .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
    {
        return Err(PbftSafetyError::Invalid(
            "configured safety_store_path must not contain '.' or '..' components".to_owned(),
        ));
    }
    Ok(())
}

fn ensure_private_directory(path: &Path) -> PbftSafetyResult<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => validate_private_directory(&metadata, path),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let parent = path.parent().ok_or_else(|| {
                PbftSafetyError::Invalid("safety-store path has no parent".to_owned())
            })?;
            let mut builder = DirBuilder::new();
            builder.mode(0o700);
            builder
                .create(path)
                .map_err(|error| io_error("creating safety-store directory", error))?;
            sync_directory(parent)?;
            let metadata = fs::symlink_metadata(path)
                .map_err(|error| io_error("inspecting created safety-store directory", error))?;
            validate_private_directory(&metadata, path)
        }
        Err(error) => Err(io_error("inspecting safety-store directory", error)),
    }
}

fn validate_private_directory(metadata: &fs::Metadata, path: &Path) -> PbftSafetyResult<()> {
    if !metadata.file_type().is_dir()
        || metadata.uid() != effective_uid()
        || metadata.mode() & 0o777 != 0o700
    {
        return Err(PbftSafetyError::Invalid(format!(
            "safety-store directory {} must be an owner-only directory with mode 0700",
            path.display()
        )));
    }
    Ok(())
}

fn validate_private_file(metadata: &fs::Metadata, path: &Path) -> PbftSafetyResult<()> {
    if !metadata.file_type().is_file()
        || metadata.uid() != effective_uid()
        || metadata.mode() & 0o777 != 0o600
    {
        return Err(PbftSafetyError::Invalid(format!(
            "safety-store file {} must be an owner-only regular file with mode 0600",
            path.display()
        )));
    }
    Ok(())
}

fn effective_uid() -> u32 {
    // SAFETY: geteuid has no preconditions and no side effects.
    unsafe { libc::geteuid() }
}

fn open_and_lock(directory: &Path) -> PbftSafetyResult<File> {
    let path = directory.join(LOCK_FILE);
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(&path)
        .map_err(|error| io_error("opening safety-store lock", error))?;
    let metadata = file
        .metadata()
        .map_err(|error| io_error("inspecting safety-store lock", error))?;
    validate_private_file(&metadata, &path)?;
    if metadata.len() != 0 {
        return Err(PbftSafetyError::Invalid(
            "safety-store lock file must be empty".to_owned(),
        ));
    }
    // SAFETY: file is a live descriptor and flock does not outlive this call.
    let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if result != 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::WouldBlock {
            return Err(PbftSafetyError::AlreadyLocked);
        }
        return Err(io_error("locking safety store", error));
    }
    file.sync_all()
        .map_err(|error| io_error("fsyncing safety-store lock", error))?;
    sync_directory(directory)?;
    Ok(file)
}

fn cleanup_orphan_temps(directory: &Path) -> PbftSafetyResult<()> {
    let mut removed = false;
    for item in fs::read_dir(directory)
        .map_err(|error| io_error("enumerating safety-store temporary files", error))?
    {
        let item = item.map_err(|error| io_error("reading safety-store temporary file", error))?;
        let name = item.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !name.starts_with(".tmp-") {
            continue;
        }
        if !is_canonical_temp_name(name) {
            return Err(PbftSafetyError::Invalid(format!(
                "unrecognized safety-store temporary file: {name}"
            )));
        }
        let path = item.path();
        let metadata = fs::symlink_metadata(&path)
            .map_err(|error| io_error("inspecting orphan safety-store temporary file", error))?;
        validate_private_file(&metadata, &path)?;
        fs::remove_file(path)
            .map_err(|error| io_error("removing orphan safety-store temporary file", error))?;
        removed = true;
    }
    if removed {
        sync_directory(directory)?;
    }
    Ok(())
}

fn is_canonical_temp_name(name: &str) -> bool {
    let Some(suffix) = name.strip_prefix(".tmp-") else {
        return false;
    };
    let mut parts = suffix.split('-');
    let (Some(pid), Some(counter), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    let (Ok(pid), Ok(counter)) = (pid.parse::<u32>(), counter.parse::<u64>()) else {
        return false;
    };
    format!(".tmp-{pid}-{counter}") == name
}

fn entry_path(directory: &Path, sequence: u64) -> PathBuf {
    directory.join(format!("{ENTRY_PREFIX}{sequence:020}{ENTRY_SUFFIX}"))
}

fn parse_entry_name(name: &str) -> PbftSafetyResult<u64> {
    let digits = name
        .strip_prefix(ENTRY_PREFIX)
        .and_then(|value| value.strip_suffix(ENTRY_SUFFIX))
        .ok_or_else(|| {
            PbftSafetyError::Invalid(format!("unknown file in safety-store directory: {name}"))
        })?;
    if digits.len() != 20 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(PbftSafetyError::Invalid(format!(
            "invalid safety-store entry name: {name}"
        )));
    }
    let sequence = digits.parse::<u64>().map_err(|_| {
        PbftSafetyError::Invalid(format!(
            "invalid safety-store sequence in file name: {name}"
        ))
    })?;
    if entry_path(Path::new(""), sequence)
        .file_name()
        .and_then(|value| value.to_str())
        != Some(name)
    {
        return Err(PbftSafetyError::Invalid(format!(
            "non-canonical safety-store entry name: {name}"
        )));
    }
    Ok(sequence)
}

fn encode_manifest(context: PbftSafetyContext, manifest: Manifest) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(MANIFEST_BYTES);
    bytes.extend_from_slice(&MANIFEST_MAGIC);
    bytes.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    bytes.extend_from_slice(&context.chain_id.to_le_bytes());
    bytes.extend_from_slice(context.genesis_commitment.as_bytes());
    bytes.extend_from_slice(&context.validator_public_key);
    bytes.extend_from_slice(&manifest.entry_count.to_le_bytes());
    bytes.extend_from_slice(manifest.head.as_bytes());
    append_checksum(&mut bytes, MANIFEST_CHECKSUM_DOMAIN);
    debug_assert_eq!(bytes.len(), MANIFEST_BYTES);
    bytes
}

fn decode_manifest(bytes: &[u8], context: PbftSafetyContext) -> PbftSafetyResult<Manifest> {
    let content = verify_checksum(bytes, MANIFEST_BYTES, MANIFEST_CHECKSUM_DOMAIN, "manifest")?;
    let mut reader = FixedReader::new(content);
    if reader.array::<8>()? != MANIFEST_MAGIC {
        return Err(PbftSafetyError::Invalid(
            "invalid safety-store manifest magic".to_owned(),
        ));
    }
    if reader.u16()? != FORMAT_VERSION {
        return Err(PbftSafetyError::Invalid(
            "unsupported safety-store manifest version".to_owned(),
        ));
    }
    let stored_context = PbftSafetyContext {
        chain_id: reader.u16()?,
        genesis_commitment: NulsHash::from_bytes(reader.array::<{ NulsHash::LENGTH }>()?),
        validator_public_key: reader.array::<PBFT_VALIDATOR_PUBLIC_KEY_BYTES>()?,
    };
    if stored_context != context {
        return Err(PbftSafetyError::Invalid(
            "safety-store chain/genesis/validator identity mismatch".to_owned(),
        ));
    }
    let manifest = Manifest {
        entry_count: reader.u64()?,
        head: NulsHash::from_bytes(reader.array::<{ NulsHash::LENGTH }>()?),
    };
    reader.finish()?;
    if manifest.entry_count > MAX_ENTRIES as u64 {
        return Err(PbftSafetyError::Invalid(format!(
            "manifest exceeds the {MAX_ENTRIES}-entry bound"
        )));
    }
    Ok(manifest)
}

fn encode_entry(
    context: PbftSafetyContext,
    sequence: u64,
    previous_head: NulsHash,
    reservation: PbftSafetyReservation,
) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(ENTRY_BYTES);
    bytes.extend_from_slice(&ENTRY_MAGIC);
    bytes.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    bytes.extend_from_slice(&sequence.to_le_bytes());
    bytes.extend_from_slice(&context.chain_id.to_le_bytes());
    bytes.extend_from_slice(context.genesis_commitment.as_bytes());
    bytes.extend_from_slice(&context.validator_public_key);
    bytes.extend_from_slice(&reservation.validator_set_id.to_le_bytes());
    bytes.extend_from_slice(&reservation.sender_index.to_le_bytes());
    bytes.extend_from_slice(&reservation.height.to_le_bytes());
    bytes.extend_from_slice(&reservation.view.to_le_bytes());
    bytes.push(phase_byte(reservation.phase));
    bytes.extend_from_slice(reservation.value_hash.as_bytes());
    bytes.extend_from_slice(previous_head.as_bytes());
    append_checksum(&mut bytes, ENTRY_CHECKSUM_DOMAIN);
    debug_assert_eq!(bytes.len(), ENTRY_BYTES);
    bytes
}

fn decode_entry(
    bytes: &[u8],
    expected_sequence: u64,
    context: PbftSafetyContext,
) -> PbftSafetyResult<Entry> {
    let content = verify_checksum(bytes, ENTRY_BYTES, ENTRY_CHECKSUM_DOMAIN, "entry")?;
    let mut reader = FixedReader::new(content);
    if reader.array::<8>()? != ENTRY_MAGIC {
        return Err(PbftSafetyError::Invalid(
            "invalid safety-store entry magic".to_owned(),
        ));
    }
    if reader.u16()? != FORMAT_VERSION {
        return Err(PbftSafetyError::Invalid(
            "unsupported safety-store entry version".to_owned(),
        ));
    }
    let sequence = reader.u64()?;
    if sequence != expected_sequence {
        return Err(PbftSafetyError::Invalid(format!(
            "entry sequence {sequence} does not match its file name {expected_sequence}"
        )));
    }
    let stored_context = PbftSafetyContext {
        chain_id: reader.u16()?,
        genesis_commitment: NulsHash::from_bytes(reader.array::<{ NulsHash::LENGTH }>()?),
        validator_public_key: reader.array::<PBFT_VALIDATOR_PUBLIC_KEY_BYTES>()?,
    };
    if stored_context != context {
        return Err(PbftSafetyError::Invalid(
            "safety-store entry chain/genesis/validator identity mismatch".to_owned(),
        ));
    }
    let reservation = PbftSafetyReservation {
        validator_set_id: reader.u64()?,
        sender_index: reader.u16()?,
        height: reader.u64()?,
        view: reader.u64()?,
        phase: phase_from_byte(reader.u8()?)?,
        value_hash: NulsHash::from_bytes(reader.array::<{ NulsHash::LENGTH }>()?),
    };
    let previous_head = NulsHash::from_bytes(reader.array::<{ NulsHash::LENGTH }>()?);
    reader.finish()?;
    Ok(Entry {
        sequence,
        previous_head,
        reservation,
        commitment: entry_commitment(bytes),
    })
}

fn phase_byte(phase: PbftPhase) -> u8 {
    match phase {
        PbftPhase::PrePrepare => 1,
        PbftPhase::Prepare => 2,
        PbftPhase::Commit => 3,
        PbftPhase::ViewChange => 4,
        PbftPhase::NewView => 5,
    }
}

fn phase_from_byte(value: u8) -> PbftSafetyResult<PbftPhase> {
    match value {
        1 => Ok(PbftPhase::PrePrepare),
        2 => Ok(PbftPhase::Prepare),
        3 => Ok(PbftPhase::Commit),
        4 => Ok(PbftPhase::ViewChange),
        5 => Ok(PbftPhase::NewView),
        _ => Err(PbftSafetyError::Invalid(format!(
            "unknown PBFT phase in safety store: {value}"
        ))),
    }
}

fn append_checksum(bytes: &mut Vec<u8>, domain: &[u8]) {
    let mut preimage = Vec::with_capacity(domain.len() + bytes.len());
    preimage.extend_from_slice(domain);
    preimage.extend_from_slice(bytes);
    bytes.extend_from_slice(NulsHash::digest(preimage).as_bytes());
}

fn verify_checksum<'a>(
    bytes: &'a [u8],
    expected: usize,
    domain: &[u8],
    label: &str,
) -> PbftSafetyResult<&'a [u8]> {
    if bytes.len() != expected {
        return Err(PbftSafetyError::Invalid(format!(
            "safety-store {label} has length {}, expected {expected}",
            bytes.len()
        )));
    }
    let content_len = expected - NulsHash::LENGTH;
    let (content, checksum) = bytes.split_at(content_len);
    let mut preimage = Vec::with_capacity(domain.len() + content.len());
    preimage.extend_from_slice(domain);
    preimage.extend_from_slice(content);
    if NulsHash::digest(preimage).as_bytes().as_slice() != checksum {
        return Err(PbftSafetyError::Invalid(format!(
            "safety-store {label} checksum mismatch"
        )));
    }
    Ok(content)
}

fn entry_commitment(bytes: &[u8]) -> NulsHash {
    let mut preimage = Vec::with_capacity(ENTRY_COMMITMENT_DOMAIN.len() + bytes.len());
    preimage.extend_from_slice(ENTRY_COMMITMENT_DOMAIN);
    preimage.extend_from_slice(bytes);
    NulsHash::digest(preimage)
}

fn read_fixed_file(path: &Path, expected: usize) -> PbftSafetyResult<Vec<u8>> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)
        .map_err(|error| io_error("opening safety-store file", error))?;
    let metadata = file
        .metadata()
        .map_err(|error| io_error("inspecting safety-store file", error))?;
    validate_private_file(&metadata, path)?;
    if metadata.len() != expected as u64 {
        return Err(PbftSafetyError::Invalid(format!(
            "safety-store file {} has length {}, expected {expected}",
            path.display(),
            metadata.len()
        )));
    }
    let mut bytes = vec![0; expected];
    file.read_exact(&mut bytes)
        .map_err(|error| io_error("reading safety-store file", error))?;
    let mut trailing = [0; 1];
    if file
        .read(&mut trailing)
        .map_err(|error| io_error("finishing safety-store file read", error))?
        != 0
    {
        return Err(PbftSafetyError::Invalid(
            "safety-store file changed while being read".to_owned(),
        ));
    }
    Ok(bytes)
}

fn atomic_publish(directory: &Path, target: &Path, bytes: &[u8]) -> PbftSafetyResult<()> {
    if bytes.len() > ENTRY_BYTES {
        return Err(PbftSafetyError::Invalid(
            "safety-store publication exceeds the fixed record bound".to_owned(),
        ));
    }
    let temp_path = directory.join(format!(
        ".tmp-{}-{}",
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(&temp_path)
            .map_err(|error| io_error("creating safety-store publication", error))?;
        file.write_all(bytes)
            .map_err(|error| io_error("writing safety-store publication", error))?;
        file.flush()
            .map_err(|error| io_error("flushing safety-store publication", error))?;
        file.sync_all()
            .map_err(|error| io_error("fsyncing safety-store publication", error))?;
        drop(file);
        fs::rename(&temp_path, target)
            .map_err(|error| io_error("atomically publishing safety-store record", error))?;
        sync_directory(directory)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    result
}

fn sync_directory(directory: &Path) -> PbftSafetyResult<()> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(directory)
        .map_err(|error| io_error("opening safety-store directory for fsync", error))?;
    let metadata = file
        .metadata()
        .map_err(|error| io_error("inspecting safety-store fsync directory", error))?;
    if !metadata.file_type().is_dir() {
        return Err(PbftSafetyError::Invalid(format!(
            "safety-store fsync target {} is not a directory",
            directory.display()
        )));
    }
    file.sync_all()
        .map_err(|error| io_error("fsyncing safety-store directory", error))
}

fn io_error(operation: &'static str, error: io::Error) -> PbftSafetyError {
    PbftSafetyError::Io {
        operation,
        message: error.to_string(),
    }
}

struct FixedReader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> FixedReader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn array<const N: usize>(&mut self) -> PbftSafetyResult<[u8; N]> {
        let end = self
            .position
            .checked_add(N)
            .ok_or_else(|| PbftSafetyError::Invalid("safety-store reader overflow".to_owned()))?;
        let value = self
            .bytes
            .get(self.position..end)
            .ok_or_else(|| PbftSafetyError::Invalid("truncated safety-store record".to_owned()))?;
        self.position = end;
        value.try_into().map_err(|_| {
            PbftSafetyError::Invalid("invalid fixed-width safety-store field".to_owned())
        })
    }

    fn u8(&mut self) -> PbftSafetyResult<u8> {
        Ok(self.array::<1>()?[0])
    }

    fn u16(&mut self) -> PbftSafetyResult<u16> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    fn u64(&mut self) -> PbftSafetyResult<u64> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    fn finish(self) -> PbftSafetyResult<()> {
        if self.position == self.bytes.len() {
            Ok(())
        } else {
            Err(PbftSafetyError::Invalid(
                "trailing bytes in safety-store record".to_owned(),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::unix::fs::{symlink, MetadataExt, OpenOptionsExt, PermissionsExt};

    use super::*;

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

    fn private_directory(label: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "nuls-pbft-safety-{label}-{}-{}",
            std::process::id(),
            TEST_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    fn context(seed: u8) -> PbftSafetyContext {
        PbftSafetyContext {
            chain_id: 9,
            genesis_commitment: NulsHash::digest(b"pbft-safety-test-genesis"),
            validator_public_key: [seed; PBFT_VALIDATOR_PUBLIC_KEY_BYTES],
        }
    }

    fn reservation(phase: PbftPhase, value: &[u8]) -> PbftSafetyReservation {
        PbftSafetyReservation {
            validator_set_id: 3,
            sender_index: 1,
            height: 42,
            view: 7,
            phase,
            value_hash: NulsHash::digest(value),
        }
    }

    #[test]
    fn exact_reservation_is_idempotent_across_restart() {
        let directory = private_directory("replay");
        let requested = reservation(PbftPhase::Prepare, b"value");
        {
            let mut store = DurablePbftSafetyStore::open(&directory, context(73)).unwrap();
            assert_eq!(
                store.reserve(requested).unwrap(),
                PbftReservationOutcome::NewlyReserved
            );
            assert_eq!(
                store.reserve(requested).unwrap(),
                PbftReservationOutcome::AlreadyReserved
            );
        }
        let mut restarted = DurablePbftSafetyStore::open(&directory, context(73)).unwrap();
        assert_eq!(
            restarted.reserve(requested).unwrap(),
            PbftReservationOutcome::AlreadyReserved
        );
        drop(restarted);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn conflicting_value_is_rejected_after_restart_for_every_local_phase() {
        let directory = private_directory("all-phases");
        let phases = [
            PbftPhase::PrePrepare,
            PbftPhase::Prepare,
            PbftPhase::Commit,
            PbftPhase::ViewChange,
            PbftPhase::NewView,
        ];
        {
            let mut store = DurablePbftSafetyStore::open(&directory, context(73)).unwrap();
            for phase in phases {
                store.reserve(reservation(phase, b"first-value")).unwrap();
            }
        }
        let mut restarted = DurablePbftSafetyStore::open(&directory, context(73)).unwrap();
        for phase in phases {
            let requested = reservation(phase, b"conflicting-value");
            let error = restarted.reserve(requested).unwrap_err();
            let PbftSafetyError::DoubleSign(conflict) = error else {
                panic!("expected typed double-sign conflict, got {error:?}");
            };
            assert_eq!(conflict.existing.phase, phase);
            assert_eq!(conflict.requested, requested);
            assert_ne!(conflict.existing.value_hash, conflict.requested.value_hash);
        }
        drop(restarted);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn durable_commit_requires_a_recovered_lock_but_prepare_alone_does_not() {
        let directory = private_directory("view-change-lock");
        let mut store = DurablePbftSafetyStore::open(&directory, context(74)).unwrap();
        let prepare = reservation(PbftPhase::Prepare, b"prepared-value");
        store.reserve(prepare).unwrap();
        assert!(!store.requires_view_change_lock(prepare.height, prepare.view + 1));
        store
            .reserve(PbftSafetyReservation {
                phase: PbftPhase::Commit,
                ..prepare
            })
            .unwrap();
        assert!(store.requires_view_change_lock(prepare.height, prepare.view + 1));
        assert!(!store.requires_view_change_lock(prepare.height + 1, prepare.view + 1));
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn context_mismatch_and_corruption_fail_closed() {
        let directory = private_directory("context-corrupt");
        let mut store = DurablePbftSafetyStore::open(&directory, context(73)).unwrap();
        store
            .reserve(reservation(PbftPhase::Commit, b"value"))
            .unwrap();
        drop(store);

        let mut wrong_chain = context(73);
        wrong_chain.chain_id += 1;
        let mut wrong_genesis = context(73);
        wrong_genesis.genesis_commitment = NulsHash::digest(b"wrong-genesis");
        for mismatched in [wrong_chain, wrong_genesis, context(74)] {
            assert!(matches!(
                DurablePbftSafetyStore::open(&directory, mismatched),
                Err(PbftSafetyError::Invalid(message)) if message.contains("identity mismatch")
            ));
        }
        let manifest_path = directory.join(MANIFEST_FILE);
        let mut manifest = fs::read(&manifest_path).unwrap();
        *manifest.last_mut().unwrap() ^= 1;
        fs::write(&manifest_path, manifest).unwrap();
        fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(
            DurablePbftSafetyStore::open(&directory, context(73)),
            Err(PbftSafetyError::Invalid(message)) if message.contains("checksum mismatch")
        ));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn store_is_exclusively_locked_and_owner_only() {
        let directory = private_directory("lock-mode");
        let store = DurablePbftSafetyStore::open(&directory, context(73)).unwrap();
        assert!(matches!(
            DurablePbftSafetyStore::open(&directory, context(73)),
            Err(PbftSafetyError::AlreadyLocked)
        ));
        assert_eq!(
            fs::symlink_metadata(&directory).unwrap().mode() & 0o777,
            0o700
        );
        for name in [LOCK_FILE, MANIFEST_FILE] {
            let metadata = fs::symlink_metadata(directory.join(name)).unwrap();
            assert_eq!(metadata.mode() & 0o777, 0o600);
        }
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn deleting_a_committed_entry_is_detected() {
        let directory = private_directory("deletion");
        let mut store = DurablePbftSafetyStore::open(&directory, context(73)).unwrap();
        store
            .reserve(reservation(PbftPhase::Prepare, b"value"))
            .unwrap();
        drop(store);
        fs::remove_file(entry_path(&directory, 1)).unwrap();
        assert!(matches!(
            DurablePbftSafetyStore::open(&directory, context(73)),
            Err(PbftSafetyError::Invalid(message)) if message.contains("manifest commits")
        ));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn complete_unmanifested_reservation_is_rolled_forward_after_crash() {
        let directory = private_directory("roll-forward");
        let safety_context = context(73);
        drop(DurablePbftSafetyStore::open(&directory, safety_context).unwrap());
        let empty = Manifest::empty(safety_context);
        let requested = reservation(PbftPhase::Prepare, b"crash-reservation");
        let bytes = encode_entry(safety_context, 1, empty.head, requested);
        atomic_publish(&directory, &entry_path(&directory, 1), &bytes).unwrap();

        let mut restarted = DurablePbftSafetyStore::open(&directory, safety_context).unwrap();
        assert_eq!(
            restarted.reserve(requested).unwrap(),
            PbftReservationOutcome::AlreadyReserved
        );
        drop(restarted);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn relative_path_and_non_private_directory_are_rejected() {
        assert!(matches!(
            validate_configured_path(Path::new("relative/pbft-safety")),
            Err(PbftSafetyError::Invalid(message)) if message.contains("absolute")
        ));
        let directory = private_directory("wrong-mode");
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o750)).unwrap();
        assert!(matches!(
            DurablePbftSafetyStore::open(&directory, context(73)),
            Err(PbftSafetyError::Invalid(message)) if message.contains("mode 0700")
        ));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn manifest_symlink_is_not_followed() {
        let directory = private_directory("manifest-symlink");
        drop(DurablePbftSafetyStore::open(&directory, context(73)).unwrap());
        let manifest_path = directory.join(MANIFEST_FILE);
        let valid_manifest = fs::read(&manifest_path).unwrap();
        fs::remove_file(&manifest_path).unwrap();
        let target_path = PathBuf::from(format!("{}-target", directory.display()));
        let mut target = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&target_path)
            .unwrap();
        target.write_all(&valid_manifest).unwrap();
        target.sync_all().unwrap();
        drop(target);
        symlink(&target_path, &manifest_path).unwrap();

        assert!(matches!(
            DurablePbftSafetyStore::open(&directory, context(73)),
            Err(PbftSafetyError::Io {
                operation: "opening safety-store file",
                ..
            })
        ));
        fs::remove_dir_all(directory).unwrap();
        fs::remove_file(target_path).unwrap();
    }
}
