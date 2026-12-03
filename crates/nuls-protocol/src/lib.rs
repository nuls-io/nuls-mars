//! Consensus-critical protocol-version voting and activation.
//!
//! The module deliberately keeps protocol activation separate from a node's
//! local configuration.  A local release may advertise a newer version, but
//! it becomes active only after the version votes committed in canonical block
//! headers satisfy the active profile's window and confirmation rules.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use nuls_block::BlockExtension;
use nuls_core::serialize::{NulsDecode, NulsEncode, NulsReader};
use nuls_core::NulsHash;
use nuls_module::{Module, ModuleContext, ModuleError, ModuleEvent, ModuleEventBus, ModuleId};
use nuls_storage::{StorageEngine, WriteBatch};
use thiserror::Error;

pub const PROTOCOL_CURRENT_VERSION_CF: &str = "protocol_current_version";
pub const PROTOCOL_UPGRADE_STATE_CF: &str = "protocol_upgrade_state";
pub const PROTOCOL_UPGRADE_HISTORY_CF: &str = "protocol_upgrade_history";
pub const PROTOCOL_VERSION_AT_HEIGHT_CF: &str = "protocol_version_at_height";
pub const PROTOCOL_UNDO_STATE_CF: &str = "protocol_undo_state";

const STATE_ENCODING_VERSION: u8 = 1;
const MAX_WINDOW_VERSION_COUNTS: usize = 256;
const MAX_UPGRADE_HISTORY: usize = 4096;
const MAX_UNDO_STATE_BYTES: usize = 1024 * 1024;

pub type Result<T> = std::result::Result<T, ProtocolError>;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    #[error("protocol version {0} is invalid")]
    InvalidVersion(ProtocolVersion),
    #[error("protocol upgrade parameters are invalid: {0}")]
    InvalidParams(String),
    #[error("protocol profile {0} is not configured")]
    UnknownProfile(ProtocolVersion),
    #[error("duplicate protocol profile {0}")]
    DuplicateProfile(ProtocolVersion),
    #[error("local protocol version {local} has no configured profile")]
    MissingLocalProfile { local: ProtocolVersion },
    #[error("genesis protocol version {genesis} has no configured profile")]
    MissingGenesisProfile { genesis: ProtocolVersion },
    #[error(
        "block {height} advertises unsupported protocol version {version}; local maximum is {local}"
    )]
    UnsupportedBlockVersion {
        height: u64,
        version: ProtocolVersion,
        local: ProtocolVersion,
    },
    #[error("block {height} is missing its protocol profile commitment")]
    MissingProfileCommitment { height: u64 },
    #[error("block {height} profile commitment does not match version {version}")]
    ProfileCommitmentMismatch {
        height: u64,
        version: ProtocolVersion,
    },
    #[error("block {height} protocol parameters do not match the declared profile {version}")]
    ProfileParamsMismatch {
        height: u64,
        version: ProtocolVersion,
    },
    #[error("block {height} votes for invalid protocol transition {from} -> {to}")]
    InvalidVoteTransition {
        height: u64,
        from: ProtocolVersion,
        to: ProtocolVersion,
    },
    #[error("protocol block sequence is not contiguous: expected {expected}, got {actual}")]
    NonContiguousHeight { expected: u64, actual: u64 },
    #[error("protocol state cannot roll back height {height}: no undo snapshot")]
    MissingUndoState { height: u64 },
    #[error("protocol storage failure: {0}")]
    Storage(String),
    #[error("protocol state encoding is malformed: {0}")]
    Encoding(String),
    #[error("protocol state lock poisoned")]
    LockPoisoned,
    #[error("module integration failed: {0}")]
    Module(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProtocolVersion {
    pub major: u16,
    pub minor: u16,
}

impl ProtocolVersion {
    pub const GENESIS: Self = Self { major: 1, minor: 0 };

    pub const fn new(major: u16, minor: u16) -> Self {
        Self { major, minor }
    }

    pub const fn to_u32(self) -> u32 {
        ((self.major as u32) << 16) | self.minor as u32
    }

    pub const fn from_u32(value: u32) -> Self {
        Self {
            major: (value >> 16) as u16,
            minor: value as u16,
        }
    }

    pub const fn is_valid_upgrade_from(self, current: Self) -> bool {
        if self.major == current.major {
            self.minor > current.minor
        } else {
            self.major == current.major.saturating_add(1)
        }
    }
}

impl Ord for ProtocolVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor).cmp(&(other.major, other.minor))
    }
}

impl PartialOrd for ProtocolVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for ProtocolVersion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}.{}", self.major, self.minor)
    }
}

impl FromStr for ProtocolVersion {
    type Err = ProtocolError;

    fn from_str(value: &str) -> Result<Self> {
        let (major, minor) = value.trim().split_once('.').ok_or_else(|| {
            ProtocolError::Encoding("protocol version must use MAJOR.MINOR form".to_owned())
        })?;
        if minor.contains('.') {
            return Err(ProtocolError::Encoding(
                "protocol version must use MAJOR.MINOR form".to_owned(),
            ));
        }
        let major = major.parse::<u16>().map_err(|_| {
            ProtocolError::Encoding("protocol version major is not a u16".to_owned())
        })?;
        let minor = minor.parse::<u16>().map_err(|_| {
            ProtocolError::Encoding("protocol version minor is not a u16".to_owned())
        })?;
        if major == 0 {
            return Err(ProtocolError::InvalidVersion(ProtocolVersion {
                major,
                minor,
            }));
        }
        Ok(ProtocolVersion { major, minor })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsensusProfileKind {
    Pbft,
    Aipow,
    Poc,
}

impl fmt::Display for ConsensusProfileKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pbft => formatter.write_str("pbft"),
            Self::Aipow => formatter.write_str("aipow"),
            Self::Poc => formatter.write_str("poc"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpgradeParams {
    pub interval: u32,
    pub threshold_ratio: u8,
    pub confirmation_count: u16,
}

impl UpgradeParams {
    pub const MAINNET_DEFAULT: Self = Self {
        interval: 100,
        threshold_ratio: 50,
        confirmation_count: 260,
    };

    pub fn validate(self) -> Result<()> {
        if self.interval == 0 {
            return Err(ProtocolError::InvalidParams(
                "interval must be greater than zero".to_owned(),
            ));
        }
        if self.threshold_ratio == 0 || self.threshold_ratio > 100 {
            return Err(ProtocolError::InvalidParams(
                "threshold_ratio must be in 1..=100".to_owned(),
            ));
        }
        if self.confirmation_count == 0 {
            return Err(ProtocolError::InvalidParams(
                "confirmation_count must be greater than zero".to_owned(),
            ));
        }
        Ok(())
    }
}

impl Default for UpgradeParams {
    fn default() -> Self {
        Self::MAINNET_DEFAULT
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolProfile {
    /// Funded rental v3 is a genesis-only application, committed by manifest_hash.
    pub ai_rental_enabled: bool,
    pub version: ProtocolVersion,
    pub consensus: ConsensusProfileKind,
    /// Bitmask of VMs enabled by this profile.  The bit assignments are
    /// intentionally owned by the node/VM registry, not by this module.
    pub vm_mask: u32,
    /// Consensus-selected WASM host ABI. Version 1 is output-only; version 2
    /// adds scoped persistent state and authenticated Token/NFT operations.
    pub wasm_abi_version: u16,
    /// Hash of the canonical consensus and execution manifest.  Nodes must
    /// derive this value from the profile they actually load; a free-form
    /// operator supplied hash is not sufficient.
    pub manifest_hash: NulsHash,
    /// Parameters take effect at the first height for which this version is
    /// active.  Voting for the version is always evaluated with the currently
    /// active profile's parameters.
    pub upgrade_params: UpgradeParams,
    /// Profiles relying on an experimental/non-PQ primitive may be registered
    /// only for explicitly gated testnets.  The protocol module carries this
    /// fact so node admission policy cannot silently promote such a profile.
    pub testnet_only: bool,
}

#[derive(Debug, Clone)]
pub struct ProtocolConfig {
    pub chain_id: u16,
    pub genesis_version: ProtocolVersion,
    pub local_version: ProtocolVersion,
    pub bootstrap_height: u64,
    pub profiles: Vec<ProtocolProfile>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolVote {
    pub version: ProtocolVersion,
    pub upgrade_params: UpgradeParams,
    pub manifest_hash: Option<NulsHash>,
}

impl ProtocolVote {
    pub fn from_extension(extension: &BlockExtension) -> Self {
        Self {
            version: ProtocolVersion::new(extension.main_version, extension.block_version),
            upgrade_params: UpgradeParams {
                interval: extension.upgrade_interval,
                threshold_ratio: extension.upgrade_threshold_ratio,
                confirmation_count: extension.upgrade_confirmation_count,
            },
            manifest_hash: extension.protocol_manifest_hash,
        }
    }

    pub fn write_to_extension(&self, extension: &mut BlockExtension) {
        extension.main_version = self.version.major;
        extension.block_version = self.version.minor;
        extension.upgrade_interval = self.upgrade_params.interval;
        extension.upgrade_threshold_ratio = self.upgrade_params.threshold_ratio;
        extension.upgrade_confirmation_count = self.upgrade_params.confirmation_count;
        extension.protocol_manifest_hash = self.manifest_hash;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowStatistics {
    pub start_height: u64,
    pub index: u64,
    pub total_blocks: u32,
    pub version_counts: BTreeMap<ProtocolVersion, u32>,
}

impl WindowStatistics {
    fn new(start_height: u64, index: u64) -> Self {
        Self {
            start_height,
            index,
            total_blocks: 0,
            version_counts: BTreeMap::new(),
        }
    }

    fn add_vote(&mut self, version: ProtocolVersion) {
        self.total_blocks = self.total_blocks.saturating_add(1);
        let count = self.version_counts.entry(version).or_default();
        *count = count.saturating_add(1);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeCandidate {
    pub version: ProtocolVersion,
    pub consecutive_confirmations: u16,
    pub first_confirmation_window: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeRecord {
    pub from_version: ProtocolVersion,
    pub to_version: ProtocolVersion,
    /// First block height at which the target profile's rules apply.
    pub activation_height: u64,
    pub profile_manifest_hash: NulsHash,
    pub upgrade_params: UpgradeParams,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolUpgrade {
    pub chain_id: u16,
    pub record: UpgradeRecord,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeProgress {
    pub current_version: ProtocolVersion,
    pub candidate: Option<UpgradeCandidate>,
    pub current_window: WindowStatistics,
    pub active_params: UpgradeParams,
}

#[derive(Debug, Clone)]
struct UpgradeState {
    current_version: ProtocolVersion,
    active_params: UpgradeParams,
    processed_height: u64,
    current_window: WindowStatistics,
    candidate: Option<UpgradeCandidate>,
    history: Vec<UpgradeRecord>,
}

impl UpgradeState {
    fn fresh(genesis: &ProtocolProfile, bootstrap_height: u64) -> Self {
        Self {
            current_version: genesis.version,
            active_params: genesis.upgrade_params,
            processed_height: bootstrap_height,
            current_window: WindowStatistics::new(bootstrap_height.saturating_add(1), 0),
            candidate: None,
            history: Vec::new(),
        }
    }

    fn active_version_at(&self, genesis: ProtocolVersion, height: u64) -> ProtocolVersion {
        self.history
            .iter()
            .filter(|record| record.activation_height <= height)
            .map(|record| record.to_version)
            .last()
            .unwrap_or(genesis)
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = vec![STATE_ENCODING_VERSION];
        encode_version(&mut out, self.current_version);
        encode_params(&mut out, self.active_params);
        self.processed_height.encode(&mut out);
        self.current_window.start_height.encode(&mut out);
        self.current_window.index.encode(&mut out);
        self.current_window.total_blocks.encode(&mut out);
        (self.current_window.version_counts.len() as u16).encode(&mut out);
        for (version, count) in &self.current_window.version_counts {
            encode_version(&mut out, *version);
            count.encode(&mut out);
        }
        match &self.candidate {
            Some(candidate) => {
                1u8.encode(&mut out);
                encode_version(&mut out, candidate.version);
                candidate.consecutive_confirmations.encode(&mut out);
                candidate.first_confirmation_window.encode(&mut out);
            }
            None => 0u8.encode(&mut out),
        }
        (self.history.len() as u16).encode(&mut out);
        for record in &self.history {
            encode_record(&mut out, record);
        }
        out
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_UNDO_STATE_BYTES {
            return Err(ProtocolError::Encoding(
                "state snapshot exceeds maximum size".to_owned(),
            ));
        }
        let mut reader = NulsReader::new(bytes);
        let tag = u8::decode(&mut reader).map_err(core_error)?;
        if tag != STATE_ENCODING_VERSION {
            return Err(ProtocolError::Encoding(format!(
                "unsupported state encoding version {tag}"
            )));
        }
        let current_version = decode_version(&mut reader)?;
        let active_params = decode_params(&mut reader)?;
        active_params.validate()?;
        let processed_height = u64::decode(&mut reader).map_err(core_error)?;
        let start_height = u64::decode(&mut reader).map_err(core_error)?;
        let index = u64::decode(&mut reader).map_err(core_error)?;
        let total_blocks = u32::decode(&mut reader).map_err(core_error)?;
        let count_len = u16::decode(&mut reader).map_err(core_error)? as usize;
        if count_len > MAX_WINDOW_VERSION_COUNTS {
            return Err(ProtocolError::Encoding(
                "too many window version counts".to_owned(),
            ));
        }
        let mut version_counts = BTreeMap::new();
        for _ in 0..count_len {
            let version = decode_version(&mut reader)?;
            let count = u32::decode(&mut reader).map_err(core_error)?;
            if version_counts.insert(version, count).is_some() {
                return Err(ProtocolError::Encoding(
                    "duplicate window version count".to_owned(),
                ));
            }
        }
        let candidate = match u8::decode(&mut reader).map_err(core_error)? {
            0 => None,
            1 => Some(UpgradeCandidate {
                version: decode_version(&mut reader)?,
                consecutive_confirmations: u16::decode(&mut reader).map_err(core_error)?,
                first_confirmation_window: u64::decode(&mut reader).map_err(core_error)?,
            }),
            tag => {
                return Err(ProtocolError::Encoding(format!(
                    "invalid candidate tag {tag}"
                )));
            }
        };
        let history_len = u16::decode(&mut reader).map_err(core_error)? as usize;
        if history_len > MAX_UPGRADE_HISTORY {
            return Err(ProtocolError::Encoding(
                "too many upgrade history records".to_owned(),
            ));
        }
        let mut history = Vec::with_capacity(history_len);
        for _ in 0..history_len {
            history.push(decode_record(&mut reader)?);
        }
        if !reader.is_finished() {
            return Err(ProtocolError::Encoding(
                "trailing bytes in state snapshot".to_owned(),
            ));
        }
        if version_counts.values().copied().sum::<u32>() != total_blocks {
            return Err(ProtocolError::Encoding(
                "window vote count total mismatch".to_owned(),
            ));
        }
        Ok(Self {
            current_version,
            active_params,
            processed_height,
            current_window: WindowStatistics {
                start_height,
                index,
                total_blocks,
                version_counts,
            },
            candidate,
            history,
        })
    }
}

#[derive(Clone)]
pub struct ProtocolService {
    inner: Arc<ProtocolServiceInner>,
}

struct ProtocolServiceInner {
    config: ProtocolConfig,
    profiles: BTreeMap<ProtocolVersion, ProtocolProfile>,
    storage: Option<Arc<dyn StorageEngine>>,
    event_bus: Mutex<Option<ModuleEventBus>>,
    state: Mutex<UpgradeState>,
}

impl fmt::Debug for ProtocolService {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProtocolService")
            .field("chain_id", &self.inner.config.chain_id)
            .field("local_version", &self.inner.config.local_version)
            .finish_non_exhaustive()
    }
}

impl ProtocolService {
    pub fn new(config: ProtocolConfig) -> Result<Self> {
        Self::open(config, None)
    }

    pub fn open(config: ProtocolConfig, storage: Option<Arc<dyn StorageEngine>>) -> Result<Self> {
        let mut profiles = BTreeMap::new();
        for profile in &config.profiles {
            profile.upgrade_params.validate()?;
            if profiles.insert(profile.version, profile.clone()).is_some() {
                return Err(ProtocolError::DuplicateProfile(profile.version));
            }
        }
        let genesis =
            profiles
                .get(&config.genesis_version)
                .ok_or(ProtocolError::MissingGenesisProfile {
                    genesis: config.genesis_version,
                })?;
        if !profiles.contains_key(&config.local_version) {
            return Err(ProtocolError::MissingLocalProfile {
                local: config.local_version,
            });
        }
        let state = match &storage {
            Some(storage) => match storage
                .get(PROTOCOL_UPGRADE_STATE_CF, &chain_key(config.chain_id))
                .map_err(storage_error)?
            {
                Some(bytes) => UpgradeState::decode(&bytes)?,
                None => UpgradeState::fresh(genesis, config.bootstrap_height),
            },
            None => UpgradeState::fresh(genesis, config.bootstrap_height),
        };
        if !profiles.contains_key(&state.current_version) {
            return Err(ProtocolError::UnknownProfile(state.current_version));
        }
        Ok(Self {
            inner: Arc::new(ProtocolServiceInner {
                config,
                profiles,
                storage,
                event_bus: Mutex::new(None),
                state: Mutex::new(state),
            }),
        })
    }

    /// Returns whether this chain already has a durable protocol-state
    /// snapshot.  Callers use this before choosing a bootstrap height: a
    /// missing snapshot must be rebuilt from canonical headers rather than
    /// treated as proof that the protocol began at the current tip.
    pub fn has_persisted_state(storage: &dyn StorageEngine, chain_id: u16) -> Result<bool> {
        storage
            .get(PROTOCOL_UPGRADE_STATE_CF, &chain_key(chain_id))
            .map(|state| state.is_some())
            .map_err(storage_error)
    }

    pub fn attach_event_bus(&self, event_bus: ModuleEventBus) -> Result<()> {
        *self
            .inner
            .event_bus
            .lock()
            .map_err(|_| ProtocolError::LockPoisoned)? = Some(event_bus);
        Ok(())
    }

    pub fn chain_id(&self) -> u16 {
        self.inner.config.chain_id
    }

    pub fn local_version(&self) -> ProtocolVersion {
        self.inner.config.local_version
    }

    pub fn local_vote(&self) -> Result<ProtocolVote> {
        let profile = self.profile(self.local_version())?;
        Ok(ProtocolVote {
            version: profile.version,
            upgrade_params: profile.upgrade_params,
            manifest_hash: Some(profile.manifest_hash),
        })
    }

    pub fn write_local_vote(&self, extension: &mut BlockExtension) -> Result<()> {
        self.local_vote()?.write_to_extension(extension);
        Ok(())
    }

    pub fn current_version(&self) -> Result<ProtocolVersion> {
        Ok(self.lock_state()?.current_version)
    }

    pub fn version_at_height(&self, height: u64) -> Result<ProtocolVersion> {
        let state = self.lock_state()?;
        Ok(state.active_version_at(self.inner.config.genesis_version, height))
    }

    pub fn profile_at_height(&self, height: u64) -> Result<ProtocolProfile> {
        self.profile(self.version_at_height(height)?)
    }

    pub fn current_profile(&self) -> Result<ProtocolProfile> {
        self.profile(self.current_version()?)
    }

    pub fn upgrade_progress(&self) -> Result<UpgradeProgress> {
        let state = self.lock_state()?;
        Ok(UpgradeProgress {
            current_version: state.current_version,
            candidate: state.candidate.clone(),
            current_window: state.current_window.clone(),
            active_params: state.active_params,
        })
    }

    pub fn upgrade_history(&self) -> Result<Vec<UpgradeRecord>> {
        Ok(self.lock_state()?.history.clone())
    }

    pub fn last_processed_height(&self) -> Result<u64> {
        Ok(self.lock_state()?.processed_height)
    }

    /// Validates the vote against profiles known to this node.  The currently
    /// active profile still governs consensus until a prior window activates
    /// the candidate at the next height.
    pub fn validate_block_vote(&self, height: u64, vote: &ProtocolVote) -> Result<()> {
        let state = self.lock_state()?;
        self.validate_block_vote_with_state(&state, height, vote)
    }

    pub fn validate_block_extension(&self, height: u64, extension: &BlockExtension) -> Result<()> {
        self.validate_block_vote(height, &ProtocolVote::from_extension(extension))
    }

    pub fn process_confirmed_extension(
        &self,
        height: u64,
        extension: &BlockExtension,
    ) -> Result<Option<ProtocolUpgrade>> {
        self.process_confirmed_vote(height, ProtocolVote::from_extension(extension))
    }

    pub fn process_confirmed_vote(
        &self,
        height: u64,
        vote: ProtocolVote,
    ) -> Result<Option<ProtocolUpgrade>> {
        let mut guard = self
            .inner
            .state
            .lock()
            .map_err(|_| ProtocolError::LockPoisoned)?;
        self.validate_block_vote_with_state(&guard, height, &vote)?;
        let previous = guard.clone();
        let mut next = previous.clone();
        let upgrade = self.apply_confirmed_vote(&mut next, height, vote)?;
        self.persist_transition(&previous, &next, height, upgrade.as_ref())?;
        *guard = next;
        drop(guard);
        if let Some(upgrade) = &upgrade {
            self.publish_upgrade(upgrade.clone())?;
        }
        Ok(upgrade)
    }

    /// Restores the exact state before `height`, including a window boundary
    /// or protocol activation.  The undo snapshot is persisted atomically
    /// with normal protocol state updates, so reorg recovery does not depend
    /// on best-effort in-memory reconstruction.
    pub fn rollback_confirmed_height(&self, height: u64) -> Result<()> {
        let Some(storage) = &self.inner.storage else {
            return Err(ProtocolError::MissingUndoState { height });
        };
        let undo_key = height_key(self.chain_id(), height);
        let before_bytes = storage
            .get(PROTOCOL_UNDO_STATE_CF, &undo_key)
            .map_err(storage_error)?
            .ok_or(ProtocolError::MissingUndoState { height })?;
        let before = UpgradeState::decode(&before_bytes)?;
        let mut guard = self
            .inner
            .state
            .lock()
            .map_err(|_| ProtocolError::LockPoisoned)?;
        if guard.processed_height != height {
            return Err(ProtocolError::NonContiguousHeight {
                expected: guard.processed_height,
                actual: height,
            });
        }
        let current = guard.clone();
        let mut batch = WriteBatch::new();
        batch.put(
            PROTOCOL_UPGRADE_STATE_CF,
            chain_key(self.chain_id()),
            before.encode(),
        );
        batch.put(
            PROTOCOL_CURRENT_VERSION_CF,
            chain_key(self.chain_id()),
            before.current_version.to_u32().to_be_bytes().to_vec(),
        );
        batch.delete(PROTOCOL_UNDO_STATE_CF, undo_key);
        for record in current
            .history
            .iter()
            .filter(|record| !before.history.contains(record))
        {
            let key = height_key(self.chain_id(), record.activation_height);
            batch.delete(PROTOCOL_UPGRADE_HISTORY_CF, key.clone());
            batch.delete(PROTOCOL_VERSION_AT_HEIGHT_CF, key);
        }
        storage.write_batch(batch).map_err(storage_error)?;
        *guard = before;
        Ok(())
    }

    fn lock_state(&self) -> Result<std::sync::MutexGuard<'_, UpgradeState>> {
        self.inner
            .state
            .lock()
            .map_err(|_| ProtocolError::LockPoisoned)
    }

    fn profile(&self, version: ProtocolVersion) -> Result<ProtocolProfile> {
        self.inner
            .profiles
            .get(&version)
            .cloned()
            .ok_or(ProtocolError::UnknownProfile(version))
    }

    fn validate_block_vote_with_state(
        &self,
        state: &UpgradeState,
        height: u64,
        vote: &ProtocolVote,
    ) -> Result<()> {
        let expected = state.processed_height.saturating_add(1);
        if height != expected {
            return Err(ProtocolError::NonContiguousHeight {
                expected,
                actual: height,
            });
        }
        if vote.version > self.local_version() {
            return Err(ProtocolError::UnsupportedBlockVersion {
                height,
                version: vote.version,
                local: self.local_version(),
            });
        }
        let profile = self.profile(vote.version)?;
        if vote.manifest_hash != Some(profile.manifest_hash) {
            return Err(if vote.manifest_hash.is_none() {
                ProtocolError::MissingProfileCommitment { height }
            } else {
                ProtocolError::ProfileCommitmentMismatch {
                    height,
                    version: vote.version,
                }
            });
        }
        if vote.upgrade_params != profile.upgrade_params {
            return Err(ProtocolError::ProfileParamsMismatch {
                height,
                version: vote.version,
            });
        }
        if vote.version < state.current_version
            || (vote.version > state.current_version
                && !vote.version.is_valid_upgrade_from(state.current_version))
        {
            return Err(ProtocolError::InvalidVoteTransition {
                height,
                from: state.current_version,
                to: vote.version,
            });
        }
        Ok(())
    }

    fn apply_confirmed_vote(
        &self,
        state: &mut UpgradeState,
        height: u64,
        vote: ProtocolVote,
    ) -> Result<Option<ProtocolUpgrade>> {
        state.current_window.add_vote(vote.version);
        state.processed_height = height;
        if state.current_window.total_blocks < state.active_params.interval {
            return Ok(None);
        }
        let completed_window = state.current_window.clone();
        let best_candidate = completed_window
            .version_counts
            .iter()
            .filter(|(version, _)| **version > state.current_version)
            .max_by(|left, right| left.1.cmp(right.1).then_with(|| left.0.cmp(right.0)))
            .map(|(version, count)| (*version, *count));

        let mut upgrade = None;
        if let Some((candidate_version, candidate_count)) = best_candidate {
            let ratio = ((u64::from(candidate_count) * 100)
                / u64::from(completed_window.total_blocks.max(1))) as u8;
            if ratio >= state.active_params.threshold_ratio {
                let confirmations = match &mut state.candidate {
                    Some(candidate) if candidate.version == candidate_version => {
                        candidate.consecutive_confirmations =
                            candidate.consecutive_confirmations.saturating_add(1);
                        candidate.consecutive_confirmations
                    }
                    _ => {
                        state.candidate = Some(UpgradeCandidate {
                            version: candidate_version,
                            consecutive_confirmations: 1,
                            first_confirmation_window: completed_window.index,
                        });
                        1
                    }
                };
                if confirmations >= state.active_params.confirmation_count {
                    let profile = self.profile(candidate_version)?;
                    if !candidate_version.is_valid_upgrade_from(state.current_version) {
                        return Err(ProtocolError::InvalidVoteTransition {
                            height,
                            from: state.current_version,
                            to: candidate_version,
                        });
                    }
                    let record = UpgradeRecord {
                        from_version: state.current_version,
                        to_version: candidate_version,
                        activation_height: height.saturating_add(1),
                        profile_manifest_hash: profile.manifest_hash,
                        upgrade_params: profile.upgrade_params,
                    };
                    state.current_version = candidate_version;
                    state.active_params = profile.upgrade_params;
                    state.candidate = None;
                    state.history.push(record.clone());
                    upgrade = Some(ProtocolUpgrade {
                        chain_id: self.chain_id(),
                        record,
                    });
                }
            } else {
                state.candidate = None;
            }
        } else {
            state.candidate = None;
        }
        state.current_window = WindowStatistics::new(
            height.saturating_add(1),
            completed_window.index.saturating_add(1),
        );
        Ok(upgrade)
    }

    fn persist_transition(
        &self,
        previous: &UpgradeState,
        next: &UpgradeState,
        height: u64,
        upgrade: Option<&ProtocolUpgrade>,
    ) -> Result<()> {
        let Some(storage) = &self.inner.storage else {
            return Ok(());
        };
        let mut batch = WriteBatch::new();
        batch.put(
            PROTOCOL_UPGRADE_STATE_CF,
            chain_key(self.chain_id()),
            next.encode(),
        );
        batch.put(
            PROTOCOL_CURRENT_VERSION_CF,
            chain_key(self.chain_id()),
            next.current_version.to_u32().to_be_bytes().to_vec(),
        );
        batch.put(
            PROTOCOL_UNDO_STATE_CF,
            height_key(self.chain_id(), height),
            previous.encode(),
        );
        if let Some(upgrade) = upgrade {
            let key = height_key(self.chain_id(), upgrade.record.activation_height);
            let bytes = encode_record_to_vec(&upgrade.record);
            batch.put(PROTOCOL_UPGRADE_HISTORY_CF, key.clone(), bytes);
            batch.put(
                PROTOCOL_VERSION_AT_HEIGHT_CF,
                key,
                upgrade.record.to_version.to_u32().to_be_bytes().to_vec(),
            );
        }
        storage.write_batch(batch).map_err(storage_error)
    }

    fn publish_upgrade(&self, upgrade: ProtocolUpgrade) -> Result<()> {
        let event_bus = self
            .inner
            .event_bus
            .lock()
            .map_err(|_| ProtocolError::LockPoisoned)?
            .clone();
        if let Some(event_bus) = event_bus {
            event_bus.publish(ModuleEvent::ProtocolUpgrade {
                chain_id: upgrade.chain_id,
                from_version: upgrade.record.from_version.to_u32(),
                to_version: upgrade.record.to_version.to_u32(),
                activation_height: upgrade.record.activation_height,
                manifest_hash: upgrade.record.profile_manifest_hash.into_bytes().to_vec(),
            });
        }
        Ok(())
    }
}

pub struct ProtocolModule {
    service: ProtocolService,
}

impl ProtocolModule {
    pub fn new(service: ProtocolService) -> Self {
        Self { service }
    }
}

impl Module for ProtocolModule {
    fn id(&self) -> ModuleId {
        ModuleId::ProtocolUpdate
    }

    fn name(&self) -> &str {
        "nuls-protocol"
    }

    fn dependencies(&self) -> Vec<ModuleId> {
        vec![ModuleId::Storage]
    }

    fn init(&mut self, ctx: &ModuleContext) -> nuls_module::Result<()> {
        let event_bus =
            ctx.services()
                .get::<ModuleEventBus>()
                .map_err(|error| ModuleError::Lifecycle {
                    module: ModuleId::ProtocolUpdate,
                    phase: "init",
                    message: error.to_string(),
                })?;
        self.service
            .attach_event_bus((*event_bus).clone())
            .map_err(|error| ModuleError::Lifecycle {
                module: ModuleId::ProtocolUpdate,
                phase: "init",
                message: error.to_string(),
            })?;
        ctx.services().register(self.service.clone())
    }

    fn start(&mut self, _ctx: &ModuleContext) -> nuls_module::Result<()> {
        Ok(())
    }

    fn stop(&mut self) -> nuls_module::Result<()> {
        Ok(())
    }
}

fn chain_key(chain_id: u16) -> Vec<u8> {
    chain_id.to_be_bytes().to_vec()
}

fn height_key(chain_id: u16, height: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(10);
    key.extend_from_slice(&chain_id.to_be_bytes());
    key.extend_from_slice(&height.to_be_bytes());
    key
}

fn encode_version(out: &mut Vec<u8>, version: ProtocolVersion) {
    version.major.encode(out);
    version.minor.encode(out);
}

fn decode_version(reader: &mut NulsReader<'_>) -> Result<ProtocolVersion> {
    Ok(ProtocolVersion {
        major: u16::decode(reader).map_err(core_error)?,
        minor: u16::decode(reader).map_err(core_error)?,
    })
}

fn encode_params(out: &mut Vec<u8>, params: UpgradeParams) {
    params.interval.encode(out);
    params.threshold_ratio.encode(out);
    params.confirmation_count.encode(out);
}

fn decode_params(reader: &mut NulsReader<'_>) -> Result<UpgradeParams> {
    Ok(UpgradeParams {
        interval: u32::decode(reader).map_err(core_error)?,
        threshold_ratio: u8::decode(reader).map_err(core_error)?,
        confirmation_count: u16::decode(reader).map_err(core_error)?,
    })
}

fn encode_record(out: &mut Vec<u8>, record: &UpgradeRecord) {
    encode_version(out, record.from_version);
    encode_version(out, record.to_version);
    record.activation_height.encode(out);
    record.profile_manifest_hash.encode(out);
    encode_params(out, record.upgrade_params);
}

fn encode_record_to_vec(record: &UpgradeRecord) -> Vec<u8> {
    let mut out = Vec::new();
    encode_record(&mut out, record);
    out
}

fn decode_record(reader: &mut NulsReader<'_>) -> Result<UpgradeRecord> {
    Ok(UpgradeRecord {
        from_version: decode_version(reader)?,
        to_version: decode_version(reader)?,
        activation_height: u64::decode(reader).map_err(core_error)?,
        profile_manifest_hash: NulsHash::decode(reader).map_err(core_error)?,
        upgrade_params: decode_params(reader)?,
    })
}

fn core_error(error: nuls_core::CoreError) -> ProtocolError {
    ProtocolError::Encoding(error.to_string())
}

fn storage_error(error: nuls_storage::StorageError) -> ProtocolError {
    ProtocolError::Storage(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nuls_storage::MemoryEngine;

    fn hash(label: &[u8]) -> NulsHash {
        NulsHash::digest(label)
    }

    fn profile(
        version: ProtocolVersion,
        consensus: ConsensusProfileKind,
        params: UpgradeParams,
    ) -> ProtocolProfile {
        ProtocolProfile {
            ai_rental_enabled: false,
            version,
            consensus,
            vm_mask: 1,
            wasm_abi_version: 1,
            manifest_hash: hash(version.to_u32().to_be_bytes().as_slice()),
            upgrade_params: params,
            testnet_only: false,
        }
    }

    fn service(params: UpgradeParams) -> ProtocolService {
        ProtocolService::new(ProtocolConfig {
            chain_id: 9,
            genesis_version: ProtocolVersion::GENESIS,
            local_version: ProtocolVersion::new(1, 1),
            bootstrap_height: 0,
            profiles: vec![
                profile(ProtocolVersion::GENESIS, ConsensusProfileKind::Pbft, params),
                profile(
                    ProtocolVersion::new(1, 1),
                    ConsensusProfileKind::Aipow,
                    params,
                ),
            ],
        })
        .unwrap()
    }

    fn vote(service: &ProtocolService, version: ProtocolVersion) -> ProtocolVote {
        let profile = service.profile(version).unwrap();
        ProtocolVote {
            version,
            upgrade_params: profile.upgrade_params,
            manifest_hash: Some(profile.manifest_hash),
        }
    }

    #[test]
    fn activates_only_after_continuous_complete_windows_and_on_next_height() {
        let service = service(UpgradeParams {
            interval: 2,
            threshold_ratio: 50,
            confirmation_count: 2,
        });
        let target = ProtocolVersion::new(1, 1);
        assert!(service
            .process_confirmed_vote(1, vote(&service, target))
            .unwrap()
            .is_none());
        assert!(service
            .process_confirmed_vote(2, vote(&service, target))
            .unwrap()
            .is_none());
        assert!(service
            .process_confirmed_vote(3, vote(&service, target))
            .unwrap()
            .is_none());
        let upgrade = service
            .process_confirmed_vote(4, vote(&service, target))
            .unwrap()
            .unwrap();
        assert_eq!(upgrade.record.activation_height, 5);
        assert_eq!(
            service.version_at_height(4).unwrap(),
            ProtocolVersion::GENESIS
        );
        assert_eq!(service.version_at_height(5).unwrap(), target);
        assert_eq!(
            service.current_profile().unwrap().consensus,
            ConsensusProfileKind::Aipow
        );
    }

    #[test]
    fn a_failed_window_resets_confirmation_count() {
        let service = service(UpgradeParams {
            interval: 2,
            threshold_ratio: 100,
            confirmation_count: 2,
        });
        let target = ProtocolVersion::new(1, 1);
        service
            .process_confirmed_vote(1, vote(&service, target))
            .unwrap();
        service
            .process_confirmed_vote(2, vote(&service, target))
            .unwrap();
        service
            .process_confirmed_vote(3, vote(&service, ProtocolVersion::GENESIS))
            .unwrap();
        service
            .process_confirmed_vote(4, vote(&service, target))
            .unwrap();
        assert!(service.upgrade_progress().unwrap().candidate.is_none());
        service
            .process_confirmed_vote(5, vote(&service, target))
            .unwrap();
        assert!(service
            .process_confirmed_vote(6, vote(&service, target))
            .unwrap()
            .is_none());
        assert!(service
            .process_confirmed_vote(7, vote(&service, target))
            .unwrap()
            .is_none());
        assert!(service
            .process_confirmed_vote(8, vote(&service, target))
            .unwrap()
            .is_some());
    }

    #[test]
    fn persistent_undo_restores_a_window_boundary_exactly() {
        let params = UpgradeParams {
            interval: 2,
            threshold_ratio: 50,
            confirmation_count: 2,
        };
        let engine: Arc<dyn StorageEngine> = Arc::new(MemoryEngine::new());
        let config = ProtocolConfig {
            chain_id: 9,
            genesis_version: ProtocolVersion::GENESIS,
            local_version: ProtocolVersion::new(1, 1),
            bootstrap_height: 0,
            profiles: vec![
                profile(ProtocolVersion::GENESIS, ConsensusProfileKind::Pbft, params),
                profile(
                    ProtocolVersion::new(1, 1),
                    ConsensusProfileKind::Aipow,
                    params,
                ),
            ],
        };
        let service = ProtocolService::open(config.clone(), Some(engine.clone())).unwrap();
        let target = ProtocolVersion::new(1, 1);
        service
            .process_confirmed_vote(1, vote(&service, target))
            .unwrap();
        service
            .process_confirmed_vote(2, vote(&service, target))
            .unwrap();
        assert_eq!(service.upgrade_progress().unwrap().current_window.index, 1);
        service.rollback_confirmed_height(2).unwrap();
        let progress = service.upgrade_progress().unwrap();
        assert_eq!(progress.current_window.index, 0);
        assert_eq!(progress.current_window.total_blocks, 1);
        drop(service);
        let restored = ProtocolService::open(config, Some(engine)).unwrap();
        assert_eq!(restored.last_processed_height().unwrap(), 1);
        assert_eq!(
            restored
                .upgrade_progress()
                .unwrap()
                .current_window
                .total_blocks,
            1
        );
    }
}
