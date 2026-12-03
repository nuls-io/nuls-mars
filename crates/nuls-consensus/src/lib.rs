//! Consensus abstraction layer for NULS-Mars.
//!
//! The production engines live behind this crate's registry boundary. This
//! slice provides the stable consensus selection/configuration surface and
//! lightweight built-in engines for isolated development. A chain selects one
//! consensus kind; these adapters are not automatic fallback mechanisms.

use std::collections::HashMap;
use std::fmt;
use std::str::FromStr;

use nuls_block::{Block, BlockExtension, BlockHeader};
use nuls_core::protocol::tx_type;
use nuls_core::serialize::{write_var_bytes, NulsEncode};
use nuls_core::{Address, Amount, NulsHash};
use nuls_module::{Module, ModuleContext, ModuleError, ModuleId};
use nuls_transaction::Transaction;
use thiserror::Error;

mod poc_policy;
pub use poc_policy::{
    integer_sqrt_u128, mul_div_floor_ratio, mul_div_ratio, PocGenesisAgent, PocGenesisAllocation,
    PocGenesisConfig, PocSlashDestination,
};

pub type Result<T> = std::result::Result<T, ConsensusError>;

pub const DEFAULT_PACKING_INTERVAL_SECS: u32 = 1;
pub const DEFAULT_COINBASE_UNLOCK_HEIGHT: u64 = 1_000;
pub const AIPOW_EPOCH_HEIGHT: u64 = 86_400;
pub const AIPOW_MIN_VIABLE_MINERS: u16 = 5;
pub const AIPOW_SAFE_HALT_MINERS: u16 = 2;
/// Kept in the block extension encoding for this protocol version. It is a
/// fixed reserved value, not an AIPOW economic or consensus input.
pub const AIPOW_RESERVED_SERVICE_MULTIPLIER_PPM: u32 = 1_000_000;
pub const DEFLATION_RATIO_SCALE: u128 = 1_000_000;
/// Binds PBFT application validation and immutable proposal-origin rules to a
/// new chain/profile commitment, without changing transport encoding.
pub const NATIVE_ENERGY_APPLICATION_RULES_MARKER: &[u8] = b"NATIVE-ENERGY-LOCK-SCOPE-V1";
pub const PBFT_APPLICATION_RULES_MARKER: &[u8] =
    b"PBFT-VALIDATED-BODY-IMMUTABLE-ORIGIN-SCOPED-ENERGY-V2";
pub const AIPOW_APPLICATION_RULES_MARKER: &[u8] = b"AIPOW-EXACT-REWARD-ARITHMETIC-SCOPED-ENERGY-V3";
pub const POC_APPLICATION_RULES_MARKER: &[u8] =
    b"POC-CREDIT-STAKE-SLOTS-OBSERVED-ROUNDS-SCOPED-ENERGY-V1";
pub const AIPOW_DEFAULT_SLASH_BURN_RATIO: u8 = 50;
pub const AIPOW_DEFAULT_FRAUDULENT_PROOF_SLASH_RATIO: u8 = 20;
pub const AIPOW_DEFAULT_VRF_ABSENT_SLASH_RATIO: u8 = 5;

pub const AIPOW_CONSENSUS_TX_TYPES: [u16; 5] = [
    tx_type::REGISTER_AI_MINER,
    tx_type::STOP_AI_MINER,
    tx_type::SUBMIT_COMPUTE_PROOF,
    tx_type::EPOCH_TRANSITION,
    tx_type::SLASH_MINER,
];

pub const POC_CONSENSUS_TX_TYPES: [u16; 8] = [
    tx_type::REGISTER_AGENT,
    tx_type::DELEGATE,
    tx_type::CANCEL_DELEGATE,
    tx_type::YELLOW_CARD_PENALTY,
    tx_type::RED_CARD_PENALTY,
    tx_type::STOP_AGENT,
    tx_type::APPEND_AGENT_DEPOSIT,
    tx_type::REDUCE_AGENT_DEPOSIT,
];

pub const PBFT_CONSENSUS_TX_TYPES: [u16; 11] = [
    tx_type::PBFT_SUBMIT_PROPOSAL,
    tx_type::PBFT_CAST_VOTE,
    tx_type::PBFT_EXECUTE_PROPOSAL,
    tx_type::PBFT_NODE_JOIN,
    tx_type::PBFT_NODE_EXIT,
    tx_type::PBFT_NODE_SUSPEND,
    tx_type::PBFT_NODE_RESUME,
    tx_type::PBFT_VIEW_CHANGE,
    tx_type::PBFT_EMERGENCY_STOP,
    tx_type::PBFT_PARAM_CHANGE,
    tx_type::PBFT_CHECKPOINT,
];

pub fn calculate_block_reward_na(
    inflation: &InflationConfig,
    packing_interval_secs: u32,
    height: u64,
) -> Amount {
    let packing_interval_secs = u64::from(packing_interval_secs.max(1));
    let blocks_per_period = (inflation.deflation_time_interval_secs / packing_interval_secs).max(1);
    let period = height.saturating_sub(1) / blocks_per_period;
    let mut period_inflation = inflation.inflation_amount;
    let ratio = u128::from(inflation.deflation_ratio_ppm);
    // The validated no-decay case must remain constant even at extreme
    // heights, rather than performing height-proportional repeated work.
    if ratio != DEFLATION_RATIO_SCALE {
        for _ in 0..period {
            if period_inflation == 0 {
                break;
            }
            // Compute floor(amount * ratio / scale) without first overflowing
            // amount * ratio. With a validated ratio <= scale neither term nor
            // their sum can exceed amount. Saturation is only a defensive
            // bound for callers supplying an invalid, unvalidated ratio.
            let whole = (period_inflation / DEFLATION_RATIO_SCALE).saturating_mul(ratio);
            let remainder =
                (period_inflation % DEFLATION_RATIO_SCALE) * ratio / DEFLATION_RATIO_SCALE;
            period_inflation = whole.saturating_add(remainder);
        }
    }
    period_inflation / u128::from(blocks_per_period)
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ConsensusError {
    #[error("unknown consensus type: {0}")]
    UnknownConsensusType(String),
    #[error("consensus type already registered: {0}")]
    DuplicateConsensusType(ConsensusType),
    #[error("invalid consensus config: {0}")]
    InvalidConfig(String),
    #[error("block header consensus verification failed: {0}")]
    BlockHeaderVerification(String),
    #[error("consensus engine not started")]
    NotStarted,
    #[error("consensus operation is not implemented yet: {0}")]
    NotImplemented(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ConsensusType {
    Poc,
    Aipow,
    Pbft,
    Custom(String),
}

impl ConsensusType {
    pub const fn is_builtin(&self) -> bool {
        matches!(self, Self::Poc | Self::Aipow | Self::Pbft)
    }
}

impl fmt::Display for ConsensusType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Poc => write!(f, "poc"),
            Self::Aipow => write!(f, "aipow"),
            Self::Pbft => write!(f, "pbft"),
            Self::Custom(name) => write!(f, "custom:{name}"),
        }
    }
}

impl FromStr for ConsensusType {
    type Err = ConsensusError;

    fn from_str(value: &str) -> Result<Self> {
        let normalized = value.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "poc" | "proof-of-credit" => Ok(Self::Poc),
            "aipow" | "ai-pow" | "poc-ai" => Ok(Self::Aipow),
            "pbft" => Ok(Self::Pbft),
            other if other.starts_with("custom:") => {
                let name = other.trim_start_matches("custom:");
                if name.is_empty() {
                    Err(ConsensusError::UnknownConsensusType(value.to_owned()))
                } else {
                    Ok(Self::Custom(name.to_owned()))
                }
            }
            _ => Err(ConsensusError::UnknownConsensusType(value.to_owned())),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsensusConfig {
    pub consensus_type: ConsensusType,
    pub packing_interval_secs: u32,
    pub coinbase_unlock_height: u64,
    pub initial_member_count: u16,
    pub local_packing_address: Option<Address>,
    pub inflation: InflationConfig,
    pub poc: Option<PocConsensusConfig>,
    pub aipow: Option<AipowConsensusConfig>,
    pub pbft: Option<PbftConsensusConfig>,
}

impl ConsensusConfig {
    pub fn for_type(consensus_type: ConsensusType) -> Self {
        let mut config = Self {
            consensus_type,
            poc: None,
            aipow: None,
            pbft: None,
            ..Self::default()
        };
        if config.consensus_type == ConsensusType::Poc {
            config.inflation = InflationConfig::default_poc();
        }
        if config.consensus_type == ConsensusType::Pbft {
            config.packing_interval_secs = 2;
        }
        config.ensure_type_specific_defaults();
        config
    }

    pub fn validate(&self) -> Result<()> {
        if self.coinbase_unlock_height == 0 {
            return Err(ConsensusError::InvalidConfig(
                "coinbase_unlock_height must be greater than zero".to_owned(),
            ));
        }
        if self.inflation.deflation_time_interval_secs == 0 {
            return Err(ConsensusError::InvalidConfig(
                "inflation.deflation_time_interval_secs must be greater than zero".to_owned(),
            ));
        }
        if self.inflation.deflation_ratio_ppm > DEFLATION_RATIO_SCALE as u32 {
            return Err(ConsensusError::InvalidConfig(
                "inflation.deflation_ratio_ppm must be in 0..=1000000".to_owned(),
            ));
        }
        if self.packing_interval_secs == 0 {
            return Err(ConsensusError::InvalidConfig(
                "packing_interval_secs must be greater than zero".to_owned(),
            ));
        }

        match self.consensus_type {
            ConsensusType::Aipow => self.aipow_config().validate(),
            ConsensusType::Poc => self.poc_config().validate(),
            ConsensusType::Pbft => {
                if self.packing_interval_secs < 2 {
                    return Err(ConsensusError::InvalidConfig(
                        "PBFT packing_interval_secs must be at least 2".to_owned(),
                    ));
                }
                self.pbft_config().validate()
            }
            ConsensusType::Custom(_) => Ok(()),
        }
    }

    pub fn aipow_config(&self) -> AipowConsensusConfig {
        self.aipow.clone().unwrap_or_default()
    }

    pub fn poc_config(&self) -> PocConsensusConfig {
        self.poc.clone().unwrap_or_default()
    }

    pub fn pbft_config(&self) -> PbftConsensusConfig {
        self.pbft.clone().unwrap_or_default()
    }

    /// Commits every chain-wide consensus input while deliberately excluding
    /// `local_packing_address`, which is an operator-local identity and must
    /// differ between otherwise identical validators.  The result is carried
    /// by the protocol profile commitment in each version-voting header.
    pub fn protocol_manifest_hash(&self) -> NulsHash {
        let mut out = Vec::new();
        out.extend_from_slice(b"NULS-MARS-CONSENSUS-PROFILE-V1");
        if matches!(
            self.consensus_type,
            ConsensusType::Poc | ConsensusType::Aipow | ConsensusType::Pbft
        ) {
            out.extend_from_slice(NATIVE_ENERGY_APPLICATION_RULES_MARKER);
        }
        encode_consensus_type(&mut out, &self.consensus_type);
        self.packing_interval_secs.encode(&mut out);
        self.coinbase_unlock_height.encode(&mut out);
        self.initial_member_count.encode(&mut out);
        self.inflation.inflation_amount.encode(&mut out);
        self.inflation.deflation_ratio_ppm.encode(&mut out);
        self.inflation.deflation_time_interval_secs.encode(&mut out);
        match self.consensus_type {
            ConsensusType::Poc => encode_poc_profile(&mut out, &self.poc_config()),
            ConsensusType::Aipow => encode_aipow_profile(&mut out, &self.aipow_config()),
            ConsensusType::Pbft => encode_pbft_profile(&mut out, &self.pbft_config()),
            ConsensusType::Custom(_) => {}
        }
        NulsHash::digest(out)
    }

    fn ensure_type_specific_defaults(&mut self) {
        match self.consensus_type {
            ConsensusType::Aipow => {
                self.aipow.get_or_insert_with(Default::default);
            }
            ConsensusType::Poc => {
                self.poc.get_or_insert_with(Default::default);
            }
            ConsensusType::Pbft => {
                self.pbft.get_or_insert_with(Default::default);
            }
            ConsensusType::Custom(_) => {}
        }
    }
}

/// The complete consensus-specific parameter set carried by a protocol
/// profile.  Keeping the three engines behind one tagged abstraction makes a
/// hot-update profile self-contained: it no longer silently borrows the
/// active engine's rules when the target type changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsensusParameterSet {
    Poc(PocConsensusConfig),
    Aipow(AipowConsensusConfig),
    Pbft(PbftConsensusConfig),
}

impl ConsensusParameterSet {
    pub fn consensus_type(&self) -> ConsensusType {
        match self {
            Self::Poc(_) => ConsensusType::Poc,
            Self::Aipow(_) => ConsensusType::Aipow,
            Self::Pbft(_) => ConsensusType::Pbft,
        }
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Poc(config) => config.validate(),
            Self::Aipow(config) => config.validate(),
            Self::Pbft(config) => config.validate(),
        }
    }

    pub fn from_config(config: &ConsensusConfig) -> Option<Self> {
        match config.consensus_type {
            ConsensusType::Poc => Some(Self::Poc(config.poc_config())),
            ConsensusType::Aipow => Some(Self::Aipow(config.aipow_config())),
            ConsensusType::Pbft => Some(Self::Pbft(config.pbft_config())),
            ConsensusType::Custom(_) => None,
        }
    }
}

/// Chain-wide values shared by every consensus profile plus its tagged
/// engine-specific parameters.  `local_packing_address` remains operator
/// local and is deliberately excluded by `ConsensusConfig::protocol_manifest_hash`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsensusProfileConfig {
    pub parameters: ConsensusParameterSet,
    pub packing_interval_secs: u32,
    pub coinbase_unlock_height: u64,
    pub initial_member_count: u16,
    pub inflation: InflationConfig,
    pub local_packing_address: Option<Address>,
}

impl ConsensusProfileConfig {
    pub fn into_consensus_config(self) -> ConsensusConfig {
        let consensus_type = self.parameters.consensus_type();
        let mut config = ConsensusConfig::for_type(consensus_type);
        config.packing_interval_secs = self.packing_interval_secs;
        config.coinbase_unlock_height = self.coinbase_unlock_height;
        config.initial_member_count = self.initial_member_count;
        config.inflation = self.inflation;
        config.local_packing_address = self.local_packing_address;
        match self.parameters {
            ConsensusParameterSet::Poc(parameters) => config.poc = Some(parameters),
            ConsensusParameterSet::Aipow(parameters) => config.aipow = Some(parameters),
            ConsensusParameterSet::Pbft(parameters) => config.pbft = Some(parameters),
        }
        config
    }

    pub fn validate(&self) -> Result<()> {
        self.parameters.validate()?;
        self.clone().into_consensus_config().validate()
    }
}

fn encode_consensus_type(out: &mut Vec<u8>, consensus_type: &ConsensusType) {
    match consensus_type {
        ConsensusType::Poc => 1u8.encode(out),
        ConsensusType::Aipow => 2u8.encode(out),
        ConsensusType::Pbft => 3u8.encode(out),
        ConsensusType::Custom(name) => {
            255u8.encode(out);
            write_var_bytes(out, name.as_bytes());
        }
    }
}

fn encode_poc_profile(out: &mut Vec<u8>, config: &PocConsensusConfig) {
    out.extend_from_slice(POC_APPLICATION_RULES_MARKER);
    config.agent_deposit_min.encode(out);
    config.agent_deposit_max.encode(out);
    config.delegation_min.encode(out);
    config.delegation_max.encode(out);
    config.commission_rate_min.encode(out);
    config.commission_rate_max.encode(out);
    config.activation_delegation_min.encode(out);
    config.stop_agent_lock_blocks.encode(out);
    config.reduce_deposit_lock_blocks.encode(out);
    config.cancel_delegation_lock_blocks.encode(out);
    config.max_agents.encode(out);
    config.max_delegations.encode(out);
    config.max_round_members.encode(out);
    config.evidence_window_blocks.encode(out);
    config.red_card_destination.encode_canonical(out);
    config.genesis.encode_canonical(out);
}

fn encode_aipow_profile(out: &mut Vec<u8>, config: &AipowConsensusConfig) {
    out.extend_from_slice(AIPOW_APPLICATION_RULES_MARKER);
    config.miner_deposit_min.encode(out);
    config.epoch_height.encode(out);
    config.min_viable_miners.encode(out);
    config.safe_halt_miners.encode(out);
    u8::from(config.ai_service_required).encode(out);
    u8::from(config.require_canonical_challenge).encode(out);
    u8::from(config.require_work_proof).encode(out);
    config.work_difficulty_bits.encode(out);
    config.work_score_per_proof.encode(out);
    u8::from(config.work_retarget_enabled).encode(out);
    config.work_target_proofs_per_epoch.encode(out);
    config.work_min_difficulty_bits.encode(out);
    config.work_max_difficulty_bits.encode(out);
    config.work_max_difficulty_step.encode(out);
    match config.vrf_mode {
        AipowVrfMode::LegacySignedSeed => 0u8.encode(out),
        AipowVrfMode::Rfc9381Ed25519Ell2 => 1u8.encode(out),
    }
    config.slash_burn_ratio.encode(out);
    config.fraudulent_proof_slash_ratio.encode(out);
    config.vrf_absent_slash_ratio.encode(out);
    config.reward_ratio.block_producer_ratio.encode(out);
    config.reward_ratio.active_miners_ratio.encode(out);
    config.reward_ratio.governance_ratio.encode(out);
    match config.governance_reward_address {
        Some(address) => {
            1u8.encode(out);
            address.encode(out);
        }
        None => 0u8.encode(out),
    }
    (config.genesis_miners.len() as u32).encode(out);
    for miner in &config.genesis_miners {
        miner.miner_address.encode(out);
        miner.packing_address.encode(out);
        miner.reward_address.encode(out);
        miner.deposit.encode(out);
        miner.compute_score.encode(out);
        write_var_bytes(out, miner.gpu_model.as_bytes());
        miner.gpu_count.encode(out);
        miner.vram_gb.encode(out);
        miner.declared_tflops_fp16_x100.encode(out);
        miner.declared_tflops_fp32_x100.encode(out);
        write_var_bytes(out, miner.rpc_endpoint.as_bytes());
        match miner.vrf_public_key {
            Some(key) => {
                1u8.encode(out);
                out.extend_from_slice(&key);
            }
            None => 0u8.encode(out),
        }
    }
    // Keep the selection-specific field ordering. The application-rules marker
    // above explicitly changes this manifest for the corrected arithmetic;
    // older chains require reviewed migration or a new genesis. Selection v2
    // additionally binds its own parent-weighted proposer semantics.
    if config.proposer_selection == AipowProposerSelection::ParentBoundWeightedV2 {
        out.extend_from_slice(b"aipow-proposer-selection-v2");
        1u8.encode(out);
    }
}

fn encode_pbft_profile(out: &mut Vec<u8>, config: &PbftConsensusConfig) {
    out.extend_from_slice(PBFT_APPLICATION_RULES_MARKER);
    match config.economic_mode {
        PbftEconomicMode::NoCoin => 0u8.encode(out),
        PbftEconomicMode::FixedSupply {
            total_supply,
            fee_per_kb,
        } => {
            1u8.encode(out);
            total_supply.encode(out);
            fee_per_kb.encode(out);
        }
    }
    config.view_change_timeout_ms.encode(out);
    config.governance_threshold.encode(out);
    config.emergency_threshold.encode(out);
    (config.genesis_nodes.len() as u32).encode(out);
    for node in &config.genesis_nodes {
        write_var_bytes(out, node.public_key.as_bytes());
        write_var_bytes(out, node.name.as_bytes());
        write_var_bytes(out, node.organization.as_bytes());
    }
}

#[cfg(test)]
fn assert_consensus_create_error(result: Result<ConsensusEngineBox>, expected: ConsensusError) {
    match result {
        Ok(_) => panic!("expected consensus creation error {expected:?}"),
        Err(actual) => {
            assert_eq!(actual, expected);
        }
    }
}

impl Default for ConsensusConfig {
    fn default() -> Self {
        Self {
            consensus_type: ConsensusType::Aipow,
            packing_interval_secs: DEFAULT_PACKING_INTERVAL_SECS,
            coinbase_unlock_height: DEFAULT_COINBASE_UNLOCK_HEIGHT,
            initial_member_count: 0,
            local_packing_address: None,
            inflation: InflationConfig::default_aipow(),
            poc: None,
            aipow: Some(AipowConsensusConfig::default()),
            pbft: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InflationConfig {
    pub inflation_amount: u128,
    pub deflation_ratio_ppm: u32,
    pub deflation_time_interval_secs: u64,
}

impl InflationConfig {
    pub const fn default_aipow() -> Self {
        Self {
            inflation_amount: 410_958_904_100_000_000,
            deflation_ratio_ppm: 990_000,
            deflation_time_interval_secs: 2_592_000,
        }
    }

    pub const fn default_poc() -> Self {
        Self {
            inflation_amount: 410_958_904_100_000_000,
            deflation_ratio_ppm: 996_000,
            deflation_time_interval_secs: 2_592_000,
        }
    }
}

impl Default for InflationConfig {
    fn default() -> Self {
        Self::default_aipow()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AipowConsensusConfig {
    pub miner_deposit_min: u128,
    pub epoch_height: u64,
    pub min_viable_miners: u16,
    pub safe_halt_miners: u16,
    /// Versioned proposer-selection rule. This alters header extensions and
    /// expected proposer signatures, so it is committed by the profile hash.
    pub proposer_selection: AipowProposerSelection,
    /// Requires the optional AI service module to be present in the node
    /// lifecycle. It is never a consensus, mining, or economic input.
    pub ai_service_required: bool,
    /// Require compute-proof challenges to be derived from the candidate
    /// block context rather than accepted from miner-controlled input.
    pub require_canonical_challenge: bool,
    /// Require every submitted compute score to be backed by a
    /// challenge-bound proof-of-work hash. Production node policy requires
    /// this; legacy proof payloads remain decodable for replay only.
    pub require_work_proof: bool,
    /// Required leading zero bits in the AIPOW work hash at genesis. Once
    /// retargeting is enabled, the active value is carried forward by each
    /// `EpochTransition` system transaction.
    pub work_difficulty_bits: u8,
    /// Consensus score credited for one valid work proof. Miners cannot
    /// select this value in their submitted payload.
    pub work_score_per_proof: u64,
    /// Enable the deterministic epoch work-difficulty transition. Production
    /// policy requires this together with `require_work_proof`.
    pub work_retarget_enabled: bool,
    /// Target number of work-score units accepted during one epoch. This is a
    /// chain parameter selected from public benchmarks and the epoch length.
    pub work_target_proofs_per_epoch: u64,
    /// Lower bound for the active retargeted work difficulty.
    pub work_min_difficulty_bits: u8,
    /// Upper bound for the active retargeted work difficulty.
    pub work_max_difficulty_bits: u8,
    /// Maximum number of difficulty bits an epoch transition may change.
    pub work_max_difficulty_step: u8,
    /// VRF construction used to select the independent proof observer. The
    /// legacy signed-seed form is retained only for replay and development;
    /// production node policy must require RFC 9381 Ed25519-ELL2.
    pub vrf_mode: AipowVrfMode,
    pub slash_burn_ratio: u8,
    pub fraudulent_proof_slash_ratio: u8,
    pub vrf_absent_slash_ratio: u8,
    pub reward_ratio: AipowRewardRatioConfig,
    pub governance_reward_address: Option<Address>,
    pub genesis_miners: Vec<AipowGenesisMinerConfig>,
}

/// Deterministic AIPOW proposer-selection revisions.
///
/// The legacy rule exists solely to replay blocks produced before the
/// dynamic-miner upgrade. New profiles must explicitly opt into v2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AipowProposerSelection {
    LegacyRoundRobinV1,
    ParentBoundWeightedV2,
}

impl Default for AipowProposerSelection {
    fn default() -> Self {
        Self::LegacyRoundRobinV1
    }
}

impl std::fmt::Display for AipowProposerSelection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LegacyRoundRobinV1 => f.write_str("legacy-round-robin-v1"),
            Self::ParentBoundWeightedV2 => f.write_str("parent-bound-weighted-v2"),
        }
    }
}

impl std::str::FromStr for AipowProposerSelection {
    type Err = ConsensusError;

    fn from_str(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "legacy-round-robin-v1" | "round-robin-v1" => Ok(Self::LegacyRoundRobinV1),
            "parent-bound-weighted-v2" | "weighted-v2" => {
                Ok(Self::ParentBoundWeightedV2)
            }
            _ => Err(ConsensusError::InvalidConfig(format!(
                "unknown aipow.proposer_selection {value:?}; expected legacy-round-robin-v1 or parent-bound-weighted-v2"
            ))),
        }
    }
}

impl AipowConsensusConfig {
    pub fn validate(&self) -> Result<()> {
        if self.miner_deposit_min == 0 {
            return Err(ConsensusError::InvalidConfig(
                "aipow.miner_deposit_min must be greater than zero".to_owned(),
            ));
        }
        if self.epoch_height == 0 {
            return Err(ConsensusError::InvalidConfig(
                "aipow.epoch_height must be greater than zero".to_owned(),
            ));
        }
        if self.safe_halt_miners == 0 || self.safe_halt_miners > self.min_viable_miners {
            return Err(ConsensusError::InvalidConfig(
                "aipow.safe_halt_miners must be in 1..=min_viable_miners".to_owned(),
            ));
        }
        if self.work_difficulty_bits == 0 || self.work_difficulty_bits > 248 {
            return Err(ConsensusError::InvalidConfig(
                "aipow.work_difficulty_bits must be in 1..=248".to_owned(),
            ));
        }
        if self.work_score_per_proof == 0 {
            return Err(ConsensusError::InvalidConfig(
                "aipow.work_score_per_proof must be greater than zero".to_owned(),
            ));
        }
        if self.work_min_difficulty_bits == 0 || self.work_min_difficulty_bits > 248 {
            return Err(ConsensusError::InvalidConfig(
                "aipow.work_min_difficulty_bits must be in 1..=248".to_owned(),
            ));
        }
        if self.work_max_difficulty_bits < self.work_min_difficulty_bits
            || self.work_max_difficulty_bits > 248
        {
            return Err(ConsensusError::InvalidConfig(
                "aipow.work_max_difficulty_bits must be in work_min_difficulty_bits..=248"
                    .to_owned(),
            ));
        }
        if self.work_difficulty_bits < self.work_min_difficulty_bits
            || self.work_difficulty_bits > self.work_max_difficulty_bits
        {
            return Err(ConsensusError::InvalidConfig(
                "aipow.work_difficulty_bits must be within the configured work difficulty bounds"
                    .to_owned(),
            ));
        }
        if self.work_retarget_enabled {
            if !self.require_work_proof {
                return Err(ConsensusError::InvalidConfig(
                    "aipow.work_retarget_enabled requires require_work_proof=true".to_owned(),
                ));
            }
            if self.work_target_proofs_per_epoch == 0 {
                return Err(ConsensusError::InvalidConfig(
                    "aipow.work_target_proofs_per_epoch must be greater than zero when retargeting is enabled"
                        .to_owned(),
                ));
            }
            if self.work_max_difficulty_step == 0 {
                return Err(ConsensusError::InvalidConfig(
                    "aipow.work_max_difficulty_step must be greater than zero when retargeting is enabled"
                        .to_owned(),
                ));
            }
        }
        if self.slash_burn_ratio > 100 {
            return Err(ConsensusError::InvalidConfig(
                "aipow.slash_burn_ratio must be in 0..=100".to_owned(),
            ));
        }
        if self.fraudulent_proof_slash_ratio > 100 {
            return Err(ConsensusError::InvalidConfig(
                "aipow.fraudulent_proof_slash_ratio must be in 0..=100".to_owned(),
            ));
        }
        if self.vrf_absent_slash_ratio > 100 {
            return Err(ConsensusError::InvalidConfig(
                "aipow.vrf_absent_slash_ratio must be in 0..=100".to_owned(),
            ));
        }
        if self.genesis_miners.len() > u16::MAX as usize {
            return Err(ConsensusError::InvalidConfig(
                "aipow.genesis_miners exceeds u16::MAX".to_owned(),
            ));
        }
        if self
            .genesis_miners
            .iter()
            .filter(|miner| miner.compute_score > 0)
            .count()
            > nuls_core::protocol::MAX_AIPOW_EPOCH_SCORE_ROWS
        {
            return Err(ConsensusError::InvalidConfig(
                "aipow genesis score rows exceed the epoch wire capacity".to_owned(),
            ));
        }
        let mut miner_addresses = HashMap::<Address, ()>::new();
        let mut packing_addresses = HashMap::<Address, ()>::new();
        let mut vrf_public_keys = HashMap::<[u8; 32], ()>::new();
        for miner in &self.genesis_miners {
            miner.validate(self.miner_deposit_min)?;
            if miner_addresses.insert(miner.miner_address, ()).is_some() {
                return Err(ConsensusError::InvalidConfig(
                    "aipow.genesis_miners contains duplicate miner_address".to_owned(),
                ));
            }
            if packing_addresses
                .insert(miner.packing_address, ())
                .is_some()
            {
                return Err(ConsensusError::InvalidConfig(
                    "aipow.genesis_miners contains duplicate packing_address".to_owned(),
                ));
            }
            if self.vrf_mode.requires_registered_public_key() {
                let public_key = miner.vrf_public_key.ok_or_else(|| {
                    ConsensusError::InvalidConfig(
                        "aipow.genesis_miners requires vrf_public_key when vrf_mode=rfc9381-ed25519-ell2"
                            .to_owned(),
                    )
                })?;
                if public_key == [0; 32] {
                    return Err(ConsensusError::InvalidConfig(
                        "aipow.genesis_miners vrf_public_key must not be all zero".to_owned(),
                    ));
                }
                if vrf_public_keys.insert(public_key, ()).is_some() {
                    return Err(ConsensusError::InvalidConfig(
                        "aipow.genesis_miners contains duplicate vrf_public_key".to_owned(),
                    ));
                }
            }
        }
        self.reward_ratio.validate()
    }

    pub fn epoch_for_height(&self, height: u64) -> u64 {
        height / self.epoch_height
    }

    pub fn safety_mode(&self, active_miners: u16) -> ConsensusSafetyMode {
        if active_miners < self.safe_halt_miners {
            ConsensusSafetyMode::SafeHalt
        } else if active_miners < self.min_viable_miners {
            ConsensusSafetyMode::Degraded
        } else {
            ConsensusSafetyMode::Normal
        }
    }
}

impl Default for AipowConsensusConfig {
    fn default() -> Self {
        Self {
            miner_deposit_min: 5_000_000_000_000_000,
            epoch_height: AIPOW_EPOCH_HEIGHT,
            min_viable_miners: AIPOW_MIN_VIABLE_MINERS,
            safe_halt_miners: AIPOW_SAFE_HALT_MINERS,
            proposer_selection: AipowProposerSelection::LegacyRoundRobinV1,
            ai_service_required: true,
            require_canonical_challenge: false,
            require_work_proof: false,
            work_difficulty_bits: 20,
            work_score_per_proof: 1,
            work_retarget_enabled: false,
            work_target_proofs_per_epoch: 10_000,
            work_min_difficulty_bits: 8,
            work_max_difficulty_bits: 248,
            work_max_difficulty_step: 2,
            vrf_mode: AipowVrfMode::LegacySignedSeed,
            slash_burn_ratio: AIPOW_DEFAULT_SLASH_BURN_RATIO,
            fraudulent_proof_slash_ratio: AIPOW_DEFAULT_FRAUDULENT_PROOF_SLASH_RATIO,
            vrf_absent_slash_ratio: AIPOW_DEFAULT_VRF_ABSENT_SLASH_RATIO,
            reward_ratio: AipowRewardRatioConfig::default(),
            governance_reward_address: None,
            genesis_miners: Vec::new(),
        }
    }
}

/// AIPOW observer-selection proof mode.
///
/// `LegacySignedSeed` is a deterministic signature over a chain-derived
/// seed. It is intentionally named legacy because it is not a VRF. The RFC
/// 9381 variant reserves the production protocol identity and requires a
/// registered dedicated public key for every participating miner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AipowVrfMode {
    LegacySignedSeed,
    Rfc9381Ed25519Ell2,
}

impl AipowVrfMode {
    pub const fn requires_registered_public_key(self) -> bool {
        matches!(self, Self::Rfc9381Ed25519Ell2)
    }
}

impl fmt::Display for AipowVrfMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LegacySignedSeed => write!(f, "legacy-signed-seed"),
            Self::Rfc9381Ed25519Ell2 => write!(f, "rfc9381-ed25519-ell2"),
        }
    }
}

impl FromStr for AipowVrfMode {
    type Err = ConsensusError;

    fn from_str(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "legacy-signed-seed" | "legacy" => Ok(Self::LegacySignedSeed),
            "rfc9381-ed25519-ell2" | "rfc9381" => Ok(Self::Rfc9381Ed25519Ell2),
            _ => Err(ConsensusError::InvalidConfig(format!(
                "unknown AIPOW VRF mode: {value}"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AipowGenesisMinerConfig {
    pub miner_address: Address,
    pub packing_address: Address,
    pub reward_address: Address,
    pub deposit: u128,
    pub compute_score: u64,
    pub gpu_model: String,
    pub gpu_count: u8,
    pub vram_gb: u16,
    pub declared_tflops_fp16_x100: u64,
    pub declared_tflops_fp32_x100: u64,
    pub rpc_endpoint: String,
    /// A dedicated 32-byte Ed25519 public key for RFC 9381 ECVRF. This is a
    /// public identity commitment, never a private key or encrypted secret.
    pub vrf_public_key: Option<[u8; 32]>,
}

impl AipowGenesisMinerConfig {
    pub fn validate(&self, miner_deposit_min: u128) -> Result<()> {
        if self.deposit < miner_deposit_min {
            return Err(ConsensusError::InvalidConfig(format!(
                "aipow.genesis_miners deposit {} is below miner_deposit_min {}",
                self.deposit, miner_deposit_min
            )));
        }
        if self.compute_score == 0 {
            return Err(ConsensusError::InvalidConfig(
                "aipow.genesis_miners compute_score must be greater than zero".to_owned(),
            ));
        }
        if self.gpu_count == 0 {
            return Err(ConsensusError::InvalidConfig(
                "aipow.genesis_miners gpu_count must be greater than zero".to_owned(),
            ));
        }
        if self.gpu_model.trim().is_empty() {
            return Err(ConsensusError::InvalidConfig(
                "aipow.genesis_miners gpu_model must not be empty".to_owned(),
            ));
        }
        if self.rpc_endpoint.trim().is_empty() {
            return Err(ConsensusError::InvalidConfig(
                "aipow.genesis_miners rpc_endpoint must not be empty".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AipowRewardRatioConfig {
    pub block_producer_ratio: u8,
    pub active_miners_ratio: u8,
    pub governance_ratio: u8,
}

impl AipowRewardRatioConfig {
    pub fn validate(&self) -> Result<()> {
        let total = self.block_producer_ratio as u16
            + self.active_miners_ratio as u16
            + self.governance_ratio as u16;
        if total != 100 {
            return Err(ConsensusError::InvalidConfig(format!(
                "aipow reward ratios must sum to 100, got {total}"
            )));
        }
        Ok(())
    }
}

impl Default for AipowRewardRatioConfig {
    fn default() -> Self {
        Self {
            block_producer_ratio: 60,
            active_miners_ratio: 30,
            governance_ratio: 10,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PocConsensusConfig {
    pub agent_deposit_min: u128,
    pub agent_deposit_max: u128,
    pub delegation_min: u128,
    pub delegation_max: u128,
    pub commission_rate_min: u8,
    pub commission_rate_max: u8,
    pub activation_delegation_min: u128,
    pub stop_agent_lock_blocks: u64,
    pub reduce_deposit_lock_blocks: u64,
    pub cancel_delegation_lock_blocks: u64,
    pub max_agents: u16,
    pub max_delegations: u32,
    pub max_round_members: u16,
    pub evidence_window_blocks: u64,
    pub red_card_destination: PocSlashDestination,
    pub genesis: PocGenesisConfig,
}

impl PocConsensusConfig {
    pub fn validate(&self) -> Result<()> {
        if self.agent_deposit_min == 0 || self.agent_deposit_min > self.agent_deposit_max {
            return Err(ConsensusError::InvalidConfig(
                "poc.agent_deposit_min must be in 1..=agent_deposit_max".to_owned(),
            ));
        }
        if self.delegation_min == 0 || self.delegation_min > self.delegation_max {
            return Err(ConsensusError::InvalidConfig(
                "poc.delegation_min must be in 1..=delegation_max".to_owned(),
            ));
        }
        if self.commission_rate_min > self.commission_rate_max || self.commission_rate_max > 100 {
            return Err(ConsensusError::InvalidConfig(
                "poc commission rate bounds must be within 0..=100".to_owned(),
            ));
        }
        if self.activation_delegation_min > self.delegation_max
            || self.stop_agent_lock_blocks == 0
            || self.reduce_deposit_lock_blocks == 0
            || self.cancel_delegation_lock_blocks == 0
            || self.max_agents == 0
            || self.max_agents > 1024
            || self.max_delegations == 0
            || self.max_delegations > 65_536
            || self.max_round_members == 0
            || self.max_round_members > 1024
            || self.max_round_members > self.max_agents
        {
            return Err(ConsensusError::InvalidConfig(
                "invalid PoC activation threshold or unlock delays".to_owned(),
            ));
        }
        if self.evidence_window_blocks == 0
            || self.evidence_window_blocks > 4096
            || self.stop_agent_lock_blocks
                < self.evidence_window_blocks + u64::from(self.max_round_members)
            || self.reduce_deposit_lock_blocks
                < self.evidence_window_blocks + u64::from(self.max_round_members)
            || self
                .agent_deposit_max
                .checked_add(self.delegation_max)
                .is_none()
        {
            return Err(ConsensusError::InvalidConfig(
                "PoC evidence window, exit-delay coverage or total stake bound invalid".to_owned(),
            ));
        }
        self.genesis.validate_shape()?;
        Ok(())
    }
}

impl Default for PocConsensusConfig {
    fn default() -> Self {
        Self {
            agent_deposit_min: 20_000_000_000_000_000,
            agent_deposit_max: 200_000_000_000_000_000,
            delegation_min: 2_000_000_000_000_000,
            delegation_max: 500_000_000_000_000_000,
            commission_rate_min: 10,
            commission_rate_max: 80,
            activation_delegation_min: 2_000_000_000_000_000,
            stop_agent_lock_blocks: 259_200,
            reduce_deposit_lock_blocks: 259_200,
            cancel_delegation_lock_blocks: 259_200,
            max_agents: 1024,
            max_delegations: 4096,
            max_round_members: 1024,
            evidence_window_blocks: 4096,
            red_card_destination: PocSlashDestination::Burn,
            genesis: PocGenesisConfig::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PbftConsensusConfig {
    pub economic_mode: PbftEconomicMode,
    pub view_change_timeout_ms: u64,
    pub governance_threshold: u8,
    pub emergency_threshold: u8,
    pub genesis_nodes: Vec<PbftGenesisNode>,
}

impl PbftConsensusConfig {
    pub fn validate(&self) -> Result<()> {
        if self.view_change_timeout_ms == 0 {
            return Err(ConsensusError::InvalidConfig(
                "pbft.view_change_timeout_ms must be greater than zero".to_owned(),
            ));
        }
        if self.governance_threshold < 67 || self.governance_threshold > 100 {
            return Err(ConsensusError::InvalidConfig(
                "pbft.governance_threshold must be in 67..=100".to_owned(),
            ));
        }
        if self.emergency_threshold < self.governance_threshold || self.emergency_threshold > 100 {
            return Err(ConsensusError::InvalidConfig(
                "pbft.emergency_threshold must be in governance_threshold..=100".to_owned(),
            ));
        }
        Ok(())
    }
}

impl Default for PbftConsensusConfig {
    fn default() -> Self {
        Self {
            economic_mode: PbftEconomicMode::NoCoin,
            view_change_timeout_ms: 10_000,
            governance_threshold: 67,
            emergency_threshold: 80,
            genesis_nodes: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PbftEconomicMode {
    NoCoin,
    FixedSupply {
        total_supply: u128,
        fee_per_kb: u128,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PbftGenesisNode {
    pub public_key: String,
    pub name: String,
    pub organization: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsensusSafetyMode {
    Normal,
    Degraded,
    SafeHalt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsensusState {
    Initializing,
    Syncing,
    Running,
    Degraded,
    SafeHalted,
    Stopped,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoundInfo {
    pub index: u64,
    pub start_time: u64,
    pub end_time: u64,
    pub member_count: u16,
    pub packing_index: u16,
    pub consensus_type: ConsensusType,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackingInfo {
    pub packing_address: Address,
    pub pack_start_time: u64,
    pub pack_end_time: u64,
    pub round: RoundInfo,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackerInfo {
    pub packing_address: Address,
    pub pack_start_time: u64,
    pub pack_end_time: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsensusBlockData {
    pub poc_round_commitment: Option<[u8; 32]>,
    pub round_index: u32,
    pub consensus_member_count: u16,
    pub round_start_time: u64,
    pub slot_index_in_round: u16,
    pub aipow_compute_score: u64,
    pub aipow_service_multiplier_ppm: u32,
    pub pbft_commit_vote_count: u16,
    pub pbft_commit_quorum: u16,
    pub pbft_validator_set_id: u64,
}

impl ConsensusBlockData {
    pub fn to_block_extension(self) -> BlockExtension {
        BlockExtension {
            seed: self.poc_round_commitment,
            round_index: self.round_index,
            consensus_member_count: self.consensus_member_count,
            round_start_time: self.round_start_time,
            slot_index_in_round: self.slot_index_in_round,
            aipow_compute_score: self.aipow_compute_score,
            aipow_service_multiplier_ppm: self.aipow_service_multiplier_ppm,
            pbft_commit_vote_count: self.pbft_commit_vote_count,
            pbft_commit_quorum: self.pbft_commit_quorum,
            pbft_validator_set_id: self.pbft_validator_set_id,
            ..BlockExtension::default()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsensusStatus {
    pub consensus_type: ConsensusType,
    pub state: ConsensusState,
    pub current_round: RoundInfo,
    pub active_member_count: u16,
    pub safety_mode: ConsensusSafetyMode,
    pub last_confirmed_height: u64,
    pub last_confirmed_hash: NulsHash,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsensusForkChoiceWeight {
    pub score: u128,
    pub source: ConsensusForkChoiceWeightSource,
}

impl ConsensusForkChoiceWeight {
    pub const fn unit() -> Self {
        Self {
            score: 1,
            source: ConsensusForkChoiceWeightSource::Unit,
        }
    }

    pub fn aipow_compute(compute_score: u64) -> Self {
        Self {
            score: aipow_compute_weight(compute_score),
            source: ConsensusForkChoiceWeightSource::AipowCompute { compute_score },
        }
    }

    pub fn pbft_commit_certificate(
        validator_count: u16,
        commit_vote_count: u16,
        quorum_size: u16,
    ) -> Self {
        Self {
            score: u128::from(commit_vote_count),
            source: ConsensusForkChoiceWeightSource::PbftCommitCertificate {
                validator_count,
                commit_vote_count,
                quorum_size,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsensusForkChoiceWeightSource {
    Unit,
    AipowCompute {
        compute_score: u64,
    },
    PbftCommitCertificate {
        validator_count: u16,
        commit_vote_count: u16,
        quorum_size: u16,
    },
}

pub fn integer_sqrt(value: u128) -> u128 {
    if value < 2 {
        return value;
    }

    let mut x0 = value / 2;
    let mut x1 = (x0 + value / x0) / 2;
    while x1 < x0 {
        x0 = x1;
        x1 = (x0 + value / x0) / 2;
    }
    x0
}

pub fn aipow_compute_weight(compute_score: u64) -> u128 {
    if compute_score == 0 {
        return 0;
    }
    integer_sqrt(u128::from(compute_score))
}

pub fn pbft_fault_tolerance(validator_count: u16) -> u16 {
    validator_count.saturating_sub(1) / 3
}

/// Returns a quorum whose minimum pairwise intersection contains more than
/// the derived Byzantine fault budget for every non-empty validator set.
///
/// Using `n - f` keeps non-`3f + 1` committee sizes safe as well; the former
/// `2f + 1` shortcut is sufficient only when `n` is exactly `3f + 1`.
pub fn pbft_commit_quorum_size(validator_count: u16) -> u16 {
    let validator_count = validator_count.max(1);
    validator_count.saturating_sub(pbft_fault_tolerance(validator_count))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PenaltyReason {
    MissedBlock,
    ConsecutiveFork { fork_count: u8 },
    DoubleSign,
    CreditBelowThreshold,
    YellowCardAccumulated { count: u32 },
    ComputeChallengeFailed { fail_count: u8 },
    FraudulentComputeProof,
    VrfAttestationAbsent { missed_count: u8 },
    ExtendedOffline { duration_secs: u64 },
    ByzantineBehavior { description: String },
}

pub trait ConsensusEngine: Module + Send + Sync {
    fn consensus_type(&self) -> ConsensusType;

    fn coinbase_required(&self) -> bool {
        true
    }

    fn token_economics_enabled(&self) -> bool {
        true
    }

    fn should_pack(
        &self,
        chain_id: u16,
        height: u64,
        timestamp: u64,
    ) -> Result<Option<PackingInfo>>;
    fn build_block_extension(
        &self,
        chain_id: u16,
        height: u64,
        timestamp: u64,
    ) -> Result<ConsensusBlockData>;
    fn build_coinbase(
        &self,
        chain_id: u16,
        height: u64,
        round: &RoundInfo,
        tx_fees: Amount,
    ) -> Result<Option<Transaction>>;
    fn build_system_transactions(
        &self,
        _chain_id: u16,
        _height: u64,
        _round: &RoundInfo,
    ) -> Result<Vec<Transaction>> {
        Ok(Vec::new())
    }
    fn get_system_tx_types(&self, height: u64) -> Vec<u16>;
    fn verify_block_header(&self, chain_id: u16, header: &BlockHeader) -> Result<()>;
    fn fork_choice_weight(
        &self,
        _chain_id: u16,
        _block: &Block,
    ) -> Result<ConsensusForkChoiceWeight> {
        Ok(ConsensusForkChoiceWeight::unit())
    }
    fn receive_block(&mut self, chain_id: u16, block: &Block) -> Result<()>;
    fn rollback_block(&mut self, chain_id: u16, block: &Block) -> Result<()>;
    fn get_current_round(&self) -> Result<RoundInfo>;
    fn get_packer_info(&self) -> Result<Option<PackerInfo>>;
    fn get_consensus_status(&self) -> Result<ConsensusStatus>;
    fn report_yellow_card(
        &mut self,
        chain_id: u16,
        address: &Address,
        height: u64,
        reason: PenaltyReason,
    ) -> Result<Option<Transaction>>;
    fn report_red_card(
        &mut self,
        chain_id: u16,
        address: &Address,
        height: u64,
        reason: PenaltyReason,
    ) -> Result<Option<Transaction>>;
    fn consensus_specific_tx_types(&self) -> Vec<u16>;
}

pub type ConsensusEngineBox = Box<dyn ConsensusEngine>;

type EngineConstructor = Box<dyn Fn(&ConsensusConfig) -> Result<ConsensusEngineBox> + Send + Sync>;

pub struct ConsensusEngineRegistry {
    registry: HashMap<ConsensusType, EngineConstructor>,
    default_consensus_type: ConsensusType,
}

impl ConsensusEngineRegistry {
    pub fn new(default_consensus_type: ConsensusType) -> Self {
        Self {
            registry: HashMap::new(),
            default_consensus_type,
        }
    }

    pub fn with_builtin_engines() -> Self {
        let mut registry = Self::new(ConsensusType::Pbft);
        registry
            .register_builtin_engines()
            .expect("built-in consensus engines register once");
        registry
    }

    pub fn register<F>(&mut self, consensus_type: ConsensusType, constructor: F) -> Result<()>
    where
        F: Fn(&ConsensusConfig) -> Result<Box<dyn ConsensusEngine>> + Send + Sync + 'static,
    {
        if self.registry.contains_key(&consensus_type) {
            return Err(ConsensusError::DuplicateConsensusType(consensus_type));
        }
        self.registry.insert(consensus_type, Box::new(constructor));
        Ok(())
    }

    pub fn replace<F>(&mut self, consensus_type: ConsensusType, constructor: F)
    where
        F: Fn(&ConsensusConfig) -> Result<Box<dyn ConsensusEngine>> + Send + Sync + 'static,
    {
        self.registry.insert(consensus_type, Box::new(constructor));
    }

    pub fn register_builtin_engines(&mut self) -> Result<()> {
        self.register(ConsensusType::Pbft, |config| {
            Ok(Box::new(BuiltInConsensusEngine::new(config.clone())?))
        })?;
        Ok(())
    }

    pub fn create(&self, config: &ConsensusConfig) -> Result<Box<dyn ConsensusEngine>> {
        let constructor = self.registry.get(&config.consensus_type).ok_or_else(|| {
            ConsensusError::UnknownConsensusType(config.consensus_type.to_string())
        })?;
        constructor(config)
    }

    pub fn create_default(&self) -> Result<Box<dyn ConsensusEngine>> {
        self.create(&ConsensusConfig::for_type(
            self.default_consensus_type.clone(),
        ))
    }

    pub fn is_registered(&self, consensus_type: &ConsensusType) -> bool {
        self.registry.contains_key(consensus_type)
    }

    pub fn registered_types(&self) -> Vec<ConsensusType> {
        let mut types = self.registry.keys().cloned().collect::<Vec<_>>();
        types.sort();
        types
    }

    pub fn default_consensus_type(&self) -> &ConsensusType {
        &self.default_consensus_type
    }
}

impl Default for ConsensusEngineRegistry {
    fn default() -> Self {
        Self::with_builtin_engines()
    }
}

#[derive(Debug, Clone)]
pub struct BuiltInConsensusEngine {
    config: ConsensusConfig,
    state: ConsensusState,
    last_confirmed_height: u64,
    last_confirmed_hash: NulsHash,
}

impl BuiltInConsensusEngine {
    pub fn new(mut config: ConsensusConfig) -> Result<Self> {
        config.ensure_type_specific_defaults();
        config.validate()?;
        if config.consensus_type != ConsensusType::Pbft {
            return Err(ConsensusError::InvalidConfig(
                "this release supports only PBFT consensus".to_owned(),
            ));
        }
        Ok(Self {
            config,
            state: ConsensusState::Initializing,
            last_confirmed_height: 0,
            last_confirmed_hash: NulsHash::default(),
        })
    }

    pub fn safety_mode(&self) -> ConsensusSafetyMode {
        match self.config.consensus_type {
            ConsensusType::Aipow => self
                .config
                .aipow_config()
                .safety_mode(self.config.initial_member_count),
            ConsensusType::Poc => {
                if self.config.initial_member_count == 0 {
                    ConsensusSafetyMode::Degraded
                } else {
                    ConsensusSafetyMode::Normal
                }
            }
            ConsensusType::Pbft => {
                if self.config.initial_member_count < 4 {
                    ConsensusSafetyMode::Degraded
                } else {
                    ConsensusSafetyMode::Normal
                }
            }
            ConsensusType::Custom(_) => ConsensusSafetyMode::Normal,
        }
    }

    pub fn epoch_for_height(&self, height: u64) -> u64 {
        match self.config.consensus_type {
            ConsensusType::Aipow => self.config.aipow_config().epoch_for_height(height),
            _ => self.round_index_for_height(height),
        }
    }

    pub fn restore_confirmed_tip(&mut self, height: u64, hash: NulsHash) -> Result<()> {
        if height == 0 && hash != NulsHash::default() {
            return Err(ConsensusError::BlockHeaderVerification(
                "genesis confirmed tip must use the default hash".to_owned(),
            ));
        }
        self.last_confirmed_height = height;
        self.last_confirmed_hash = hash;
        Ok(())
    }

    fn round_index_for_height(&self, height: u64) -> u64 {
        let members = self.config.initial_member_count.max(1) as u64;
        match self.config.consensus_type {
            ConsensusType::Aipow => self.config.aipow_config().epoch_for_height(height),
            ConsensusType::Poc | ConsensusType::Pbft | ConsensusType::Custom(_) => height / members,
        }
    }

    fn round_for(&self, height: u64, timestamp: u64) -> RoundInfo {
        let packing_interval = self.config.packing_interval_secs as u64;
        let round_start = timestamp.saturating_sub(timestamp % packing_interval);
        let members = self.config.initial_member_count;
        let packing_index = if members == 0 {
            0
        } else {
            (height % members as u64) as u16
        };
        RoundInfo {
            index: self.round_index_for_height(height),
            start_time: round_start,
            end_time: round_start + packing_interval,
            member_count: members,
            packing_index,
            consensus_type: self.config.consensus_type.clone(),
        }
    }

    fn state_for_safety_mode(&self) -> ConsensusState {
        match self.safety_mode() {
            ConsensusSafetyMode::Normal => ConsensusState::Running,
            ConsensusSafetyMode::Degraded => ConsensusState::Degraded,
            ConsensusSafetyMode::SafeHalt => ConsensusState::SafeHalted,
        }
    }

    fn aipow_bootstrap_compute_score(&self) -> u64 {
        let members = u64::from(self.config.initial_member_count);
        members.saturating_mul(members)
    }

    fn pbft_validator_count(&self) -> u16 {
        self.config.initial_member_count.max(1)
    }

    fn pbft_commit_quorum(&self) -> u16 {
        pbft_commit_quorum_size(self.pbft_validator_count())
    }
}

impl Module for BuiltInConsensusEngine {
    fn id(&self) -> ModuleId {
        ModuleId::Consensus
    }

    fn name(&self) -> &str {
        match self.config.consensus_type {
            ConsensusType::Aipow => "consensus-aipow",
            ConsensusType::Poc => "consensus-poc",
            ConsensusType::Pbft => "consensus-pbft",
            ConsensusType::Custom(_) => "consensus-custom",
        }
    }

    fn dependencies(&self) -> Vec<ModuleId> {
        vec![
            ModuleId::Storage,
            ModuleId::Ledger,
            ModuleId::Transaction,
            ModuleId::Block,
            ModuleId::Network,
        ]
    }

    fn init(&mut self, _ctx: &ModuleContext) -> nuls_module::Result<()> {
        self.config
            .validate()
            .map_err(|err| ModuleError::Lifecycle {
                module: ModuleId::Consensus,
                phase: "init",
                message: err.to_string(),
            })?;
        self.state = ConsensusState::Syncing;
        Ok(())
    }

    fn start(&mut self, _ctx: &ModuleContext) -> nuls_module::Result<()> {
        self.state = self.state_for_safety_mode();
        Ok(())
    }

    fn stop(&mut self) -> nuls_module::Result<()> {
        self.state = ConsensusState::Stopped;
        Ok(())
    }
}

impl ConsensusEngine for BuiltInConsensusEngine {
    fn consensus_type(&self) -> ConsensusType {
        self.config.consensus_type.clone()
    }

    fn coinbase_required(&self) -> bool {
        !matches!(
            self.config.pbft_config().economic_mode,
            PbftEconomicMode::NoCoin
        ) || self.config.consensus_type != ConsensusType::Pbft
    }

    fn token_economics_enabled(&self) -> bool {
        self.config.consensus_type != ConsensusType::Pbft
            || !matches!(
                self.config.pbft_config().economic_mode,
                PbftEconomicMode::NoCoin
            )
    }

    fn should_pack(
        &self,
        _chain_id: u16,
        height: u64,
        timestamp: u64,
    ) -> Result<Option<PackingInfo>> {
        if matches!(
            self.state,
            ConsensusState::Stopped | ConsensusState::SafeHalted
        ) {
            return Ok(None);
        }
        let Some(packing_address) = self.config.local_packing_address else {
            return Ok(None);
        };
        let round = self.round_for(height, timestamp);
        Ok(Some(PackingInfo {
            packing_address,
            pack_start_time: round.start_time,
            pack_end_time: round.end_time,
            round,
        }))
    }

    fn build_block_extension(
        &self,
        _chain_id: u16,
        height: u64,
        timestamp: u64,
    ) -> Result<ConsensusBlockData> {
        let round = self.round_for(height, timestamp);
        let (aipow_compute_score, aipow_service_multiplier_ppm) =
            if self.config.consensus_type == ConsensusType::Aipow {
                (
                    self.aipow_bootstrap_compute_score(),
                    AIPOW_RESERVED_SERVICE_MULTIPLIER_PPM,
                )
            } else {
                (0, 0)
            };
        let (pbft_commit_vote_count, pbft_commit_quorum, pbft_validator_set_id) =
            if self.config.consensus_type == ConsensusType::Pbft {
                let quorum = self.pbft_commit_quorum();
                (quorum, quorum, round.index)
            } else {
                (0, 0, 0)
            };
        Ok(ConsensusBlockData {
            poc_round_commitment: None,
            round_index: round.index as u32,
            consensus_member_count: round.member_count,
            round_start_time: round.start_time,
            slot_index_in_round: round.packing_index,
            aipow_compute_score,
            aipow_service_multiplier_ppm,
            pbft_commit_vote_count,
            pbft_commit_quorum,
            pbft_validator_set_id,
        })
    }

    fn build_coinbase(
        &self,
        _chain_id: u16,
        _height: u64,
        _round: &RoundInfo,
        _tx_fees: Amount,
    ) -> Result<Option<Transaction>> {
        Ok(None)
    }

    fn get_system_tx_types(&self, _height: u64) -> Vec<u16> {
        if self.config.consensus_type == ConsensusType::Aipow
            && self.safety_mode() == ConsensusSafetyMode::SafeHalt
        {
            return vec![tx_type::REGISTER_AI_MINER];
        }
        self.consensus_specific_tx_types()
    }

    fn verify_block_header(&self, chain_id: u16, header: &BlockHeader) -> Result<()> {
        let expected = self
            .build_block_extension(chain_id, header.height, header.time)?
            .to_block_extension();
        let actual = &header.extension;
        if actual.round_index != expected.round_index
            || actual.consensus_member_count != expected.consensus_member_count
            || actual.round_start_time != expected.round_start_time
            || actual.slot_index_in_round != expected.slot_index_in_round
            || actual.aipow_compute_score != expected.aipow_compute_score
            || actual.aipow_service_multiplier_ppm != expected.aipow_service_multiplier_ppm
            || actual.pbft_commit_vote_count != expected.pbft_commit_vote_count
            || actual.pbft_commit_quorum != expected.pbft_commit_quorum
            || actual.pbft_validator_set_id != expected.pbft_validator_set_id
        {
            return Err(ConsensusError::BlockHeaderVerification(format!(
                "expected round={} members={} start={} slot={} aipow_score={} aipow_multiplier={} pbft_votes={} pbft_quorum={} pbft_set={}, got round={} members={} start={} slot={} aipow_score={} aipow_multiplier={} pbft_votes={} pbft_quorum={} pbft_set={}",
                expected.round_index,
                expected.consensus_member_count,
                expected.round_start_time,
                expected.slot_index_in_round,
                expected.aipow_compute_score,
                expected.aipow_service_multiplier_ppm,
                expected.pbft_commit_vote_count,
                expected.pbft_commit_quorum,
                expected.pbft_validator_set_id,
                actual.round_index,
                actual.consensus_member_count,
                actual.round_start_time,
                actual.slot_index_in_round,
                actual.aipow_compute_score,
                actual.aipow_service_multiplier_ppm,
                actual.pbft_commit_vote_count,
                actual.pbft_commit_quorum,
                actual.pbft_validator_set_id
            )));
        }
        Ok(())
    }

    fn fork_choice_weight(
        &self,
        _chain_id: u16,
        block: &Block,
    ) -> Result<ConsensusForkChoiceWeight> {
        match self.config.consensus_type {
            ConsensusType::Aipow => Ok(ConsensusForkChoiceWeight::aipow_compute(
                block.header.extension.aipow_compute_score,
            )),
            ConsensusType::Pbft => {
                let validator_count = block.header.extension.consensus_member_count.max(1);
                let expected_quorum = pbft_commit_quorum_size(validator_count);
                let actual_quorum = block.header.extension.pbft_commit_quorum;
                let vote_count = block.header.extension.pbft_commit_vote_count;
                if actual_quorum != expected_quorum || vote_count < expected_quorum {
                    return Err(ConsensusError::BlockHeaderVerification(format!(
                        "PBFT commit certificate quorum not met: votes={vote_count} quorum={actual_quorum} expected_quorum={expected_quorum}"
                    )));
                }
                Ok(ConsensusForkChoiceWeight::pbft_commit_certificate(
                    validator_count,
                    vote_count,
                    actual_quorum,
                ))
            }
            ConsensusType::Poc | ConsensusType::Custom(_) => Ok(ConsensusForkChoiceWeight::unit()),
        }
    }

    fn receive_block(&mut self, chain_id: u16, block: &Block) -> Result<()> {
        self.verify_block_header(chain_id, &block.header)?;
        block.validate_merkle_root().map_err(|error| {
            ConsensusError::BlockHeaderVerification(format!("invalid block body: {error}"))
        })?;
        for transaction in &block.transactions {
            if transaction.chain_id.get() != chain_id {
                return Err(ConsensusError::BlockHeaderVerification(
                    "transaction belongs to another chain".to_owned(),
                ));
            }
            // These lightweight adapters produce no coinbase and implement no
            // miner registry/system transitions. In particular, the PoC
            // wrapper must not authorize issuance or AIPOW stake/slash effects
            // merely because the shared ledger can decode those transactions.
            if transaction.is_coinbase()
                || transaction.is_aipow_consensus()
                || transaction.is_poc_consensus()
            {
                return Err(ConsensusError::BlockHeaderVerification(
                    "built-in adapter does not authorize coinbase or AIPOW state transitions; use the chain's complete consensus engine"
                        .to_owned(),
                ));
            }
        }
        self.last_confirmed_height = block.header.height;
        self.last_confirmed_hash = block.hash();
        Ok(())
    }

    fn rollback_block(&mut self, _chain_id: u16, block: &Block) -> Result<()> {
        if self.last_confirmed_height == block.header.height {
            self.last_confirmed_height = block.header.height.saturating_sub(1);
            self.last_confirmed_hash = block.header.parent_hash;
        }
        Ok(())
    }

    fn get_current_round(&self) -> Result<RoundInfo> {
        Ok(self.round_for(self.last_confirmed_height, 0))
    }

    fn get_packer_info(&self) -> Result<Option<PackerInfo>> {
        let Some(packing_address) = self.config.local_packing_address else {
            return Ok(None);
        };
        let round = self.get_current_round()?;
        Ok(Some(PackerInfo {
            packing_address,
            pack_start_time: round.start_time,
            pack_end_time: round.end_time,
        }))
    }

    fn get_consensus_status(&self) -> Result<ConsensusStatus> {
        Ok(ConsensusStatus {
            consensus_type: self.config.consensus_type.clone(),
            state: self.state,
            current_round: self.get_current_round()?,
            active_member_count: self.config.initial_member_count,
            safety_mode: self.safety_mode(),
            last_confirmed_height: self.last_confirmed_height,
            last_confirmed_hash: self.last_confirmed_hash,
        })
    }

    fn report_yellow_card(
        &mut self,
        _chain_id: u16,
        _address: &Address,
        _height: u64,
        _reason: PenaltyReason,
    ) -> Result<Option<Transaction>> {
        Ok(None)
    }

    fn report_red_card(
        &mut self,
        _chain_id: u16,
        _address: &Address,
        _height: u64,
        _reason: PenaltyReason,
    ) -> Result<Option<Transaction>> {
        Ok(None)
    }

    fn consensus_specific_tx_types(&self) -> Vec<u16> {
        match self.config.consensus_type {
            ConsensusType::Aipow => AIPOW_CONSENSUS_TX_TYPES.to_vec(),
            ConsensusType::Poc => POC_CONSENSUS_TX_TYPES.to_vec(),
            ConsensusType::Pbft => PBFT_CONSENSUS_TX_TYPES.to_vec(),
            ConsensusType::Custom(_) => Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nuls_core::{AddressType, ChainId, CryptoSuite};

    fn address(seed: u8) -> Address {
        Address::from_public_key(
            ChainId::new(1).unwrap(),
            AddressType::External,
            CryptoSuite::PqStandard,
            [seed; 32],
        )
    }

    #[test]
    fn default_config_and_registry_select_aipow() {
        let config = ConsensusConfig::default();
        assert_eq!(config.consensus_type, ConsensusType::Aipow);
        assert_eq!(config.packing_interval_secs, 1);
        assert_eq!(
            config.aipow_config().reward_ratio,
            AipowRewardRatioConfig {
                block_producer_ratio: 60,
                active_miners_ratio: 30,
                governance_ratio: 10
            }
        );

        let registry = ConsensusEngineRegistry::default();
        assert_eq!(registry.default_consensus_type(), &ConsensusType::Aipow);
        assert!(registry.is_registered(&ConsensusType::Aipow));
        assert!(registry.is_registered(&ConsensusType::Pbft));

        let engine = registry.create_default().unwrap();
        assert_eq!(engine.consensus_type(), ConsensusType::Aipow);
        assert_eq!(
            engine.consensus_specific_tx_types(),
            AIPOW_CONSENSUS_TX_TYPES
        );
    }

    #[test]
    fn consensus_type_parses_canonical_and_alias_values() {
        assert_eq!(
            "aipow".parse::<ConsensusType>().unwrap(),
            ConsensusType::Aipow
        );
        assert_eq!(
            "AI-POW".parse::<ConsensusType>().unwrap(),
            ConsensusType::Aipow
        );
        assert_eq!("poc".parse::<ConsensusType>().unwrap(), ConsensusType::Poc);
        assert_eq!(
            "pbft".parse::<ConsensusType>().unwrap(),
            ConsensusType::Pbft
        );
        assert_eq!(
            "custom:raft".parse::<ConsensusType>().unwrap(),
            ConsensusType::Custom("raft".to_owned())
        );
        assert_eq!(ConsensusType::Aipow.to_string(), "aipow");
    }

    #[test]
    fn aipow_vrf_mode_parses_only_explicit_protocol_names() {
        assert_eq!(
            "legacy-signed-seed".parse::<AipowVrfMode>().unwrap(),
            AipowVrfMode::LegacySignedSeed
        );
        assert_eq!(
            "rfc9381-ed25519-ell2".parse::<AipowVrfMode>().unwrap(),
            AipowVrfMode::Rfc9381Ed25519Ell2
        );
        assert!("ed25519".parse::<AipowVrfMode>().is_err());
    }

    #[test]
    fn block_reward_uses_na_units_and_integer_deflation() {
        let config = ConsensusConfig::default();
        let blocks_per_period =
            config.inflation.deflation_time_interval_secs / u64::from(config.packing_interval_secs);

        assert_eq!(
            calculate_block_reward_na(&config.inflation, config.packing_interval_secs, 1),
            158_548_959_915
        );
        assert_eq!(
            calculate_block_reward_na(
                &config.inflation,
                config.packing_interval_secs,
                blocks_per_period + 1
            ),
            156_963_470_315
        );
    }

    #[test]
    fn deflation_is_exact_at_amount_limits_and_terminates_for_constant_supply() {
        let mut inflation = InflationConfig {
            inflation_amount: u128::MAX,
            deflation_ratio_ppm: 500_000,
            deflation_time_interval_secs: 1,
        };
        assert_eq!(calculate_block_reward_na(&inflation, 1, 2), u128::MAX / 2);
        assert_eq!(calculate_block_reward_na(&inflation, 1, 3), u128::MAX / 4);
        inflation.deflation_ratio_ppm = 1_000_000;
        assert_eq!(
            calculate_block_reward_na(&inflation, 1, u64::MAX),
            u128::MAX
        );
        inflation.deflation_ratio_ppm = 0;
        assert_eq!(calculate_block_reward_na(&inflation, 1, u64::MAX), 0);
        for amount in [0, 1, 99, 1_000_001, 17_000_003] {
            for ratio in [0, 1, 500_000, 990_000, 1_000_000] {
                inflation.inflation_amount = amount;
                inflation.deflation_ratio_ppm = ratio;
                assert_eq!(
                    calculate_block_reward_na(&inflation, 1, 2),
                    amount * u128::from(ratio) / DEFLATION_RATIO_SCALE
                );
            }
        }
    }

    #[test]
    fn isolated_builtin_engines_reject_unvalidated_issuance_without_advancing_tip() {
        for kind in [
            ConsensusType::Poc,
            ConsensusType::Aipow,
            ConsensusType::Pbft,
        ] {
            let mut engine = BuiltInConsensusEngine::new(ConsensusConfig::for_type(kind)).unwrap();
            let extension = engine
                .build_block_extension(1, 1, 10)
                .unwrap()
                .to_block_extension();
            let honest = Block::new(
                NulsHash::default(),
                1,
                10,
                vec![],
                NulsHash::default(),
                extension,
            );
            let mut bad_header = honest.clone();
            bad_header.header.extension.slot_index_in_round = u16::MAX;
            assert!(engine.receive_block(1, &bad_header).is_err());
            assert_eq!(
                engine.get_consensus_status().unwrap().last_confirmed_height,
                0
            );
            let mut bad_body = honest.clone();
            bad_body.header.merkle_hash = NulsHash::digest(b"uncommitted body");
            assert!(engine.receive_block(1, &bad_body).is_err());
            let coinbase =
                Transaction::coinbase(ChainId::new(1).unwrap(), address(1), u128::MAX, 1, 10);
            let counterfeit = Block::new(
                honest.header.parent_hash,
                1,
                10,
                vec![coinbase],
                NulsHash::default(),
                honest.header.extension.clone(),
            );
            assert!(engine.receive_block(1, &counterfeit).is_err());
            assert_eq!(
                engine.get_consensus_status().unwrap().last_confirmed_height,
                0
            );
            engine.receive_block(1, &honest).unwrap();
            assert_eq!(
                engine.get_consensus_status().unwrap().last_confirmed_hash,
                honest.hash()
            );
        }
    }

    #[test]
    fn registry_rejects_duplicates_and_unknown_unregistered_types() {
        let mut registry = ConsensusEngineRegistry::new(ConsensusType::Aipow);
        registry
            .register(ConsensusType::Aipow, |config| {
                Ok(Box::new(BuiltInConsensusEngine::new(config.clone())?))
            })
            .unwrap();

        assert_eq!(
            registry
                .register(ConsensusType::Aipow, |config| {
                    Ok(Box::new(BuiltInConsensusEngine::new(config.clone())?))
                })
                .unwrap_err(),
            ConsensusError::DuplicateConsensusType(ConsensusType::Aipow)
        );

        let config = ConsensusConfig::for_type(ConsensusType::Custom("raft".to_owned()));
        assert_consensus_create_error(
            registry.create(&config),
            ConsensusError::UnknownConsensusType("custom:raft".to_owned()),
        );
    }

    #[test]
    fn aipow_config_validates_reward_ratio_epoch_and_safety_modes() {
        let aipow = AipowConsensusConfig::default();
        assert_eq!(aipow.epoch_for_height(0), 0);
        assert_eq!(aipow.epoch_for_height(AIPOW_EPOCH_HEIGHT - 1), 0);
        assert_eq!(aipow.epoch_for_height(AIPOW_EPOCH_HEIGHT), 1);
        assert_eq!(aipow.safety_mode(6), ConsensusSafetyMode::Normal);
        assert_eq!(aipow.safety_mode(3), ConsensusSafetyMode::Degraded);
        assert_eq!(aipow.safety_mode(1), ConsensusSafetyMode::SafeHalt);
        assert_eq!(aipow.fraudulent_proof_slash_ratio, 20);
        assert_eq!(aipow.vrf_absent_slash_ratio, 5);

        let mut invalid = aipow.clone();
        invalid.reward_ratio.governance_ratio = 11;
        assert_eq!(
            invalid.validate().unwrap_err(),
            ConsensusError::InvalidConfig(
                "aipow reward ratios must sum to 100, got 101".to_owned()
            )
        );

        let mut invalid = aipow.clone();
        invalid.fraudulent_proof_slash_ratio = 101;
        assert_eq!(
            invalid.validate().unwrap_err(),
            ConsensusError::InvalidConfig(
                "aipow.fraudulent_proof_slash_ratio must be in 0..=100".to_owned()
            )
        );

        let mut invalid = aipow.clone();
        invalid.vrf_absent_slash_ratio = 101;
        assert_eq!(
            invalid.validate().unwrap_err(),
            ConsensusError::InvalidConfig(
                "aipow.vrf_absent_slash_ratio must be in 0..=100".to_owned()
            )
        );
    }

    #[test]
    fn backup_consensus_configs_validate_and_create_pbft_engine() {
        let registry = ConsensusEngineRegistry::default();

        let pbft = registry
            .create(&ConsensusConfig::for_type(ConsensusType::Pbft))
            .unwrap();
        assert_eq!(pbft.consensus_type(), ConsensusType::Pbft);
        assert_eq!(pbft.consensus_specific_tx_types(), PBFT_CONSENSUS_TX_TYPES);
        assert!(!pbft.coinbase_required());
        assert!(!pbft.token_economics_enabled());

        let poc_config = ConsensusConfig::for_type(ConsensusType::Poc);
        assert!(poc_config.poc.is_some());
        assert!(poc_config.aipow.is_none());
        assert!(poc_config.pbft.is_none());
        assert_eq!(
            BuiltInConsensusEngine::new(ConsensusConfig::for_type(ConsensusType::Poc))
                .unwrap()
                .consensus_type(),
            ConsensusType::Poc
        );

        let pbft_config = ConsensusConfig::for_type(ConsensusType::Pbft);
        assert!(pbft_config.pbft.is_some());
        assert!(pbft_config.aipow.is_none());
        assert!(pbft_config.poc.is_none());
    }

    #[test]
    fn pbft_requires_slower_interval_and_bft_governance_threshold() {
        let mut config = ConsensusConfig::for_type(ConsensusType::Pbft);
        config.packing_interval_secs = 1;
        assert_eq!(
            BuiltInConsensusEngine::new(config).unwrap_err(),
            ConsensusError::InvalidConfig(
                "PBFT packing_interval_secs must be at least 2".to_owned()
            )
        );

        let mut config = ConsensusConfig::for_type(ConsensusType::Pbft);
        config.pbft.as_mut().unwrap().governance_threshold = 66;
        assert_eq!(
            BuiltInConsensusEngine::new(config).unwrap_err(),
            ConsensusError::InvalidConfig(
                "pbft.governance_threshold must be in 67..=100".to_owned()
            )
        );
    }

    #[test]
    fn pbft_quorum_intersection_exceeds_the_fault_budget_for_every_supported_size() {
        for validator_count in 1..=u16::MAX {
            let faults = u32::from(pbft_fault_tolerance(validator_count));
            let quorum = u32::from(pbft_commit_quorum_size(validator_count));
            let validators = u32::from(validator_count);
            let minimum_intersection = quorum
                .checked_mul(2)
                .and_then(|value| value.checked_sub(validators))
                .expect("a supported PBFT quorum must intersect");

            assert!(
                minimum_intersection > faults,
                "unsafe PBFT quorum for n={validator_count}: f={faults} q={quorum} intersection={minimum_intersection}"
            );
            assert!(quorum <= validators);
        }

        // These non-3f+1 set sizes exposed the old 2f+1 formula: their
        // quorums could intersect in only Byzantine validators (or not at all).
        assert_eq!(pbft_commit_quorum_size(5), 4);
        assert_eq!(pbft_commit_quorum_size(6), 5);
    }

    #[test]
    fn builtin_engine_builds_and_verifies_consensus_block_extension() {
        let config = ConsensusConfig {
            initial_member_count: 6,
            ..ConsensusConfig::default()
        };
        let engine = BuiltInConsensusEngine::new(config).unwrap();
        let data = engine
            .build_block_extension(1, AIPOW_EPOCH_HEIGHT + 3, 123_456)
            .unwrap();
        assert_eq!(
            data,
            ConsensusBlockData {
                poc_round_commitment: None,
                round_index: 1,
                consensus_member_count: 6,
                round_start_time: 123_456,
                slot_index_in_round: 3,
                aipow_compute_score: 36,
                aipow_service_multiplier_ppm: AIPOW_RESERVED_SERVICE_MULTIPLIER_PPM,
                pbft_commit_vote_count: 0,
                pbft_commit_quorum: 0,
                pbft_validator_set_id: 0,
            }
        );

        let header = BlockHeader {
            parent_hash: NulsHash::digest(b"parent"),
            merkle_hash: NulsHash::default(),
            state_root: NulsHash::default(),
            time: 123_456,
            height: AIPOW_EPOCH_HEIGHT + 3,
            tx_count: 0,
            extension: data.to_block_extension(),
            signature: None,
        };
        engine.verify_block_header(1, &header).unwrap();

        let mut bad_header = header;
        bad_header.extension.slot_index_in_round = 4;
        assert!(matches!(
            engine.verify_block_header(1, &bad_header).unwrap_err(),
            ConsensusError::BlockHeaderVerification(_)
        ));
    }

    #[test]
    fn fork_choice_weight_uses_aipow_compute_and_pbft_quorum() {
        let aipow_config = ConsensusConfig {
            initial_member_count: 6,
            ..ConsensusConfig::default()
        };
        let aipow = BuiltInConsensusEngine::new(aipow_config).unwrap();
        let aipow_data = aipow.build_block_extension(1, 1, 100).unwrap();
        let aipow_block = Block::new(
            NulsHash::default(),
            1,
            100,
            Vec::new(),
            NulsHash::default(),
            aipow_data.to_block_extension(),
        );
        let aipow_weight = aipow.fork_choice_weight(1, &aipow_block).unwrap();
        assert_eq!(aipow_weight, ConsensusForkChoiceWeight::aipow_compute(36));

        let mut pbft_config = ConsensusConfig::for_type(ConsensusType::Pbft);
        pbft_config.initial_member_count = 4;
        let pbft = BuiltInConsensusEngine::new(pbft_config).unwrap();
        let pbft_data = pbft.build_block_extension(1, 1, 100).unwrap();
        assert_eq!(pbft_data.pbft_commit_quorum, 3);
        assert_eq!(pbft_data.pbft_commit_vote_count, 3);
        let pbft_block = Block::new(
            NulsHash::default(),
            1,
            100,
            Vec::new(),
            NulsHash::default(),
            pbft_data.to_block_extension(),
        );
        let pbft_weight = pbft.fork_choice_weight(1, &pbft_block).unwrap();
        assert_eq!(
            pbft_weight,
            ConsensusForkChoiceWeight::pbft_commit_certificate(4, 3, 3)
        );

        let mut invalid = pbft_block.clone();
        invalid.header.extension.pbft_commit_vote_count = 2;
        assert!(matches!(
            pbft.fork_choice_weight(1, &invalid).unwrap_err(),
            ConsensusError::BlockHeaderVerification(_)
        ));
    }

    #[test]
    fn engine_lifecycle_sets_aipow_safe_halt_until_enough_miners_exist() {
        let mut engine = BuiltInConsensusEngine::new(ConsensusConfig::default()).unwrap();
        engine.init(&ModuleContext::default()).unwrap();
        engine.start(&ModuleContext::default()).unwrap();
        let status = engine.get_consensus_status().unwrap();

        assert_eq!(status.consensus_type, ConsensusType::Aipow);
        assert_eq!(status.safety_mode, ConsensusSafetyMode::SafeHalt);
        assert_eq!(status.state, ConsensusState::SafeHalted);
        assert_eq!(
            engine.get_system_tx_types(0),
            vec![tx_type::REGISTER_AI_MINER]
        );
    }

    #[test]
    fn builtin_engine_restores_confirmed_tip_for_restart() {
        let mut engine =
            BuiltInConsensusEngine::new(ConsensusConfig::for_type(ConsensusType::Poc)).unwrap();
        engine.start(&ModuleContext::default()).unwrap();
        let restored_hash = NulsHash::digest(b"persisted tip");

        engine.restore_confirmed_tip(42, restored_hash).unwrap();
        let status = engine.get_consensus_status().unwrap();
        assert_eq!(status.last_confirmed_height, 42);
        assert_eq!(status.last_confirmed_hash, restored_hash);
        assert_eq!(status.current_round.index, 42);

        let err = engine.restore_confirmed_tip(0, restored_hash).unwrap_err();
        assert!(matches!(err, ConsensusError::BlockHeaderVerification(_)));
    }

    #[test]
    fn should_pack_returns_local_packing_window_when_configured_and_running() {
        let config = ConsensusConfig {
            initial_member_count: 5,
            local_packing_address: Some(address(7)),
            ..ConsensusConfig::default()
        };
        let mut engine = BuiltInConsensusEngine::new(config).unwrap();
        engine.start(&ModuleContext::default()).unwrap();

        let packing = engine.should_pack(1, 9, 100).unwrap().unwrap();
        assert_eq!(packing.packing_address, address(7));
        assert_eq!(packing.pack_start_time, 100);
        assert_eq!(packing.pack_end_time, 101);
        assert_eq!(packing.round.packing_index, 4);
    }
}
