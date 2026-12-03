//! ChainBox v2: compile a declarative chain specification into auditable
//! artifacts consumed by the existing nuls-mars runtime.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use nuls_core::NulsHash;
use nuls_crosschain::CrossChainConfig;
use serde::{Deserialize, Serialize};
use thiserror::Error;
mod poc_spec;
pub use poc_spec::{PocGenesisAgentSpec, PocGenesisSpec};

pub const CHAIN_SPEC_FORMAT_VERSION: u16 = 1;
pub const DEFAULT_MAGIC_NUMBER: u32 = 0x4d41_5253;
pub const SYSTEM_TRANSACTION_TYPE_MAX: u16 = 199;
pub const VM_MASK_EVM: u32 = 1 << 0;
pub const VM_MASK_SVM: u32 = 1 << 1;
pub const VM_MASK_MOVE: u32 = 1 << 2;
pub const VM_MASK_WASM: u32 = 1 << 3;

#[derive(Debug, Error)]
pub enum ChainBoxError {
    #[error("read {path} failed: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("write {path} failed: {source}")]
    Write {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("parse {path} failed: {source}")]
    Parse {
        path: PathBuf,
        source: toml::de::Error,
    },
    #[error("serialize JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("serialize TOML failed: {0}")]
    TomlSerialize(#[from] toml::ser::Error),
    #[error("chain specification is invalid:\n{0}")]
    Invalid(String),
}

pub type Result<T> = std::result::Result<T, ChainBoxError>;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChainSpec {
    pub format_version: u16,
    pub chain: ChainIdentity,
    pub consensus: ConsensusSpec,
    #[serde(default)]
    pub economics: EconomicsSpec,
    pub execution: ExecutionSpec,
    pub network: NetworkSpec,
    pub storage: StorageSpec,
    #[serde(default)]
    pub cross_chain: CrossChainConfig,
    #[serde(default)]
    pub application_modules: Vec<ApplicationModuleSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChainIdentity {
    pub name: String,
    pub chain_id: u16,
    #[serde(default = "default_address_format")]
    pub address_format: String,
    #[serde(default)]
    pub genesis_commitment: Option<String>,
}

/// Chain-wide monetary policy. This is deliberately separate from identity,
/// consensus selection, and VM capability so a chain template can change its
/// economic policy without hiding it in a node-local consensus subsection.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EconomicsSpec {
    #[serde(default)]
    pub native_asset: NativeAssetSpec,
    #[serde(default)]
    pub issuance: IssuanceSpec,
    #[serde(default)]
    pub fees: FeeSpec,
    #[serde(default)]
    pub consensus: ConsensusEconomicsSpec,
    #[serde(default)]
    pub genesis_allocations: Vec<GenesisAllocationSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NativeAssetSpec {
    #[serde(default = "default_native_symbol")]
    pub symbol: String,
    #[serde(default = "default_native_decimals")]
    pub decimals: u8,
    #[serde(default = "default_chain_id")]
    pub asset_chain_id: u16,
    #[serde(default = "default_native_asset_id")]
    pub asset_id: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IssuanceSpec {
    #[serde(default = "default_issuance_mode")]
    pub mode: IssuanceMode,
    #[serde(default = "default_zero_amount")]
    pub initial_supply_na: String,
    #[serde(default)]
    pub max_supply_na: Option<String>,
    /// Amount minted by the reward schedule during its first reduction period.
    /// This maps to `InflationConfig::inflation_amount` in the current node.
    #[serde(default = "default_block_reward_per_period_na")]
    pub block_reward_per_period_na: String,
    #[serde(default)]
    pub reduction: ReductionSpec,
    #[serde(default = "default_coinbase_unlock_height")]
    pub coinbase_unlock_height: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IssuanceMode {
    NoCoin,
    FixedSupply,
    Inflationary,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReductionSpec {
    /// Length of one reward reduction period, in seconds.
    #[serde(default = "default_reduction_interval_secs")]
    pub interval_secs: u64,
    /// Amount of the reward removed at the end of each period, in ppm.
    /// 4_000 means a 0.4% reduction; 1_000_000 means full reduction.
    #[serde(default = "default_reduction_ratio_ppm")]
    pub reduction_ratio_ppm: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FeeSpec {
    #[serde(default = "default_zero_amount")]
    pub minimum_transaction_fee_na: String,
    #[serde(default)]
    pub evm: EvmFeeSpec,
    /// Current runtime burns base fee and credits priority fee only when the
    /// active consensus supplies a verified coinbase recipient. PBFT NoCoin
    /// has no such recipient and burns all gas fees. Only these default ratio
    /// declarations can be rendered; custom routing is not implemented.
    #[serde(default = "default_full_ratio_ppm")]
    pub base_fee_burn_ratio_ppm: u32,
    #[serde(default = "default_full_ratio_ppm")]
    pub priority_fee_producer_ratio_ppm: u32,
    #[serde(default)]
    pub priority_fee_treasury_ratio_ppm: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EvmFeeSpec {
    #[serde(default = "default_evm_initial_base_fee_per_gas_na")]
    pub initial_base_fee_per_gas_na: u64,
    #[serde(default = "default_evm_base_fee_change_denominator")]
    pub base_fee_change_denominator: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConsensusEconomicsSpec {
    #[serde(default)]
    pub poc: PocEconomicsSpec,
    #[serde(default)]
    pub aipow: AipowEconomicsSpec,
    #[serde(default)]
    pub pbft: PbftEconomicsSpec,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PocEconomicsSpec {
    #[serde(default = "default_poc_agent_deposit_min_na")]
    pub agent_deposit_min_na: String,
    #[serde(default = "default_poc_agent_deposit_max_na")]
    pub agent_deposit_max_na: String,
    #[serde(default = "default_poc_delegation_min_na")]
    pub delegation_min_na: String,
    #[serde(default = "default_poc_delegation_max_na")]
    pub delegation_max_na: String,
    #[serde(default = "default_poc_commission_rate_min")]
    pub commission_rate_min: u8,
    #[serde(default = "default_poc_commission_rate_max")]
    pub commission_rate_max: u8,
    #[serde(default)]
    pub activation_delegation_min_na: Option<String>,
    #[serde(default)]
    pub stop_agent_lock_blocks: Option<u64>,
    #[serde(default)]
    pub reduce_deposit_lock_blocks: Option<u64>,
    #[serde(default)]
    pub cancel_delegation_lock_blocks: Option<u64>,
    #[serde(default)]
    pub red_card_destination: Option<String>,
    #[serde(default)]
    pub max_agents: Option<u16>,
    #[serde(default)]
    pub max_delegations: Option<u32>,
    #[serde(default)]
    pub max_round_members: Option<u16>,
    #[serde(default)]
    pub evidence_window_blocks: Option<u64>,
    #[serde(default)]
    pub genesis: Option<PocGenesisSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AipowEconomicsSpec {
    #[serde(default = "default_aipow_miner_deposit_min_na")]
    pub miner_deposit_min_na: String,
    #[serde(default = "default_aipow_block_producer_ratio")]
    pub block_producer_ratio: u8,
    #[serde(default = "default_aipow_active_miners_ratio")]
    pub active_miners_ratio: u8,
    #[serde(default = "default_aipow_governance_ratio")]
    pub governance_ratio: u8,
    #[serde(default = "default_aipow_slash_burn_ratio")]
    pub slash_burn_ratio: u8,
    #[serde(default = "default_aipow_fraudulent_proof_slash_ratio")]
    pub fraudulent_proof_slash_ratio: u8,
    #[serde(default = "default_aipow_vrf_absent_slash_ratio")]
    pub vrf_absent_slash_ratio: u8,
    #[serde(default)]
    pub governance_reward_address: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PbftEconomicsSpec {
    #[serde(default = "default_pbft_economic_mode")]
    pub economic_mode: PbftEconomicMode,
    #[serde(default)]
    pub fixed_supply_total_na: Option<String>,
    #[serde(default = "default_zero_amount")]
    pub fee_per_kb_na: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PbftEconomicMode {
    NoCoin,
    FixedSupply,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GenesisAllocationSpec {
    pub address: String,
    pub amount_na: String,
    #[serde(default)]
    pub label: Option<String>,
}

impl Default for EconomicsSpec {
    fn default() -> Self {
        Self {
            native_asset: NativeAssetSpec::default(),
            issuance: IssuanceSpec::default(),
            fees: FeeSpec::default(),
            consensus: ConsensusEconomicsSpec::default(),
            genesis_allocations: Vec::new(),
        }
    }
}

impl Default for NativeAssetSpec {
    fn default() -> Self {
        Self {
            symbol: default_native_symbol(),
            decimals: default_native_decimals(),
            asset_chain_id: default_chain_id(),
            asset_id: default_native_asset_id(),
        }
    }
}

impl Default for IssuanceSpec {
    fn default() -> Self {
        Self {
            mode: IssuanceMode::FixedSupply,
            initial_supply_na: default_zero_amount(),
            max_supply_na: Some(default_zero_amount()),
            block_reward_per_period_na: default_zero_amount(),
            reduction: ReductionSpec::default(),
            coinbase_unlock_height: default_coinbase_unlock_height(),
        }
    }
}

impl Default for ReductionSpec {
    fn default() -> Self {
        Self {
            interval_secs: default_reduction_interval_secs(),
            reduction_ratio_ppm: default_reduction_ratio_ppm(),
        }
    }
}

impl ReductionSpec {
    pub fn deflation_ratio_ppm(&self) -> u32 {
        1_000_000u32.saturating_sub(self.reduction_ratio_ppm)
    }
}

impl Default for FeeSpec {
    fn default() -> Self {
        Self {
            minimum_transaction_fee_na: default_zero_amount(),
            evm: EvmFeeSpec::default(),
            base_fee_burn_ratio_ppm: default_full_ratio_ppm(),
            priority_fee_producer_ratio_ppm: default_full_ratio_ppm(),
            priority_fee_treasury_ratio_ppm: 0,
        }
    }
}

impl Default for EvmFeeSpec {
    fn default() -> Self {
        Self {
            initial_base_fee_per_gas_na: default_evm_initial_base_fee_per_gas_na(),
            base_fee_change_denominator: default_evm_base_fee_change_denominator(),
        }
    }
}

impl Default for ConsensusEconomicsSpec {
    fn default() -> Self {
        Self {
            poc: PocEconomicsSpec::default(),
            aipow: AipowEconomicsSpec::default(),
            pbft: PbftEconomicsSpec::default(),
        }
    }
}

impl Default for PocEconomicsSpec {
    fn default() -> Self {
        Self {
            agent_deposit_min_na: default_poc_agent_deposit_min_na(),
            agent_deposit_max_na: default_poc_agent_deposit_max_na(),
            delegation_min_na: default_poc_delegation_min_na(),
            delegation_max_na: default_poc_delegation_max_na(),
            commission_rate_min: default_poc_commission_rate_min(),
            commission_rate_max: default_poc_commission_rate_max(),
            activation_delegation_min_na: None,
            stop_agent_lock_blocks: None,
            reduce_deposit_lock_blocks: None,
            cancel_delegation_lock_blocks: None,
            red_card_destination: None,
            max_agents: None,
            max_delegations: None,
            max_round_members: None,
            evidence_window_blocks: None,
            genesis: None,
        }
    }
}

impl Default for AipowEconomicsSpec {
    fn default() -> Self {
        Self {
            miner_deposit_min_na: default_aipow_miner_deposit_min_na(),
            block_producer_ratio: default_aipow_block_producer_ratio(),
            active_miners_ratio: default_aipow_active_miners_ratio(),
            governance_ratio: default_aipow_governance_ratio(),
            slash_burn_ratio: default_aipow_slash_burn_ratio(),
            fraudulent_proof_slash_ratio: default_aipow_fraudulent_proof_slash_ratio(),
            vrf_absent_slash_ratio: default_aipow_vrf_absent_slash_ratio(),
            governance_reward_address: None,
        }
    }
}

impl Default for PbftEconomicsSpec {
    fn default() -> Self {
        Self {
            economic_mode: PbftEconomicMode::NoCoin,
            fixed_supply_total_na: None,
            fee_per_kb_na: default_zero_amount(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConsensusSpec {
    pub genesis: ConsensusKind,
    #[serde(default = "default_packing_interval_secs")]
    pub packing_interval_secs: u32,
    #[serde(default)]
    pub upgrade: Option<ProtocolUpgradeSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ConsensusKind {
    Poc,
    Aipow,
    Pbft,
}

impl fmt::Display for ConsensusKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Poc => "poc",
            Self::Aipow => "aipow",
            Self::Pbft => "pbft",
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProtocolUpgradeSpec {
    #[serde(default = "default_protocol_genesis_version")]
    pub genesis_version: String,
    pub local_version: String,
    #[serde(default = "default_upgrade_interval")]
    pub upgrade_interval: u32,
    #[serde(default = "default_upgrade_threshold_ratio")]
    pub upgrade_threshold_ratio: u8,
    #[serde(default = "default_upgrade_confirmation_count")]
    pub upgrade_confirmation_count: u16,
    pub profiles: Vec<ProtocolProfileSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProtocolProfileSpec {
    pub version: String,
    pub consensus: ConsensusKind,
    #[serde(default = "default_packing_interval_secs")]
    pub packing_interval_secs: u32,
    pub vm_mask: BTreeSet<VmKind>,
    #[serde(default)]
    pub testnet_only: bool,
    /// Complete target consensus parameters. Genesis miner state is omitted
    /// deliberately: an upgrade replays the on-chain registry instead of
    /// replacing it from an operator profile.
    #[serde(default)]
    pub parameters: ProtocolConsensusParameterSpec,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ProtocolConsensusParameterSpec {
    #[serde(default)]
    pub packing_interval_secs: Option<u32>,
    #[serde(default)]
    pub coinbase_unlock_height: Option<u64>,
    #[serde(default)]
    pub initial_member_count: Option<u16>,
    #[serde(default)]
    pub inflation: Option<ProtocolInflationParameterSpec>,
    #[serde(default)]
    pub poc: Option<ProtocolPocParameterSpec>,
    #[serde(default)]
    pub aipow: Option<ProtocolAipowParameterSpec>,
    #[serde(default)]
    pub pbft: Option<ProtocolPbftParameterSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ProtocolInflationParameterSpec {
    #[serde(default)]
    pub inflation_amount_na: Option<String>,
    #[serde(default)]
    pub deflation_ratio_ppm: Option<u32>,
    #[serde(default)]
    pub deflation_time_interval_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ProtocolPocParameterSpec {
    #[serde(default)]
    pub agent_deposit_min_na: Option<String>,
    #[serde(default)]
    pub agent_deposit_max_na: Option<String>,
    #[serde(default)]
    pub delegation_min_na: Option<String>,
    #[serde(default)]
    pub delegation_max_na: Option<String>,
    #[serde(default)]
    pub commission_rate_min: Option<u8>,
    #[serde(default)]
    pub commission_rate_max: Option<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ProtocolAipowParameterSpec {
    #[serde(default)]
    pub miner_deposit_min_na: Option<String>,
    #[serde(default)]
    pub epoch_height: Option<u64>,
    #[serde(default)]
    pub min_viable_miners: Option<u16>,
    #[serde(default)]
    pub safe_halt_miners: Option<u16>,
    #[serde(default)]
    pub proposer_selection: Option<String>,
    #[serde(default)]
    pub ai_service_required: Option<bool>,
    #[serde(default)]
    pub require_canonical_challenge: Option<bool>,
    #[serde(default)]
    pub require_work_proof: Option<bool>,
    #[serde(default)]
    pub work_difficulty_bits: Option<u8>,
    #[serde(default)]
    pub work_score_per_proof: Option<u64>,
    #[serde(default)]
    pub work_retarget_enabled: Option<bool>,
    #[serde(default)]
    pub work_target_proofs_per_epoch: Option<u64>,
    #[serde(default)]
    pub work_min_difficulty_bits: Option<u8>,
    #[serde(default)]
    pub work_max_difficulty_bits: Option<u8>,
    #[serde(default)]
    pub work_max_difficulty_step: Option<u8>,
    #[serde(default)]
    pub vrf_mode: Option<String>,
    #[serde(default)]
    pub slash_burn_ratio: Option<u8>,
    #[serde(default)]
    pub fraudulent_proof_slash_ratio: Option<u8>,
    #[serde(default)]
    pub vrf_absent_slash_ratio: Option<u8>,
    #[serde(default)]
    pub block_producer_reward_ratio: Option<u8>,
    #[serde(default)]
    pub active_miners_reward_ratio: Option<u8>,
    #[serde(default)]
    pub governance_reward_ratio: Option<u8>,
    #[serde(default)]
    pub governance_reward_address: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ProtocolPbftParameterSpec {
    #[serde(default)]
    pub view_change_timeout_ms: Option<u64>,
    #[serde(default)]
    pub governance_threshold: Option<u8>,
    #[serde(default)]
    pub emergency_threshold: Option<u8>,
    #[serde(default)]
    pub genesis_nodes: Vec<ProtocolPbftGenesisNodeSpec>,
    #[serde(default)]
    pub economic_mode: Option<PbftEconomicMode>,
    #[serde(default)]
    pub fixed_supply_total_na: Option<String>,
    #[serde(default)]
    pub fee_per_kb_na: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ProtocolPbftGenesisNodeSpec {
    pub public_key: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub organization: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExecutionSpec {
    #[serde(default = "default_vm")]
    pub default_vm: VmKind,
    pub enabled_vms: BTreeSet<VmKind>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum VmKind {
    Evm,
    Svm,
    Move,
    Wasm,
}

impl VmKind {
    pub fn mask(&self) -> u32 {
        match self {
            Self::Evm => VM_MASK_EVM,
            Self::Svm => VM_MASK_SVM,
            Self::Move => VM_MASK_MOVE,
            Self::Wasm => VM_MASK_WASM,
        }
    }
}

impl fmt::Display for VmKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Evm => "evm",
            Self::Svm => "svm",
            Self::Move => "move",
            Self::Wasm => "wasm",
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkSpec {
    #[serde(default = "default_magic_number")]
    pub magic_number: u32,
    #[serde(default)]
    pub seed_ips: Vec<String>,
    #[serde(default = "default_p2p_port")]
    pub p2p_port: u16,
    #[serde(default = "default_health_port")]
    pub health_port: u16,
    #[serde(default = "default_api_port")]
    pub api_port: u16,
    #[serde(default = "default_outbound_peer_target")]
    pub outbound_peer_target: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StorageSpec {
    #[serde(default = "default_storage_engine")]
    pub engine: String,
    #[serde(default = "default_storage_path")]
    pub data_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApplicationModuleSpec {
    pub id: String,
    #[serde(default = "default_application_module_kind")]
    pub kind: String,
    pub path: String,
    pub tx_type_start: u16,
    pub tx_type_end: u16,
    #[serde(default)]
    pub dependencies: Vec<String>,
    #[serde(default)]
    pub api_namespace: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChainManifest {
    pub format_version: u16,
    pub spec_digest: String,
    pub economics_digest: String,
    pub chain_id: u16,
    pub consensus: String,
    pub enabled_vms: BTreeSet<VmKind>,
    pub application_modules: Vec<String>,
    pub cross_chain_enabled: bool,
    pub cross_chain_digest: String,
}

#[derive(Debug, Serialize)]
struct NodeConfigCrossChainDocument<'a> {
    cross_chain: &'a CrossChainConfig,
}

impl Default for ChainSpec {
    fn default() -> Self {
        Self {
            format_version: CHAIN_SPEC_FORMAT_VERSION,
            chain: ChainIdentity {
                name: "my-nuls-chain".to_owned(),
                chain_id: 2,
                address_format: default_address_format(),
                genesis_commitment: None,
            },
            consensus: ConsensusSpec {
                genesis: ConsensusKind::Pbft,
                packing_interval_secs: default_packing_interval_secs(),
                upgrade: None,
            },
            economics: EconomicsSpec::default(),
            execution: ExecutionSpec {
                default_vm: VmKind::Evm,
                enabled_vms: [VmKind::Evm].into_iter().collect(),
            },
            network: NetworkSpec {
                magic_number: default_magic_number(),
                seed_ips: Vec::new(),
                p2p_port: default_p2p_port(),
                health_port: default_health_port(),
                api_port: default_api_port(),
                outbound_peer_target: default_outbound_peer_target(),
            },
            storage: StorageSpec {
                engine: default_storage_engine(),
                data_path: default_storage_path(),
            },
            cross_chain: CrossChainConfig::default(),
            application_modules: Vec::new(),
        }
    }
}

impl ChainSpec {
    pub fn from_toml_file(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let content = fs::read_to_string(&path).map_err(|source| ChainBoxError::Read {
            path: path.clone(),
            source,
        })?;
        toml::from_str(&content).map_err(|source| ChainBoxError::Parse { path, source })
    }

    pub fn to_toml(&self) -> Result<String> {
        Ok(toml::to_string_pretty(self)?)
    }

    pub fn validate(&self) -> Result<()> {
        let mut errors = Vec::new();
        if self.format_version != CHAIN_SPEC_FORMAT_VERSION {
            errors.push(format!(
                "format_version must be {}, got {}",
                CHAIN_SPEC_FORMAT_VERSION, self.format_version
            ));
        }
        if self.chain.name.trim().is_empty() {
            errors.push("chain.name must not be empty".to_owned());
        }
        if self.chain.chain_id == 0 {
            errors.push("chain.chain_id must be greater than zero".to_owned());
        }
        if self.chain.address_format != "nuls-v3" {
            errors.push("chain.address_format must be nuls-v3".to_owned());
        }
        if self.economics.native_asset.symbol.trim().is_empty()
            || self.economics.native_asset.symbol.len() > 12
            || !self
                .economics
                .native_asset
                .symbol
                .chars()
                .all(|character| character.is_ascii_uppercase() || character.is_ascii_digit())
        {
            errors.push(
                "economics.native_asset.symbol must be 1-12 uppercase ASCII characters".to_owned(),
            );
        }
        if self.economics.native_asset.decimals > 18 {
            errors.push("economics.native_asset.decimals must be between 0 and 18".to_owned());
        }
        if self.economics.native_asset.asset_id == 0 {
            errors.push("economics.native_asset.asset_id must be greater than zero".to_owned());
        }
        match self.chain.genesis_commitment.as_deref() {
            Some(value) if is_lower_hex(value, NulsHash::LENGTH * 2) => {}
            Some(_) => errors.push(
                "chain.genesis_commitment must be exactly 128 lowercase hexadecimal characters"
                    .to_owned(),
            ),
            None => errors.push("chain.genesis_commitment is required before render".to_owned()),
        }
        if self.consensus.packing_interval_secs == 0 {
            errors.push("consensus.packing_interval_secs must be greater than zero".to_owned());
        }
        validate_network(&self.network, &mut errors);
        validate_execution(&self.execution, &mut errors);
        if let Some(upgrade) = &self.consensus.upgrade {
            validate_upgrade(upgrade, &self.execution, &mut errors);
            if upgrade
                .profiles
                .iter()
                .any(|profile| profile.consensus != self.consensus.genesis)
            {
                errors.push("each chain must retain one consensus kind; a profile cannot switch between AIPOW, PBFT and PoC".to_owned());
            }
        }
        validate_economics(&self.economics, self.chain.chain_id, &mut errors);
        if let Err(error) = self.cross_chain.validate_for_chain(self.chain.chain_id) {
            errors.push(format!("cross_chain: {error}"));
        }
        validate_application_modules(&self.application_modules, &mut errors);
        if errors.is_empty() {
            Ok(())
        } else {
            Err(ChainBoxError::Invalid(errors.join("\n")))
        }
    }

    pub fn normalized(&self) -> Self {
        let mut normalized = self.clone();
        normalized.network.seed_ips.sort();
        normalized
            .application_modules
            .sort_by(|left, right| left.id.cmp(&right.id));
        normalized
            .economics
            .genesis_allocations
            .sort_by(|left, right| left.address.cmp(&right.address));
        for module in &mut normalized.application_modules {
            module.dependencies.sort();
        }
        if let Some(upgrade) = &mut normalized.consensus.upgrade {
            upgrade
                .profiles
                .sort_by(|left, right| left.version.cmp(&right.version));
        }
        normalized
    }

    pub fn canonical_json(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&self.normalized())?)
    }

    pub fn digest_hex(&self) -> Result<String> {
        Ok(hex_lower(
            NulsHash::digest(self.canonical_json()?).as_bytes(),
        ))
    }

    pub fn economics_digest(&self) -> Result<String> {
        let economics = self.normalized().economics;
        Ok(hex_lower(
            NulsHash::digest(serde_json::to_vec(&economics)?).as_bytes(),
        ))
    }

    pub fn cross_chain_digest(&self) -> Result<String> {
        Ok(hex_lower(
            NulsHash::digest(serde_json::to_vec(&self.normalized().cross_chain)?).as_bytes(),
        ))
    }

    pub fn manifest(&self) -> Result<ChainManifest> {
        self.validate()?;
        let normalized = self.normalized();
        let cross_chain_digest = normalized.cross_chain_digest()?;
        Ok(ChainManifest {
            format_version: normalized.format_version,
            spec_digest: normalized.digest_hex()?,
            economics_digest: normalized.economics_digest()?,
            chain_id: normalized.chain.chain_id,
            consensus: normalized.consensus.genesis.to_string(),
            enabled_vms: normalized.execution.enabled_vms.clone(),
            application_modules: normalized
                .application_modules
                .iter()
                .map(|module| module.id.clone())
                .collect(),
            cross_chain_enabled: normalized.cross_chain.enabled,
            cross_chain_digest,
        })
    }

    pub fn render_node_config(&self) -> Result<String> {
        self.validate()?;
        let normalized = self.normalized();
        let chain = &normalized.chain;
        let economics = &normalized.economics;
        let nonzero = |value: &str| {
            value
                .parse::<u128>()
                .map(|amount| amount != 0)
                .unwrap_or(true)
        };
        if normalized.consensus.genesis == ConsensusKind::Pbft
            && nonzero(&economics.issuance.block_reward_per_period_na)
        {
            return Err(ChainBoxError::Invalid(
                "PBFT does not implement ongoing block emission".to_owned(),
            ));
        }
        // A specification digest is not an issuer or an execution policy.
        // Refuse promises which this node format cannot actually execute.
        if ((nonzero(&economics.issuance.initial_supply_na)
            || !economics.genesis_allocations.is_empty())
            && normalized.consensus.genesis != ConsensusKind::Poc)
            || economics
                .issuance
                .max_supply_na
                .as_deref()
                .is_some_and(nonzero)
            || (matches!(economics.issuance.mode, IssuanceMode::Inflationary)
                && economics.issuance.max_supply_na.is_some())
        {
            return Err(ChainBoxError::Invalid("node rendering does not implement genesis allocations or a maximum supply cap; these declarations require an authenticated issuance implementation".to_owned()));
        }
        if matches!(
            economics.consensus.pbft.economic_mode,
            PbftEconomicMode::FixedSupply
        ) || economics.consensus.pbft.fixed_supply_total_na.is_some()
        {
            return Err(ChainBoxError::Invalid("PBFT fixed_supply rendering is unavailable until genesis allocation and supply enforcement are implemented".to_owned()));
        }
        if nonzero(&economics.fees.minimum_transaction_fee_na)
            || nonzero(&economics.consensus.pbft.fee_per_kb_na)
        {
            return Err(ChainBoxError::Invalid("nonzero native minimum_transaction_fee_na and PBFT fee_per_kb_na cannot be rendered until enforcement is implemented and protocol-committed".to_owned()));
        }
        if economics.fees.base_fee_burn_ratio_ppm != 1_000_000
            || economics.fees.priority_fee_producer_ratio_ppm != 1_000_000
            || economics.fees.priority_fee_treasury_ratio_ppm != 0
        {
            return Err(ChainBoxError::Invalid("custom fee distribution is not implemented by the current node; the supported default burns gas fees when no consensus-bound coinbase recipient exists".to_owned()));
        }
        if let Some(upgrade) = &normalized.consensus.upgrade {
            for profile in &upgrade.profiles {
                if profile.consensus == ConsensusKind::Pbft
                    && profile
                        .parameters
                        .inflation
                        .as_ref()
                        .and_then(|inflation| inflation.inflation_amount_na.as_deref())
                        .is_some_and(nonzero)
                {
                    return Err(ChainBoxError::Invalid(
                        "PBFT profiles cannot execute nonzero inflation rewards".to_owned(),
                    ));
                }
                if let Some(pbft) = &profile.parameters.pbft {
                    if pbft.fee_per_kb_na.as_deref().is_some_and(nonzero)
                        || pbft.fixed_supply_total_na.is_some()
                        || matches!(pbft.economic_mode, Some(PbftEconomicMode::FixedSupply))
                    {
                        return Err(ChainBoxError::Invalid("PBFT profile rendering cannot activate unimplemented fixed_supply or nonzero fee_per_kb".to_owned()));
                    }
                }
            }
        }
        let network = &normalized.network;
        let execution = &normalized.execution;
        let mut output = format!(
            "[global]\nchain_id = {}\ngenesis_commitment = \"{}\"\n\n[storage]\nengine = \"{}\"\ndata_path = \"{}\"\n\n[network]\nmagic_number = {}\nport = {}\noutbound_peer_target = {}\nbind_ip = \"127.0.0.1\"\nadvertised_ip = \"127.0.0.1\"\n\n[observability]\nhealth_enabled = true\nhealth_port = {}\n\n[observability.log]\nenabled = true\nfile = \"./logs/network.log\"\nlevel = \"info\"\nmax_bytes = 52428800\nretention_files = 5\nstdout = false\njson = false\n\n[public_api]\nenabled = true\nport = {}\n",
            chain.chain_id,
            chain.genesis_commitment.as_deref().unwrap_or_default(),
            normalized.storage.engine,
            normalized.storage.data_path,
            network.magic_number,
            network.p2p_port,
            network.outbound_peer_target,
            network.health_port,
            network.api_port,
        );
        if !network.seed_ips.is_empty() {
            output.push_str("seed_ips = [");
            for (index, seed) in network.seed_ips.iter().enumerate() {
                if index > 0 {
                    output.push_str(", ");
                }
                output.push('"');
                output.push_str(seed);
                output.push('"');
            }
            output.push_str("]\n");
        }
        output.push_str(&format!(
            "\n[consensus]\nconsensus_type = \"{}\"\npacking_interval_secs = {}\ncoinbase_unlock_height = {}\n\n[consensus.inflation]\ninflation_amount = \"{}\"\ndeflation_ratio_ppm = {}\ndeflation_time_interval_secs = {}\n\n[consensus.poc]\nagent_deposit_min = \"{}\"\nagent_deposit_max = \"{}\"\ndelegation_min = \"{}\"\ndelegation_max = \"{}\"\ncommission_rate_min = {}\ncommission_rate_max = {}\n",
            normalized.consensus.genesis,
            normalized.consensus.packing_interval_secs,
            economics.issuance.coinbase_unlock_height,
            economics.issuance.block_reward_per_period_na,
            economics.issuance.reduction.deflation_ratio_ppm(),
            economics.issuance.reduction.interval_secs,
            economics.consensus.poc.agent_deposit_min_na,
            economics.consensus.poc.agent_deposit_max_na,
            economics.consensus.poc.delegation_min_na,
            economics.consensus.poc.delegation_max_na,
            economics.consensus.poc.commission_rate_min,
            economics.consensus.poc.commission_rate_max,
        ));
        output.push_str(&format!(
            "\n[consensus.fees]\nminimum_transaction_fee_na = \"{}\"\n\n[consensus.fees.evm]\ninitial_base_fee_per_gas_na = {}\nbase_fee_change_denominator = {}\n",
            economics.fees.minimum_transaction_fee_na,
            economics.fees.evm.initial_base_fee_per_gas_na,
            economics.fees.evm.base_fee_change_denominator,
        ));
        output.push_str(&format!(
            "\n[consensus.aipow]\nminer_deposit_min = \"{}\"\nslash_burn_ratio = {}\nfraudulent_proof_slash_ratio = {}\nvrf_absent_slash_ratio = {}\nblock_producer_reward_ratio = {}\nactive_miners_reward_ratio = {}\ngovernance_reward_ratio = {}\n",
            economics.consensus.aipow.miner_deposit_min_na,
            economics.consensus.aipow.slash_burn_ratio,
            economics.consensus.aipow.fraudulent_proof_slash_ratio,
            economics.consensus.aipow.vrf_absent_slash_ratio,
            economics.consensus.aipow.block_producer_ratio,
            economics.consensus.aipow.active_miners_ratio,
            economics.consensus.aipow.governance_ratio,
        ));
        output.push_str(&format!(
            "\n[consensus.pbft]\neconomic_mode = \"{}\"\nfee_per_kb = \"{}\"\n",
            pbft_economic_mode_name(&economics.consensus.pbft.economic_mode),
            economics.consensus.pbft.fee_per_kb_na,
        ));
        if let Some(total) = &economics.consensus.pbft.fixed_supply_total_na {
            output.push_str(&format!("fixed_supply_total = \"{total}\"\n"));
        }
        output.push_str("\n[production]\n");
        output.push_str(&format!(
            "testnet_enable_svm = {}\ntestnet_enable_move = {}\ntestnet_enable_wasm = {}\n",
            execution.enabled_vms.contains(&VmKind::Svm),
            execution.enabled_vms.contains(&VmKind::Move),
            execution.enabled_vms.contains(&VmKind::Wasm),
        ));
        if let Some(upgrade) = &normalized.consensus.upgrade {
            output.push_str(&format!(
                "\n[protocol]\nenabled = true\ngenesis_version = \"{}\"\nlocal_version = \"{}\"\nupgrade_interval = {}\nupgrade_threshold_ratio = {}\nupgrade_confirmation_count = {}\n",
                upgrade.genesis_version,
                upgrade.local_version,
                upgrade.upgrade_interval,
                upgrade.upgrade_threshold_ratio,
                upgrade.upgrade_confirmation_count,
            ));
            for profile in &upgrade.profiles {
                output.push_str(&format!(
                    "\n[[protocol.profiles]]\nversion = \"{}\"\nconsensus_type = \"{}\"\npacking_interval_secs = {}\nvm_mask = {}\ntestnet_only = {}\n",
                    profile.version,
                    profile.consensus,
                    profile.packing_interval_secs,
                    vm_mask(&profile.vm_mask),
                    profile.testnet_only,
                ));
                render_protocol_profile_parameters(&mut output, &profile.parameters);
            }
        }
        output.push('\n');
        output.push_str(&toml::to_string_pretty(&NodeConfigCrossChainDocument {
            cross_chain: &normalized.cross_chain,
        })?);
        normalized.render_poc_sections(output)
    }
}

fn render_protocol_profile_parameters(
    output: &mut String,
    parameters: &ProtocolConsensusParameterSpec,
) {
    macro_rules! optional_value {
        ($section:expr, $name:literal, $value:expr) => {
            if let Some(value) = $value {
                output.push_str(&format!("{}{} = {}\n", $section, $name, value));
            }
        };
    }
    macro_rules! optional_string {
        ($section:expr, $name:literal, $value:expr) => {
            if let Some(value) = $value {
                output.push_str(&format!("{}{} = {:?}\n", $section, $name, value));
            }
        };
    }
    let has_common = parameters.packing_interval_secs.is_some()
        || parameters.coinbase_unlock_height.is_some()
        || parameters.initial_member_count.is_some();
    if has_common {
        output.push_str("\n[protocol.profiles.parameters]\n");
        optional_value!(
            "",
            "packing_interval_secs",
            parameters.packing_interval_secs
        );
        optional_value!(
            "",
            "coinbase_unlock_height",
            parameters.coinbase_unlock_height
        );
        optional_value!("", "initial_member_count", parameters.initial_member_count);
    }
    if let Some(inflation) = &parameters.inflation {
        output.push_str("\n[protocol.profiles.parameters.inflation]\n");
        optional_string!(
            "",
            "inflation_amount",
            inflation.inflation_amount_na.as_ref()
        );
        optional_value!("", "deflation_ratio_ppm", inflation.deflation_ratio_ppm);
        optional_value!(
            "",
            "deflation_time_interval_secs",
            inflation.deflation_time_interval_secs
        );
    }
    if let Some(poc) = &parameters.poc {
        output.push_str("\n[protocol.profiles.parameters.poc]\n");
        optional_string!("", "agent_deposit_min", poc.agent_deposit_min_na.as_ref());
        optional_string!("", "agent_deposit_max", poc.agent_deposit_max_na.as_ref());
        optional_string!("", "delegation_min", poc.delegation_min_na.as_ref());
        optional_string!("", "delegation_max", poc.delegation_max_na.as_ref());
        optional_value!("", "commission_rate_min", poc.commission_rate_min);
        optional_value!("", "commission_rate_max", poc.commission_rate_max);
    }
    if let Some(aipow) = &parameters.aipow {
        output.push_str("\n[protocol.profiles.parameters.aipow]\n");
        optional_string!("", "miner_deposit_min", aipow.miner_deposit_min_na.as_ref());
        optional_value!("", "epoch_height", aipow.epoch_height);
        optional_value!("", "min_viable_miners", aipow.min_viable_miners);
        optional_value!("", "safe_halt_miners", aipow.safe_halt_miners);
        optional_string!("", "proposer_selection", aipow.proposer_selection.as_ref());
        optional_value!("", "ai_service_required", aipow.ai_service_required);
        optional_value!(
            "",
            "require_canonical_challenge",
            aipow.require_canonical_challenge
        );
        optional_value!("", "require_work_proof", aipow.require_work_proof);
        optional_value!("", "work_difficulty_bits", aipow.work_difficulty_bits);
        optional_value!("", "work_score_per_proof", aipow.work_score_per_proof);
        optional_value!("", "work_retarget_enabled", aipow.work_retarget_enabled);
        optional_value!(
            "",
            "work_target_proofs_per_epoch",
            aipow.work_target_proofs_per_epoch
        );
        optional_value!(
            "",
            "work_min_difficulty_bits",
            aipow.work_min_difficulty_bits
        );
        optional_value!(
            "",
            "work_max_difficulty_bits",
            aipow.work_max_difficulty_bits
        );
        optional_value!(
            "",
            "work_max_difficulty_step",
            aipow.work_max_difficulty_step
        );
        optional_string!("", "vrf_mode", aipow.vrf_mode.as_ref());
        optional_value!("", "slash_burn_ratio", aipow.slash_burn_ratio);
        optional_value!(
            "",
            "fraudulent_proof_slash_ratio",
            aipow.fraudulent_proof_slash_ratio
        );
        optional_value!("", "vrf_absent_slash_ratio", aipow.vrf_absent_slash_ratio);
        optional_value!(
            "",
            "block_producer_reward_ratio",
            aipow.block_producer_reward_ratio
        );
        optional_value!(
            "",
            "active_miners_reward_ratio",
            aipow.active_miners_reward_ratio
        );
        optional_value!("", "governance_reward_ratio", aipow.governance_reward_ratio);
        optional_string!(
            "",
            "governance_reward_address",
            aipow.governance_reward_address.as_ref()
        );
    }
    if let Some(pbft) = &parameters.pbft {
        output.push_str("\n[protocol.profiles.parameters.pbft]\n");
        optional_value!("", "view_change_timeout_ms", pbft.view_change_timeout_ms);
        optional_value!("", "governance_threshold", pbft.governance_threshold);
        optional_value!("", "emergency_threshold", pbft.emergency_threshold);
        if let Some(mode) = &pbft.economic_mode {
            output.push_str(&format!(
                "economic_mode = {:?}\n",
                pbft_economic_mode_name(mode)
            ));
        }
        optional_string!(
            "",
            "fixed_supply_total",
            pbft.fixed_supply_total_na.as_ref()
        );
        optional_string!("", "fee_per_kb", pbft.fee_per_kb_na.as_ref());
        for node in &pbft.genesis_nodes {
            output.push_str("\n[[protocol.profiles.parameters.pbft.genesis_nodes]]\n");
            output.push_str(&format!("public_key = {:?}\n", node.public_key));
            output.push_str(&format!("name = {:?}\n", node.name));
            output.push_str(&format!("organization = {:?}\n", node.organization));
        }
    }
}

pub fn vm_mask(vms: &BTreeSet<VmKind>) -> u32 {
    vms.iter().fold(0, |mask, vm| mask | vm.mask())
}

fn pbft_economic_mode_name(mode: &PbftEconomicMode) -> &'static str {
    match mode {
        PbftEconomicMode::NoCoin => "no_coin",
        PbftEconomicMode::FixedSupply => "fixed_supply",
    }
}

pub fn init_project(
    project: impl AsRef<Path>,
    name: Option<&str>,
    chain_id: Option<u16>,
    genesis_commitment: Option<&str>,
) -> Result<()> {
    let project = project.as_ref();
    let spec_path = project.join("chainbox.toml");
    if spec_path.exists() {
        return Err(ChainBoxError::Invalid(format!(
            "project already contains {}",
            spec_path.display()
        )));
    }
    fs::create_dir_all(project.join("modules")).map_err(|source| ChainBoxError::Write {
        path: project.join("modules"),
        source,
    })?;
    fs::create_dir_all(project.join("genesis")).map_err(|source| ChainBoxError::Write {
        path: project.join("genesis"),
        source,
    })?;
    fs::create_dir_all(project.join("build")).map_err(|source| ChainBoxError::Write {
        path: project.join("build"),
        source,
    })?;
    let mut spec = ChainSpec::default();
    if let Some(name) = name {
        spec.chain.name = name.to_owned();
    }
    if let Some(chain_id) = chain_id {
        spec.chain.chain_id = chain_id;
        spec.economics.native_asset.asset_chain_id = chain_id;
    }
    if let Some(genesis_commitment) = genesis_commitment {
        spec.chain.genesis_commitment = Some(genesis_commitment.to_owned());
    }
    let content = spec.to_toml()?;
    fs::write(&spec_path, content).map_err(|source| ChainBoxError::Write {
        path: spec_path,
        source,
    })
}

pub fn render_project(project: impl AsRef<Path>, output: Option<&Path>) -> Result<PathBuf> {
    let project = project.as_ref();
    let spec = ChainSpec::from_toml_file(project.join("chainbox.toml"))?;
    spec.validate()?;
    let node_config = spec.render_node_config()?;
    let build = output
        .map(PathBuf::from)
        .unwrap_or_else(|| project.join("build"));
    let node_dir = build.join("node");
    fs::create_dir_all(&node_dir).map_err(|source| ChainBoxError::Write {
        path: node_dir.clone(),
        source,
    })?;
    write_json(&build.join("chain-spec.json"), &spec.normalized())?;
    write_json(&build.join("economics.json"), &spec.normalized().economics)?;
    write_json(&build.join("chain-manifest.json"), &spec.manifest()?)?;
    let node_path = node_dir.join("node-1.toml");
    fs::write(&node_path, node_config).map_err(|source| ChainBoxError::Write {
        path: node_path,
        source,
    })?;
    Ok(build)
}

fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let content = serde_json::to_vec_pretty(value)?;
    fs::write(path, content).map_err(|source| ChainBoxError::Write {
        path: path.to_path_buf(),
        source,
    })
}

fn validate_network(network: &NetworkSpec, errors: &mut Vec<String>) {
    if network.p2p_port == 0 || network.health_port == 0 || network.api_port == 0 {
        errors.push("network ports must be between 1 and 65535".to_owned());
    }
    let mut ports = HashMap::new();
    for (name, port) in [
        ("p2p_port", network.p2p_port),
        ("health_port", network.health_port),
        ("api_port", network.api_port),
    ] {
        if let Some(previous) = ports.insert(port, name) {
            errors.push(format!("network.{name} conflicts with network.{previous}"));
        }
    }
    if network.outbound_peer_target == 0 {
        errors.push("network.outbound_peer_target must be greater than zero".to_owned());
    }
}

fn validate_execution(execution: &ExecutionSpec, errors: &mut Vec<String>) {
    if !execution.enabled_vms.contains(&VmKind::Evm) {
        errors
            .push("execution.enabled_vms must include evm for the current node runtime".to_owned());
    }
    if !execution.enabled_vms.contains(&execution.default_vm) {
        errors.push(format!(
            "execution.default_vm {} is not present in enabled_vms",
            execution.default_vm
        ));
    }
}

fn validate_economics(economics: &EconomicsSpec, chain_id: u16, errors: &mut Vec<String>) {
    let initial_supply = parse_amount(
        &economics.issuance.initial_supply_na,
        "economics.issuance.initial_supply_na",
        errors,
    );
    let block_reward = parse_amount(
        &economics.issuance.block_reward_per_period_na,
        "economics.issuance.block_reward_per_period_na",
        errors,
    );
    let minimum_fee = parse_amount(
        &economics.fees.minimum_transaction_fee_na,
        "economics.fees.minimum_transaction_fee_na",
        errors,
    );
    let max_supply = economics
        .issuance
        .max_supply_na
        .as_deref()
        .and_then(|value| parse_amount(value, "economics.issuance.max_supply_na", errors));

    if economics.issuance.coinbase_unlock_height == 0 {
        errors
            .push("economics.issuance.coinbase_unlock_height must be greater than zero".to_owned());
    }
    if economics.issuance.reduction.interval_secs == 0 {
        errors.push(
            "economics.issuance.reduction.interval_secs must be greater than zero".to_owned(),
        );
    }
    if economics.issuance.reduction.reduction_ratio_ppm > 1_000_000 {
        errors.push(
            "economics.issuance.reduction.reduction_ratio_ppm must be in 0..=1000000".to_owned(),
        );
    }
    if let (Some(initial), Some(maximum)) = (initial_supply, max_supply) {
        if initial > maximum {
            errors.push(
                "economics.issuance.initial_supply_na must not exceed max_supply_na".to_owned(),
            );
        }
    }
    match &economics.issuance.mode {
        IssuanceMode::NoCoin => {
            if initial_supply != Some(0) || block_reward != Some(0) || minimum_fee != Some(0) {
                errors.push(
                    "economics.issuance.mode=no_coin requires zero supply, reward, and minimum fee"
                        .to_owned(),
                );
            }
        }
        IssuanceMode::FixedSupply => {
            if economics.issuance.max_supply_na.is_none() {
                errors
                    .push("economics.issuance.mode=fixed_supply requires max_supply_na".to_owned());
            }
            if block_reward != Some(0) {
                errors.push(
                    "economics.issuance.mode=fixed_supply requires block_reward_per_period_na=0"
                        .to_owned(),
                );
            }
        }
        IssuanceMode::Inflationary => {
            if block_reward == Some(0) {
                errors.push(
                    "economics.issuance.mode=inflationary requires a non-zero block reward"
                        .to_owned(),
                );
            }
        }
    }

    let mut allocation_total = 0u128;
    for allocation in &economics.genesis_allocations {
        if allocation.address.trim().is_empty()
            || allocation.address.chars().any(char::is_whitespace)
        {
            errors.push(format!(
                "genesis allocation address {:?} must be non-empty and contain no whitespace",
                allocation.address
            ));
        }
        if let Some(amount) = parse_amount(
            &allocation.amount_na,
            "economics.genesis_allocations.amount_na",
            errors,
        ) {
            allocation_total = match allocation_total.checked_add(amount) {
                Some(total) => total,
                None => {
                    errors.push("genesis allocation total overflows u128".to_owned());
                    allocation_total
                }
            };
        }
    }
    if !economics.genesis_allocations.is_empty() && Some(allocation_total) != initial_supply {
        errors.push(format!(
            "genesis allocation total {} must equal initial_supply_na {}",
            allocation_total, economics.issuance.initial_supply_na
        ));
    }
    if economics.native_asset.asset_id == 0 {
        errors.push("economics.native_asset.asset_id must be greater than zero".to_owned());
    }
    if economics.fees.base_fee_burn_ratio_ppm > 1_000_000
        || economics.fees.priority_fee_producer_ratio_ppm > 1_000_000
        || economics.fees.priority_fee_treasury_ratio_ppm > 1_000_000
        || economics
            .fees
            .priority_fee_producer_ratio_ppm
            .saturating_add(economics.fees.priority_fee_treasury_ratio_ppm)
            != 1_000_000
    {
        errors.push(
            "economics fee distribution ratios must be within 0..=1000000 and priority fee ratios must sum to 1000000"
                .to_owned(),
        );
    }
    if economics.fees.evm.initial_base_fee_per_gas_na == 0 {
        errors.push(
            "economics.fees.evm.initial_base_fee_per_gas_na must be greater than zero".to_owned(),
        );
    }
    if economics.fees.evm.base_fee_change_denominator == 0 {
        errors.push(
            "economics.fees.evm.base_fee_change_denominator must be greater than zero".to_owned(),
        );
    }
    validate_poc_economics(&economics.consensus.poc, errors);
    validate_aipow_economics(&economics.consensus.aipow, errors);
    validate_pbft_economics(&economics.consensus.pbft, errors);

    if economics.native_asset.asset_chain_id != chain_id {
        errors.push(format!(
            "economics native asset chain id {} must match chain.chain_id {chain_id}",
            economics.native_asset.asset_chain_id
        ));
    }
}

fn validate_poc_economics(poc: &PocEconomicsSpec, errors: &mut Vec<String>) {
    let agent_min = parse_amount(
        &poc.agent_deposit_min_na,
        "economics.consensus.poc.agent_deposit_min_na",
        errors,
    );
    let agent_max = parse_amount(
        &poc.agent_deposit_max_na,
        "economics.consensus.poc.agent_deposit_max_na",
        errors,
    );
    let delegation_min = parse_amount(
        &poc.delegation_min_na,
        "economics.consensus.poc.delegation_min_na",
        errors,
    );
    let delegation_max = parse_amount(
        &poc.delegation_max_na,
        "economics.consensus.poc.delegation_max_na",
        errors,
    );
    if let (Some(minimum), Some(maximum)) = (agent_min, agent_max) {
        if minimum == 0 || minimum > maximum {
            errors.push("economics.consensus.poc agent deposit bounds are invalid".to_owned());
        }
    }
    if let (Some(minimum), Some(maximum)) = (delegation_min, delegation_max) {
        if minimum == 0 || minimum > maximum {
            errors.push("economics.consensus.poc delegation bounds are invalid".to_owned());
        }
    }
    if poc.commission_rate_min > poc.commission_rate_max || poc.commission_rate_max > 100 {
        errors.push("economics.consensus.poc commission rates must be within 0..=100".to_owned());
    }
}

fn validate_aipow_economics(aipow: &AipowEconomicsSpec, errors: &mut Vec<String>) {
    parse_amount(
        &aipow.miner_deposit_min_na,
        "economics.consensus.aipow.miner_deposit_min_na",
        errors,
    );
    let ratio_total = u16::from(aipow.block_producer_ratio)
        + u16::from(aipow.active_miners_ratio)
        + u16::from(aipow.governance_ratio);
    if ratio_total != 100 {
        errors.push(format!(
            "economics.consensus.aipow reward ratios must sum to 100, got {ratio_total}"
        ));
    }
    for (name, value) in [
        ("slash_burn_ratio", aipow.slash_burn_ratio),
        (
            "fraudulent_proof_slash_ratio",
            aipow.fraudulent_proof_slash_ratio,
        ),
        ("vrf_absent_slash_ratio", aipow.vrf_absent_slash_ratio),
    ] {
        if value > 100 {
            errors.push(format!(
                "economics.consensus.aipow.{name} must be within 0..=100"
            ));
        }
    }
}

fn validate_pbft_economics(pbft: &PbftEconomicsSpec, errors: &mut Vec<String>) {
    parse_amount(
        &pbft.fee_per_kb_na,
        "economics.consensus.pbft.fee_per_kb_na",
        errors,
    );
    match &pbft.economic_mode {
        PbftEconomicMode::NoCoin => {
            if pbft.fixed_supply_total_na.is_some() {
                errors.push(
                    "economics.consensus.pbft.no_coin must not define fixed_supply_total_na"
                        .to_owned(),
                );
            }
        }
        PbftEconomicMode::FixedSupply => {
            if let Some(total) = pbft.fixed_supply_total_na.as_deref() {
                parse_amount(
                    total,
                    "economics.consensus.pbft.fixed_supply_total_na",
                    errors,
                );
            } else {
                errors.push(
                    "economics.consensus.pbft.fixed_supply requires fixed_supply_total_na"
                        .to_owned(),
                );
            }
        }
    }
}

fn parse_amount(value: &str, field: &str, errors: &mut Vec<String>) -> Option<u128> {
    if value.is_empty()
        || (value.len() > 1 && value.starts_with('0'))
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        errors.push(format!(
            "{field} must be a canonical non-negative integer string"
        ));
        return None;
    }
    match value.parse::<u128>() {
        Ok(amount) => Some(amount),
        Err(_) => {
            errors.push(format!("{field} exceeds u128"));
            None
        }
    }
}

fn validate_upgrade(
    upgrade: &ProtocolUpgradeSpec,
    execution: &ExecutionSpec,
    errors: &mut Vec<String>,
) {
    if upgrade.genesis_version.trim().is_empty() || upgrade.local_version.trim().is_empty() {
        errors.push("consensus.upgrade versions must not be empty".to_owned());
    }
    if upgrade.upgrade_interval == 0 {
        errors.push("consensus.upgrade.upgrade_interval must be greater than zero".to_owned());
    }
    if !(1..=100).contains(&upgrade.upgrade_threshold_ratio) {
        errors.push("consensus.upgrade.upgrade_threshold_ratio must be in 1..=100".to_owned());
    }
    if upgrade.upgrade_confirmation_count == 0 {
        errors.push(
            "consensus.upgrade.upgrade_confirmation_count must be greater than zero".to_owned(),
        );
    }
    let mut versions = BTreeSet::new();
    for profile in &upgrade.profiles {
        if !versions.insert(profile.version.clone()) {
            errors.push(format!(
                "duplicate protocol profile version {}",
                profile.version
            ));
        }
        if profile.vm_mask.is_empty() || vm_mask(&profile.vm_mask) & !0b1111 != 0 {
            errors.push(format!(
                "protocol profile {} has an invalid vm_mask",
                profile.version
            ));
        }
        if !profile.vm_mask.is_subset(&execution.enabled_vms) {
            errors.push(format!(
                "protocol profile {} enables VMs absent from execution.enabled_vms",
                profile.version
            ));
        }
        validate_protocol_profile_parameters(profile, errors);
    }
}

fn validate_protocol_profile_parameters(profile: &ProtocolProfileSpec, errors: &mut Vec<String>) {
    let parameters = &profile.parameters;
    if parameters
        .packing_interval_secs
        .is_some_and(|interval| interval == 0)
    {
        errors.push(format!(
            "protocol profile {} parameters.packing_interval_secs must be greater than zero",
            profile.version
        ));
    }
    let configured_types = [
        (parameters.poc.is_some(), "poc"),
        (parameters.aipow.is_some(), "aipow"),
        (parameters.pbft.is_some(), "pbft"),
    ];
    let selected = configured_types
        .iter()
        .filter_map(|(selected, name)| selected.then_some(*name))
        .collect::<Vec<_>>();
    if selected.len() > 1 {
        errors.push(format!(
            "protocol profile {} parameters must configure exactly one consensus-specific block",
            profile.version
        ));
    } else if let Some(selected) = selected.first() {
        if *selected != profile.consensus.to_string() {
            errors.push(format!(
                "protocol profile {} parameters.{selected} does not match consensus={}",
                profile.version, profile.consensus
            ));
        }
    }

    if let Some(inflation) = &parameters.inflation {
        validate_optional_protocol_amount(
            &inflation.inflation_amount_na,
            &format!(
                "protocol profile {} parameters.inflation.inflation_amount_na",
                profile.version
            ),
            errors,
        );
        if inflation
            .deflation_ratio_ppm
            .is_some_and(|ratio| ratio > 1_000_000)
        {
            errors.push(format!(
                "protocol profile {} parameters.inflation.deflation_ratio_ppm must be in 0..=1000000",
                profile.version
            ));
        }
    }
    if let Some(poc) = &parameters.poc {
        for (value, name) in [
            (&poc.agent_deposit_min_na, "agent_deposit_min_na"),
            (&poc.agent_deposit_max_na, "agent_deposit_max_na"),
            (&poc.delegation_min_na, "delegation_min_na"),
            (&poc.delegation_max_na, "delegation_max_na"),
        ] {
            validate_optional_protocol_amount(
                value,
                &format!("protocol profile {} parameters.poc.{name}", profile.version),
                errors,
            );
        }
        if poc
            .commission_rate_min
            .zip(poc.commission_rate_max)
            .is_some_and(|(min, max)| min > max || max > 100)
        {
            errors.push(format!(
                "protocol profile {} parameters.poc commission rates must be within 0..=100",
                profile.version
            ));
        }
    }
    if let Some(aipow) = &parameters.aipow {
        validate_optional_protocol_amount(
            &aipow.miner_deposit_min_na,
            &format!(
                "protocol profile {} parameters.aipow.miner_deposit_min_na",
                profile.version
            ),
            errors,
        );
        for (value, name) in [
            (aipow.slash_burn_ratio, "slash_burn_ratio"),
            (
                aipow.fraudulent_proof_slash_ratio,
                "fraudulent_proof_slash_ratio",
            ),
            (aipow.vrf_absent_slash_ratio, "vrf_absent_slash_ratio"),
            (
                aipow.block_producer_reward_ratio,
                "block_producer_reward_ratio",
            ),
            (
                aipow.active_miners_reward_ratio,
                "active_miners_reward_ratio",
            ),
            (aipow.governance_reward_ratio, "governance_reward_ratio"),
        ] {
            if value.is_some_and(|ratio| ratio > 100) {
                errors.push(format!(
                    "protocol profile {} parameters.aipow.{name} must be in 0..=100",
                    profile.version
                ));
            }
        }
    }
    if let Some(pbft) = &parameters.pbft {
        validate_optional_protocol_amount(
            &pbft.fixed_supply_total_na,
            &format!(
                "protocol profile {} parameters.pbft.fixed_supply_total_na",
                profile.version
            ),
            errors,
        );
        validate_optional_protocol_amount(
            &pbft.fee_per_kb_na,
            &format!(
                "protocol profile {} parameters.pbft.fee_per_kb_na",
                profile.version
            ),
            errors,
        );
        if pbft
            .governance_threshold
            .zip(pbft.emergency_threshold)
            .is_some_and(|(governance, emergency)| {
                governance < 67 || emergency < governance || emergency > 100
            })
        {
            errors.push(format!(
                "protocol profile {} PBFT thresholds must satisfy 67 <= governance <= emergency <= 100",
                profile.version
            ));
        }
    }
}

fn validate_optional_protocol_amount(
    value: &Option<String>,
    field: &str,
    errors: &mut Vec<String>,
) {
    if let Some(value) = value {
        parse_amount(value, field, errors);
    }
}

fn validate_application_modules(modules: &[ApplicationModuleSpec], errors: &mut Vec<String>) {
    let mut ids = BTreeSet::new();
    let mut ranges = Vec::new();
    for module in modules {
        if !ids.insert(module.id.clone()) {
            errors.push(format!("duplicate application module id {}", module.id));
        }
        if module.id.trim().is_empty() || module.id.contains('/') || module.id.contains(' ') {
            errors.push(format!(
                "application module id {} is not a stable identifier",
                module.id
            ));
        }
        if module.kind != "native" {
            errors.push(format!(
                "application module {} must use kind=native",
                module.id
            ));
        }
        if module.path.trim().is_empty() {
            errors.push(format!(
                "application module {} path must not be empty",
                module.id
            ));
        }
        if module.tx_type_start < SYSTEM_TRANSACTION_TYPE_MAX + 1
            || module.tx_type_start > module.tx_type_end
        {
            errors.push(format!(
                "application module {} has invalid transaction range",
                module.id
            ));
        }
        for (other_id, start, end) in &ranges {
            if module.tx_type_start <= *end && *start <= module.tx_type_end {
                errors.push(format!(
                    "application module {} transaction range overlaps {}",
                    module.id, other_id
                ));
            }
        }
        ranges.push((module.id.clone(), module.tx_type_start, module.tx_type_end));
    }
}

fn is_lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

fn default_address_format() -> String {
    "nuls-v3".to_owned()
}
fn default_chain_id() -> u16 {
    2
}
fn default_native_symbol() -> String {
    "NULS".to_owned()
}
fn default_native_decimals() -> u8 {
    12
}
fn default_native_asset_id() -> u16 {
    1
}
fn default_issuance_mode() -> IssuanceMode {
    IssuanceMode::FixedSupply
}
fn default_zero_amount() -> String {
    "0".to_owned()
}
fn default_block_reward_per_period_na() -> String {
    "410958904100000000".to_owned()
}
fn default_reduction_interval_secs() -> u64 {
    2_592_000
}
fn default_reduction_ratio_ppm() -> u32 {
    4_000
}
fn default_coinbase_unlock_height() -> u64 {
    1_000
}
fn default_evm_initial_base_fee_per_gas_na() -> u64 {
    100
}
fn default_evm_base_fee_change_denominator() -> u64 {
    8
}
fn default_full_ratio_ppm() -> u32 {
    1_000_000
}
fn default_poc_agent_deposit_min_na() -> String {
    "20000000000000000".to_owned()
}
fn default_poc_agent_deposit_max_na() -> String {
    "200000000000000000".to_owned()
}
fn default_poc_delegation_min_na() -> String {
    "2000000000000000".to_owned()
}
fn default_poc_delegation_max_na() -> String {
    "500000000000000000".to_owned()
}
fn default_poc_commission_rate_min() -> u8 {
    10
}
fn default_poc_commission_rate_max() -> u8 {
    80
}
fn default_aipow_miner_deposit_min_na() -> String {
    "5000000000000000".to_owned()
}
fn default_aipow_block_producer_ratio() -> u8 {
    60
}
fn default_aipow_active_miners_ratio() -> u8 {
    30
}
fn default_aipow_governance_ratio() -> u8 {
    10
}
fn default_aipow_slash_burn_ratio() -> u8 {
    50
}
fn default_aipow_fraudulent_proof_slash_ratio() -> u8 {
    20
}
fn default_aipow_vrf_absent_slash_ratio() -> u8 {
    5
}
fn default_pbft_economic_mode() -> PbftEconomicMode {
    PbftEconomicMode::NoCoin
}
fn default_packing_interval_secs() -> u32 {
    2
}
fn default_protocol_genesis_version() -> String {
    "1.0".to_owned()
}
fn default_upgrade_interval() -> u32 {
    5
}
fn default_upgrade_threshold_ratio() -> u8 {
    60
}
fn default_upgrade_confirmation_count() -> u16 {
    2
}
fn default_vm() -> VmKind {
    VmKind::Evm
}
fn default_magic_number() -> u32 {
    DEFAULT_MAGIC_NUMBER ^ 1
}
fn default_p2p_port() -> u16 {
    18_001
}
fn default_health_port() -> u16 {
    19_001
}
fn default_api_port() -> u16 {
    20_001
}
fn default_outbound_peer_target() -> usize {
    8
}
fn default_storage_engine() -> String {
    "redb".to_owned()
}
fn default_storage_path() -> String {
    "./data/node.db".to_owned()
}
fn default_application_module_kind() -> String {
    "native".to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use nuls_core::{Address, AddressType, ChainId, CryptoSuite};
    use nuls_crosschain::{
        AssetId, CrossChainAssetMapping, CrossChainPeerConfig, FinalityConsensus,
    };

    fn valid_spec() -> ChainSpec {
        let mut spec = ChainSpec::default();
        spec.chain.genesis_commitment = Some("11".repeat(NulsHash::LENGTH));
        spec
    }

    fn bind_valid_poc_genesis(spec: &mut ChainSpec) {
        let validator = Address::from_public_key_hash(
            ChainId::new(spec.chain.chain_id).unwrap(),
            AddressType::External,
            CryptoSuite::PqHigh,
            [19; NulsHash::LENGTH],
        );
        spec.economics.consensus.poc.genesis = Some(PocGenesisSpec {
            start_time: 100,
            validators: vec![hex_lower(validator.as_bytes())],
            max_height: 100,
            require_stake: false,
            agents: vec![],
        });
        spec.chain.genesis_commitment = Some(spec.poc_genesis_commitment().unwrap());
    }

    fn valid_cross_chain_config() -> CrossChainConfig {
        let validator = Address::from_public_key_hash(
            ChainId::new(3).unwrap(),
            AddressType::External,
            CryptoSuite::PqHigh,
            [7u8; NulsHash::LENGTH],
        );
        CrossChainConfig {
            enabled: true,
            allow_checkpoint_finality_testnet: false,
            source_confirmation_depth: 2,
            target_confirmation_depth: 2,
            max_message_bytes: nuls_crosschain::MAX_CROSS_CHAIN_MESSAGE_BYTES,
            peers: vec![CrossChainPeerConfig {
                chain_id: 3,
                genesis_commitment: "22".repeat(NulsHash::LENGTH),
                validator_set_id: 1,
                threshold: 1,
                validator_addresses: vec![hex_lower(validator.as_bytes())],
                finality: FinalityConsensus::PbftCertificate,
            }],
            asset_mappings: vec![CrossChainAssetMapping {
                origin_asset: AssetId::new(2, 1),
                source_asset: AssetId::new(2, 1),
                target_asset: AssetId::new(3, 1),
            }],
        }
    }

    #[test]
    fn canonical_digest_is_independent_of_module_order() {
        let mut first = valid_spec();
        first.application_modules = vec![
            ApplicationModuleSpec {
                id: "b-module".to_owned(),
                kind: "native".to_owned(),
                path: "modules/b".to_owned(),
                tx_type_start: 210,
                tx_type_end: 219,
                dependencies: vec!["z".to_owned(), "a".to_owned()],
                api_namespace: None,
            },
            ApplicationModuleSpec {
                id: "a-module".to_owned(),
                kind: "native".to_owned(),
                path: "modules/a".to_owned(),
                tx_type_start: 200,
                tx_type_end: 209,
                dependencies: Vec::new(),
                api_namespace: None,
            },
        ];
        let mut second = first.clone();
        second.application_modules.reverse();
        assert_eq!(first.digest_hex().unwrap(), second.digest_hex().unwrap());
        first.validate().unwrap();
    }

    #[test]
    fn target_consensus_parameters_are_bound_to_chain_spec_digest() {
        let mut base = valid_spec();
        base.consensus.genesis = ConsensusKind::Poc;
        base.consensus.upgrade = Some(ProtocolUpgradeSpec {
            genesis_version: "1.0".to_owned(),
            local_version: "1.1".to_owned(),
            upgrade_interval: 5,
            upgrade_threshold_ratio: 60,
            upgrade_confirmation_count: 2,
            profiles: vec![ProtocolProfileSpec {
                version: "1.1".to_owned(),
                consensus: ConsensusKind::Poc,
                packing_interval_secs: 2,
                vm_mask: [VmKind::Evm].into_iter().collect(),
                testnet_only: true,
                parameters: ProtocolConsensusParameterSpec::default(),
            }],
        });
        let mut changed = base.clone();
        changed.consensus.upgrade.as_mut().unwrap().profiles[0]
            .parameters
            .poc = Some(ProtocolPocParameterSpec {
            agent_deposit_min_na: Some("10".to_owned()),
            ..ProtocolPocParameterSpec::default()
        });
        assert_ne!(base.digest_hex().unwrap(), changed.digest_hex().unwrap());
        changed.validate().unwrap();
        changed.consensus.genesis = ConsensusKind::Pbft;
        assert!(changed
            .validate()
            .unwrap_err()
            .to_string()
            .contains("one consensus kind"));
    }

    #[test]
    fn validation_rejects_missing_evm_and_overlapping_module_ranges() {
        let mut spec = valid_spec();
        spec.execution.enabled_vms.clear();
        spec.application_modules = vec![
            ApplicationModuleSpec {
                id: "one".to_owned(),
                kind: "native".to_owned(),
                path: "modules/one".to_owned(),
                tx_type_start: 200,
                tx_type_end: 210,
                dependencies: Vec::new(),
                api_namespace: None,
            },
            ApplicationModuleSpec {
                id: "two".to_owned(),
                kind: "native".to_owned(),
                path: "modules/two".to_owned(),
                tx_type_start: 210,
                tx_type_end: 220,
                dependencies: Vec::new(),
                api_namespace: None,
            },
        ];
        let error = spec.validate().unwrap_err().to_string();
        assert!(error.contains("must include evm"));
        assert!(error.contains("overlaps"));
    }

    #[test]
    fn rendered_node_config_maps_all_vm_bits() {
        let mut spec = valid_spec();
        spec.consensus.genesis = ConsensusKind::Poc;
        bind_valid_poc_genesis(&mut spec);
        spec.execution.enabled_vms = [VmKind::Evm, VmKind::Svm, VmKind::Move, VmKind::Wasm]
            .into_iter()
            .collect();
        spec.consensus.upgrade = Some(ProtocolUpgradeSpec {
            genesis_version: "1.0".to_owned(),
            local_version: "1.1".to_owned(),
            upgrade_interval: 5,
            upgrade_threshold_ratio: 60,
            upgrade_confirmation_count: 2,
            profiles: vec![ProtocolProfileSpec {
                version: "1.1".to_owned(),
                consensus: ConsensusKind::Poc,
                packing_interval_secs: 2,
                vm_mask: [VmKind::Evm, VmKind::Svm, VmKind::Move, VmKind::Wasm]
                    .into_iter()
                    .collect(),
                testnet_only: true,
                parameters: ProtocolConsensusParameterSpec {
                    poc: Some(ProtocolPocParameterSpec {
                        agent_deposit_min_na: Some("10".to_owned()),
                        agent_deposit_max_na: Some("100".to_owned()),
                        delegation_min_na: Some("5".to_owned()),
                        delegation_max_na: Some("200".to_owned()),
                        commission_rate_min: Some(5),
                        commission_rate_max: Some(70),
                    }),
                    ..ProtocolConsensusParameterSpec::default()
                },
            }],
        });
        let rendered = spec.render_node_config().unwrap();
        assert!(rendered.contains("vm_mask = 15"));
        assert!(rendered.contains("testnet_enable_svm = true"));
        assert!(rendered.contains("consensus_type = \"poc\""));
        assert!(rendered.contains("[protocol.profiles.parameters.poc]"));
        assert!(rendered.contains("agent_deposit_min = \"10\""));
    }

    #[test]
    fn economics_digest_and_node_adapter_bind_reduction_policy() {
        let mut spec = valid_spec();
        spec.consensus.genesis = ConsensusKind::Aipow;
        spec.economics.issuance.mode = IssuanceMode::Inflationary;
        spec.economics.issuance.max_supply_na = None;
        spec.economics.issuance.block_reward_per_period_na = "410958904100000000".to_owned();
        spec.economics.issuance.reduction = ReductionSpec {
            interval_secs: 2_592_000,
            reduction_ratio_ppm: 4_000,
        };
        let before = spec.digest_hex().unwrap();
        let rendered = spec.render_node_config().unwrap();
        assert!(rendered.contains("inflation_amount = \"410958904100000000\""));
        assert!(rendered.contains("deflation_ratio_ppm = 996000"));
        assert!(rendered.contains("deflation_time_interval_secs = 2592000"));

        spec.economics.issuance.reduction.reduction_ratio_ppm = 10_000;
        assert_ne!(before, spec.digest_hex().unwrap());
    }

    #[test]
    fn economics_validation_requires_allocations_to_match_initial_supply() {
        let mut spec = valid_spec();
        spec.economics.issuance.initial_supply_na = "1000".to_owned();
        spec.economics.issuance.max_supply_na = Some("1000".to_owned());
        spec.economics.genesis_allocations = vec![GenesisAllocationSpec {
            address: "NULSexample".to_owned(),
            amount_na: "999".to_owned(),
            label: Some("treasury".to_owned()),
        }];
        let error = spec.validate().unwrap_err().to_string();
        assert!(error.contains("must equal initial_supply_na"));

        spec.economics.genesis_allocations[0].amount_na = "1000".to_owned();
        spec.validate().unwrap();
    }

    #[test]
    fn cross_chain_enablement_requires_explicit_peer_and_asset_mapping() {
        let mut spec = valid_spec();
        spec.cross_chain.enabled = true;
        let error = spec.validate().unwrap_err().to_string();
        assert!(error.contains("at least one peer validator set"));

        spec.cross_chain = valid_cross_chain_config();
        spec.cross_chain.asset_mappings.clear();
        let error = spec.validate().unwrap_err().to_string();
        assert!(error.contains("at least one explicit asset mapping"));
    }

    #[test]
    fn chainbox_renders_and_digests_cross_chain_configuration() {
        let mut spec = valid_spec();
        spec.cross_chain = valid_cross_chain_config();
        spec.validate().unwrap();

        let rendered = spec.render_node_config().unwrap();
        assert!(rendered.contains("[cross_chain]"));
        assert!(rendered.contains("enabled = true"));
        assert!(rendered.contains("[[cross_chain.peers]]"));
        assert!(rendered.contains("[[cross_chain.asset_mappings]]"));

        let manifest = spec.manifest().unwrap();
        assert!(manifest.cross_chain_enabled);
        assert_eq!(
            manifest.cross_chain_digest,
            spec.cross_chain_digest().unwrap()
        );

        let parsed: toml::Value = toml::from_str(&rendered).unwrap();
        let cross_chain = parsed.get("cross_chain").unwrap().clone();
        let parsed_config: CrossChainConfig = cross_chain.try_into().unwrap();
        assert_eq!(parsed_config, spec.cross_chain);
    }

    #[test]
    fn checkpoint_finality_requires_explicit_testnet_opt_in() {
        let mut spec = valid_spec();
        spec.cross_chain = valid_cross_chain_config();
        spec.cross_chain.peers[0].finality = FinalityConsensus::PocCheckpoint;
        let error = spec.validate().unwrap_err().to_string();
        assert!(error.contains("allow_checkpoint_finality_testnet=true"));

        spec.cross_chain.allow_checkpoint_finality_testnet = true;
        spec.validate().unwrap();
    }

    include!("economics_regression_tests.rs");
    include!("poc_spec_tests.rs");
}
