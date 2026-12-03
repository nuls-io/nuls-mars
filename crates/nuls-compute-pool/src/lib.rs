//! Compute pool and edge provider coordination core.
//!
//! Provider registration, available-VRAM assignment checks, blacklist backoff,
//! share accounting, and PPLNS reward splitting remain deterministic. Runtime
//! coordinator mutations can be persisted through an atomic Redb-backed store;
//! the in-memory store is reserved for experiments and tests.

use std::collections::HashMap;

use nuls_core::{Address, NulsHash};
use thiserror::Error;

mod coordinator_store;

#[cfg(test)]
pub(crate) use coordinator_store::{coordinator_wal_key, COORDINATOR_REDB_COLUMN_FAMILY};
pub use coordinator_store::{
    CoordinatorPersistenceDomain, CoordinatorReplicationAvailability,
    CoordinatorReplicationProgress, CoordinatorReplicationSource,
    CoordinatorStateStoreAvailability, RedbCoordinatorStateStore,
    COORDINATOR_REPLICATION_PROGRESS_VERSION, MAX_COORDINATOR_CHECKPOINT_BYTES,
    MAX_COORDINATOR_WAL_BATCH_ENTRIES, MAX_COORDINATOR_WAL_ENTRIES,
    MAX_COORDINATOR_WAL_RECORD_BYTES,
};

pub type Result<T> = std::result::Result<T, ComputePoolError>;

pub const PROVIDER_REGISTRATION_STAKE: u128 = 100_000_000_000_000;
pub const VRAM_OVERHEAD_MB: u32 = 512;
pub const VRAM_SAFETY_MARGIN_BPS: u16 = 1_000;
pub const BPS_SCALE: u32 = 10_000;
pub const BENCHMARK_TOLERANCE_BPS: u16 = 3_000;
pub const BLACKLIST_INITIAL_TTL_SECS: u64 = 300;
pub const BLACKLIST_MAX_TTL_SECS: u64 = 86_400;
pub const BLACKLIST_RESET_AFTER_SECS: u64 = 7 * 24 * 60 * 60;
pub const PPLNS_WINDOW_EPOCHS: u64 = 10;
pub const PPM_SCALE: u128 = 1_000_000;
pub const SHARE_WEIGHT_DECAY_PPM: u128 = 998_000;
pub const DEFAULT_BASE_TIMEOUT_MS: u64 = 30_000;
pub const DEFAULT_MAX_SPECULATIVE_REPLICAS: u8 = 2;
pub const CIRCUIT_BREAKER_FAILURE_THRESHOLD: u8 = 3;
pub const DEFAULT_TIER01_RESPONSE_WINDOW_BLOCKS: u64 = 10;
pub const DEFAULT_TIER2_RESPONSE_WINDOW_BLOCKS: u64 = 8;
pub const DEFAULT_TIER34_RESPONSE_WINDOW_BLOCKS: u64 = 5;
pub const PERFORMANCE_LATENCY_WINDOW: usize = 100;
pub const ACTIVATION_SPOT_CHECK_RATE_PERCENT: u8 = 5;
pub const ACTIVATION_HASH_DOMAIN: &[u8] = b"NULS-MARS-ACTIVATION-CHECKPOINT-v1";
pub const ACTIVATION_SPOT_CHECK_DOMAIN: &[u8] = b"NULS-MARS-ACTIVATION-SPOT-CHECK-v1";
pub const AGGREGATED_COMPUTE_PROOF_HASH_DOMAIN: &[u8] =
    b"NULS-MARS-AGGREGATED-COMPUTE-PROOF-HASH-v1";
pub const COMPUTE_PROOF_ID_DOMAIN: &[u8] = b"NULS-MARS-COMPUTE-PROOF-ID-v1";
pub const SETTLEMENT_MERKLE_DOMAIN: &[u8] = b"NULS-MARS-SETTLEMENT-MERKLE-v1";
pub const CANONICAL_FP16_MANTISSA_MASK: u16 = 0x03ff;
pub const CANONICAL_FP16_MANTISSA_KEEP_BITS: u8 = 8;
pub const CANONICAL_FP16_TRUNCATE_BITS: u8 = 10 - CANONICAL_FP16_MANTISSA_KEEP_BITS;
pub const MODEL_WEIGHT_HASH_DOMAIN: &[u8] = b"NULS-MARS-MODEL-WEIGHT-v1";
pub const MODEL_PRELOAD_RATE_LIMIT_PER_HOUR: u8 = 3;
pub const MODEL_PRELOAD_WINDOW_SECS: u64 = 60 * 60;
pub const COMPUTE_POOL_NA_PER_NULS: u128 = 1_000_000_000_000;
pub const MIN_PROVIDER_REWARD_PER_EPOCH: u128 = 10_000_000_000;
pub const BOOTSTRAP_REWARD_MULTIPLIER: u128 = 2;
pub const BOOTSTRAP_PERIOD_BLOCKS: u64 = 15_552_000;
pub const ROI_MONTHLY_EPOCHS: u64 = 30;
pub const DEFAULT_PROVIDER_FAILOVER_DELAY_SECS: u64 = 10;
pub const DEFAULT_WAL_REPLICATION_BATCH_ENTRIES: usize = 256;
pub const REQUIRED_PERSISTENCE_TABLES: [&str; 7] = [
    "providers",
    "active_challenges",
    "partial_results",
    "share_history",
    "pending_rewards",
    "provider_performance",
    "blacklist",
];
pub const COMPUTE_POOL_SQLITE_SCHEMA: &str = r#"
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;

CREATE TABLE IF NOT EXISTS providers (
    provider_id BLOB PRIMARY KEY,
    owner_address BLOB NOT NULL,
    endpoint TEXT NOT NULL,
    backend TEXT NOT NULL,
    device_name TEXT NOT NULL,
    gpu_count INTEGER NOT NULL,
    total_vram_mb INTEGER NOT NULL,
    current_vram_usage_mb INTEGER NOT NULL,
    fp16_tflops_x100 INTEGER NOT NULL,
    tier TEXT NOT NULL,
    status TEXT NOT NULL,
    total_accepted_shares INTEGER DEFAULT 0,
    total_settled_reward TEXT DEFAULT '0',
    stake_amount TEXT NOT NULL,
    last_heartbeat_height INTEGER NOT NULL,
    last_rebenchmark_epoch INTEGER NOT NULL,
    registered_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS active_challenges (
    challenge_id BLOB PRIMARY KEY,
    pending_partitions TEXT NOT NULL,
    assigned_providers TEXT NOT NULL,
    assigned_height INTEGER NOT NULL,
    deadline_height INTEGER NOT NULL,
    timeout_ms INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS partial_results (
    challenge_id BLOB NOT NULL,
    partition_id INTEGER NOT NULL,
    provider_id BLOB NOT NULL,
    result_hash BLOB NOT NULL,
    intermediate_hashes TEXT NOT NULL,
    row_range_start INTEGER NOT NULL,
    row_range_end INTEGER NOT NULL,
    computation_time_ms INTEGER NOT NULL,
    received_at INTEGER NOT NULL,
    PRIMARY KEY (challenge_id, partition_id)
);

CREATE TABLE IF NOT EXISTS share_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    provider_id BLOB NOT NULL,
    task_id BLOB NOT NULL,
    block_height INTEGER NOT NULL,
    epoch INTEGER NOT NULL,
    share_weight INTEGER NOT NULL,
    challenge_difficulty INTEGER NOT NULL,
    accepted INTEGER NOT NULL,
    submitted_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_share_provider ON share_history(provider_id);
CREATE INDEX IF NOT EXISTS idx_share_height ON share_history(block_height);

CREATE TABLE IF NOT EXISTS pending_rewards (
    provider_id BLOB NOT NULL,
    epoch INTEGER NOT NULL,
    amount TEXT NOT NULL,
    PRIMARY KEY (provider_id, epoch)
);

CREATE TABLE IF NOT EXISTS provider_performance (
    provider_id BLOB PRIMARY KEY,
    avg_latency_ms INTEGER DEFAULT 0,
    p99_latency_ms INTEGER DEFAULT 0,
    success_rate_bps INTEGER DEFAULT 10000,
    composite_score INTEGER DEFAULT 0,
    consecutive_failures INTEGER DEFAULT 0,
    circuit_open INTEGER DEFAULT 0,
    total_tasks_completed INTEGER DEFAULT 0,
    last_updated_epoch INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS blacklist (
    provider_id BLOB PRIMARY KEY,
    consecutive_blacklists INTEGER DEFAULT 1,
    blacklisted_at INTEGER NOT NULL,
    ttl_secs INTEGER NOT NULL,
    reason TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS coordinator_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"#;

pub type ProviderId = [u8; NulsHash::LENGTH];
pub type TaskId = [u8; NulsHash::LENGTH];

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ComputePoolError {
    #[error("stake amount {actual} is below provider registration minimum {minimum}")]
    InsufficientRegistrationStake { actual: u128, minimum: u128 },
    #[error("benchmark is outside tolerance: claimed {claimed}, measured {measured}, tolerance bps {tolerance_bps}")]
    BenchmarkOutOfRange {
        claimed: u64,
        measured: u64,
        tolerance_bps: u16,
    },
    #[error("hardware TFLOPS claim {hardware_claimed} does not match benchmark claim {benchmark_claimed}")]
    HardwareBenchmarkMismatch {
        hardware_claimed: u64,
        benchmark_claimed: u64,
    },
    #[error("provider is already registered")]
    ProviderAlreadyRegistered,
    #[error("provider was not found")]
    ProviderNotFound,
    #[error("provider is blacklisted")]
    ProviderBlacklisted,
    #[error("no idle provider satisfies the task requirements")]
    NoIdleProviders,
    #[error("provider has insufficient allocatable VRAM: required {required_mb}MB, available {available_mb}MB")]
    InsufficientVram { required_mb: u32, available_mb: u32 },
    #[error("task is already assigned")]
    TaskAlreadyAssigned,
    #[error("task was not assigned")]
    TaskNotAssigned,
    #[error("provider is not assigned to this task")]
    ProviderNotAssignedToTask,
    #[error("provider circuit breaker is open")]
    CircuitBreakerOpen,
    #[error("model distribution is not allowed for license {license_type:?} with policy {policy:?} in {mode:?} mode")]
    ModelDistributionNotAllowed {
        license_type: ModelLicenseType,
        policy: ModelDistributionPolicy,
        mode: ModelExecutionMode,
    },
    #[error("model source is not trusted: {0}")]
    UntrustedModelSource(String),
    #[error("model hash mismatch: expected {expected:?}, actual {actual:?}")]
    ModelHashMismatch {
        expected: [u8; NulsHash::LENGTH],
        actual: [u8; NulsHash::LENGTH],
    },
    #[error("model shard hash is missing for shard {0}")]
    MissingShardHash(u32),
    #[error("model preload rate limit exceeded: limit {limit} per {window_secs}s")]
    ModelPreloadRateLimited { limit: u8, window_secs: u64 },
    #[error("model partition already exists")]
    ModelAlreadyPartitioned,
    #[error("model partition was not found")]
    ModelPartitionNotFound,
    #[error("invalid model partition: {0}")]
    InvalidModelPartition(String),
    #[error("inference request already exists")]
    InferenceRequestAlreadyExists,
    #[error("inference request was not found")]
    InferenceRequestNotFound,
    #[error("inference shard was not found")]
    InferenceShardNotFound,
    #[error("invalid aggregated compute proof: {0}")]
    InvalidAggregatedProof(String),
    #[error("invalid settlement merkle proof: {0}")]
    InvalidSettlementProof(String),
    #[error("activation checkpoint validation failed: {0:?}")]
    ActivationValidationFailed(ActivationRejectReason),
    #[error("activation hash does not match tensor bytes")]
    ActivationHashMismatch,
    #[error("canonical FP16 byte buffer length {0} is not even")]
    InvalidFp16BufferLength(usize),
    #[error("coordinator persistence error: {0}")]
    PersistenceError(String),
    #[error("coordinator persistence commit is indeterminate and requires restart: {0}")]
    PersistenceIndeterminate(String),
    #[error("invalid share")]
    InvalidShare,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendType {
    Cpu,
    Cuda,
    Metal,
    Rocm,
    Other(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HardwareTier {
    Tier0Cpu,
    Tier1EntryGpu,
    Tier2MidGpu,
    Tier3HighGpu,
    Tier4MultiGpu,
}

impl HardwareTier {
    pub fn from_claim(fp16_tflops_x100: u64, total_vram_mb: u32, backend: &BackendType) -> Self {
        if matches!(backend, BackendType::Cpu) {
            return Self::Tier0Cpu;
        }

        let compute_tier = match fp16_tflops_x100 {
            0..=199 => Self::Tier0Cpu,
            200..=499 => Self::Tier1EntryGpu,
            500..=1_999 => Self::Tier2MidGpu,
            2_000..=7_999 => Self::Tier3HighGpu,
            _ => Self::Tier4MultiGpu,
        };
        let vram_tier = match total_vram_mb {
            0..=8_191 => Self::Tier0Cpu,
            8_192..=16_383 => Self::Tier1EntryGpu,
            16_384..=24_575 => Self::Tier2MidGpu,
            24_576..=81_919 => Self::Tier3HighGpu,
            _ => Self::Tier4MultiGpu,
        };

        compute_tier.min(vram_tier)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwareInfo {
    pub backend: BackendType,
    pub device_name: String,
    pub gpu_count: u8,
    pub total_vram_mb: u32,
    pub current_vram_usage_mb: u32,
    pub fp16_tflops_x100: u64,
}

impl HardwareInfo {
    pub fn new(
        backend: BackendType,
        device_name: impl Into<String>,
        gpu_count: u8,
        total_vram_mb: u32,
        current_vram_usage_mb: u32,
        fp16_tflops_x100: u64,
    ) -> Self {
        Self {
            backend,
            device_name: device_name.into(),
            gpu_count,
            total_vram_mb,
            current_vram_usage_mb: current_vram_usage_mb.min(total_vram_mb),
            fp16_tflops_x100,
        }
    }

    pub fn tier(&self) -> HardwareTier {
        HardwareTier::from_claim(self.fp16_tflops_x100, self.total_vram_mb, &self.backend)
    }

    pub fn available_vram_mb(&self) -> u32 {
        self.total_vram_mb
            .saturating_sub(self.current_vram_usage_mb)
    }

    pub fn allocatable_vram_mb(&self) -> u32 {
        let after_overhead = self.available_vram_mb().saturating_sub(VRAM_OVERHEAD_MB);
        after_overhead.saturating_mul(BPS_SCALE - u32::from(VRAM_SAFETY_MARGIN_BPS)) / BPS_SCALE
    }

    pub fn can_allocate(&self, required_vram_mb: u32) -> bool {
        self.allocatable_vram_mb() >= required_vram_mb
    }

    pub fn update_current_vram_usage(&mut self, current_vram_usage_mb: u32) {
        self.current_vram_usage_mb = current_vram_usage_mb.min(self.total_vram_mb);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoiEstimateInput {
    pub hardware_tier: HardwareTier,
    pub provider_tflops_x100: u64,
    pub pool_tflops_x100: u64,
    pub epoch_reward_na: u128,
    pub monthly_inference_tip_min_na: u128,
    pub monthly_inference_tip_max_na: u128,
    pub monthly_power_cost_cents: u64,
    pub nuls_price_cents: u64,
    pub current_block: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoiEstimate {
    pub compute_share_ppm: u32,
    pub bootstrap_multiplier: u128,
    pub monthly_mining_reward_na: u128,
    pub monthly_inference_tip_min_na: u128,
    pub monthly_inference_tip_max_na: u128,
    pub monthly_power_cost_na: u128,
    pub monthly_net_low_na: u128,
    pub monthly_net_high_na: u128,
}

pub fn calculate_provider_epoch_reward(
    base_reward_na: u128,
    provider_tier: HardwareTier,
    current_block: u64,
) -> u128 {
    let reward = base_reward_na.max(MIN_PROVIDER_REWARD_PER_EPOCH);
    if is_bootstrap_eligible(provider_tier, current_block) {
        reward.saturating_mul(BOOTSTRAP_REWARD_MULTIPLIER)
    } else {
        reward
    }
}

pub fn is_bootstrap_eligible(provider_tier: HardwareTier, current_block: u64) -> bool {
    current_block < BOOTSTRAP_PERIOD_BLOCKS && provider_tier <= HardwareTier::Tier2MidGpu
}

pub fn estimate_monthly_roi(input: RoiEstimateInput) -> RoiEstimate {
    let compute_share_ppm = if input.pool_tflops_x100 == 0 {
        0
    } else {
        (u128::from(input.provider_tflops_x100).saturating_mul(PPM_SCALE)
            / u128::from(input.pool_tflops_x100))
        .min(u128::from(u32::MAX)) as u32
    };
    let base_epoch_reward_na = input
        .epoch_reward_na
        .saturating_mul(u128::from(input.provider_tflops_x100))
        / u128::from(input.pool_tflops_x100.max(1));
    let epoch_reward_na = calculate_provider_epoch_reward(
        base_epoch_reward_na,
        input.hardware_tier,
        input.current_block,
    );
    let monthly_mining_reward_na = epoch_reward_na.saturating_mul(u128::from(ROI_MONTHLY_EPOCHS));
    let monthly_power_cost_na = if input.nuls_price_cents == 0 {
        0
    } else {
        u128::from(input.monthly_power_cost_cents).saturating_mul(COMPUTE_POOL_NA_PER_NULS)
            / u128::from(input.nuls_price_cents)
    };
    let monthly_gross_low_na =
        monthly_mining_reward_na.saturating_add(input.monthly_inference_tip_min_na);
    let monthly_gross_high_na =
        monthly_mining_reward_na.saturating_add(input.monthly_inference_tip_max_na);

    RoiEstimate {
        compute_share_ppm,
        bootstrap_multiplier: if is_bootstrap_eligible(input.hardware_tier, input.current_block) {
            BOOTSTRAP_REWARD_MULTIPLIER
        } else {
            1
        },
        monthly_mining_reward_na,
        monthly_inference_tip_min_na: input.monthly_inference_tip_min_na,
        monthly_inference_tip_max_na: input.monthly_inference_tip_max_na,
        monthly_power_cost_na,
        monthly_net_low_na: monthly_gross_low_na.saturating_sub(monthly_power_cost_na),
        monthly_net_high_na: monthly_gross_high_na.saturating_sub(monthly_power_cost_na),
    }
}

pub fn compute_provider_id(owner: &Address, endpoint: &str) -> ProviderId {
    let mut bytes = Vec::with_capacity(owner.as_bytes().len() + endpoint.len());
    bytes.extend_from_slice(owner.as_bytes());
    bytes.extend_from_slice(endpoint.as_bytes());
    NulsHash::digest(bytes).into_bytes()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProviderBenchmark {
    pub claimed_tflops_x100: u64,
    pub measured_tflops_x100: u64,
    pub epoch: u64,
}

impl ProviderBenchmark {
    pub const fn new(claimed_tflops_x100: u64, measured_tflops_x100: u64, epoch: u64) -> Self {
        Self {
            claimed_tflops_x100,
            measured_tflops_x100,
            epoch,
        }
    }

    pub fn is_within_tolerance(&self) -> bool {
        if self.measured_tflops_x100 == 0 {
            return self.claimed_tflops_x100 == 0;
        }

        let measured = u128::from(self.measured_tflops_x100);
        let tolerance = u128::from(BENCHMARK_TOLERANCE_BPS);
        let min =
            measured.saturating_mul(u128::from(BPS_SCALE) - tolerance) / u128::from(BPS_SCALE);
        let max =
            measured.saturating_mul(u128::from(BPS_SCALE) + tolerance) / u128::from(BPS_SCALE);
        let claimed = u128::from(self.claimed_tflops_x100);
        (min..=max).contains(&claimed)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderStatus {
    Idle,
    Busy,
    Stale,
    Disconnected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProviderStats {
    pub accepted_shares: u64,
    pub rejected_shares: u64,
    pub completed_tasks: u64,
    pub failed_tasks: u64,
    pub ema_latency_ms: u64,
    pub consecutive_failures: u8,
}

impl ProviderStats {
    fn record_latency(&mut self, latency_ms: u64) {
        self.ema_latency_ms = if self.ema_latency_ms == 0 {
            latency_ms
        } else {
            (self.ema_latency_ms.saturating_mul(7) + latency_ms.saturating_mul(3)) / 10
        };
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipelineReliabilityConfig {
    pub base_timeout_ms: u64,
    pub adaptive_timeout: bool,
    pub speculative_execution: bool,
    pub max_speculative_replicas: u8,
    pub circuit_breaker_failure_threshold: u8,
}

impl Default for PipelineReliabilityConfig {
    fn default() -> Self {
        Self {
            base_timeout_ms: DEFAULT_BASE_TIMEOUT_MS,
            adaptive_timeout: true,
            speculative_execution: true,
            max_speculative_replicas: DEFAULT_MAX_SPECULATIVE_REPLICAS,
            circuit_breaker_failure_threshold: CIRCUIT_BREAKER_FAILURE_THRESHOLD,
        }
    }
}

impl PipelineReliabilityConfig {
    pub fn effective_replica_count(&self) -> usize {
        if self.speculative_execution {
            usize::from(self.max_speculative_replicas.max(1))
        } else {
            1
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TieredResponseWindowConfig {
    pub tier01_blocks: u64,
    pub tier2_blocks: u64,
    pub tier34_blocks: u64,
}

impl Default for TieredResponseWindowConfig {
    fn default() -> Self {
        Self {
            tier01_blocks: DEFAULT_TIER01_RESPONSE_WINDOW_BLOCKS,
            tier2_blocks: DEFAULT_TIER2_RESPONSE_WINDOW_BLOCKS,
            tier34_blocks: DEFAULT_TIER34_RESPONSE_WINDOW_BLOCKS,
        }
    }
}

impl TieredResponseWindowConfig {
    pub fn window_blocks_for_tier(&self, tier: HardwareTier) -> u64 {
        match tier {
            HardwareTier::Tier0Cpu | HardwareTier::Tier1EntryGpu => self.tier01_blocks,
            HardwareTier::Tier2MidGpu => self.tier2_blocks,
            HardwareTier::Tier3HighGpu | HardwareTier::Tier4MultiGpu => self.tier34_blocks,
        }
    }

    pub fn deadline_height(&self, assigned_height: u64, tier: HardwareTier) -> u64 {
        assigned_height.saturating_add(self.window_blocks_for_tier(tier))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevicePerformanceScore {
    pub provider_id: ProviderId,
    pub avg_latency_ms: u64,
    pub p99_latency_ms: u64,
    pub success_count: u64,
    pub failure_count: u64,
    pub success_rate_bps: u16,
    pub score: u64,
    pub consecutive_failures: u8,
    pub circuit_open: bool,
    recent_latency_ms: Vec<u64>,
}

impl DevicePerformanceScore {
    pub fn new(provider_id: ProviderId) -> Self {
        Self {
            provider_id,
            avg_latency_ms: 0,
            p99_latency_ms: 0,
            success_count: 0,
            failure_count: 0,
            success_rate_bps: 10_000,
            score: 10_000_000,
            consecutive_failures: 0,
            circuit_open: false,
            recent_latency_ms: Vec::new(),
        }
    }

    pub fn record_success(&mut self, latency_ms: Option<u64>) {
        self.success_count = self.success_count.saturating_add(1);
        self.consecutive_failures = 0;
        self.circuit_open = false;
        if let Some(latency_ms) = latency_ms {
            self.avg_latency_ms = if self.avg_latency_ms == 0 {
                latency_ms
            } else {
                (self.avg_latency_ms.saturating_mul(9) + latency_ms) / 10
            };
            self.recent_latency_ms.push(latency_ms);
            if self.recent_latency_ms.len() > PERFORMANCE_LATENCY_WINDOW {
                self.recent_latency_ms.remove(0);
            }
            self.p99_latency_ms = percentile_latency(&self.recent_latency_ms, 99);
        }
        self.update_score();
    }

    pub fn record_failure(&mut self, circuit_breaker_failure_threshold: u8) {
        self.failure_count = self.failure_count.saturating_add(1);
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if self.consecutive_failures >= circuit_breaker_failure_threshold {
            self.circuit_open = true;
        }
        self.update_score();
    }

    pub fn reset_circuit(&mut self) {
        self.consecutive_failures = 0;
        self.circuit_open = false;
        self.update_score();
    }

    pub fn adaptive_timeout_ms(&self, base_timeout_ms: u64) -> u64 {
        if self.p99_latency_ms == 0 {
            base_timeout_ms
        } else {
            base_timeout_ms.max(self.p99_latency_ms.saturating_mul(2))
        }
    }

    fn update_score(&mut self) {
        let total = self.success_count.saturating_add(self.failure_count);
        self.success_rate_bps = self
            .success_count
            .saturating_mul(u64::from(BPS_SCALE))
            .checked_div(total)
            .unwrap_or(10_000)
            .min(10_000) as u16;
        let latency = self.avg_latency_ms.max(1);
        let base_score = u64::from(self.success_rate_bps).saturating_mul(1_000_000) / latency;
        self.score = if self.circuit_open { 0 } else { base_score };
    }
}

fn percentile_latency(samples: &[u64], percentile: u8) -> u64 {
    if samples.is_empty() {
        return 0;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let percentile = usize::from(percentile.min(100));
    let index =
        (sorted.len().saturating_mul(percentile).saturating_add(99) / 100).saturating_sub(1);
    sorted[index.min(sorted.len() - 1)]
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredProvider {
    pub provider_id: ProviderId,
    pub owner: Address,
    pub endpoint: String,
    pub stake_amount: u128,
    pub hardware: HardwareInfo,
    pub tier: HardwareTier,
    pub status: ProviderStatus,
    pub last_heartbeat_height: u64,
    pub assigned_tasks: Vec<TaskId>,
    pub stats: ProviderStats,
    pub last_benchmark_epoch: u64,
}

impl RegisteredProvider {
    pub fn load(&self) -> usize {
        self.assigned_tasks.len()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComputeTask {
    pub task_id: TaskId,
    pub challenge_hash: NulsHash,
    pub required_vram_mb: u32,
    pub difficulty: u64,
    pub created_height: u64,
    pub partition_index: u32,
    pub partition_count: u32,
}

impl ComputeTask {
    pub fn new(
        challenge_hash: NulsHash,
        required_vram_mb: u32,
        difficulty: u64,
        created_height: u64,
        partition_index: u32,
        partition_count: u32,
    ) -> Self {
        let mut bytes = Vec::with_capacity(32 + 4 + 8 + 8 + 4 + 4);
        bytes.extend_from_slice(challenge_hash.as_bytes());
        bytes.extend_from_slice(&required_vram_mb.to_le_bytes());
        bytes.extend_from_slice(&difficulty.to_le_bytes());
        bytes.extend_from_slice(&created_height.to_le_bytes());
        bytes.extend_from_slice(&partition_index.to_le_bytes());
        bytes.extend_from_slice(&partition_count.to_le_bytes());
        Self {
            task_id: NulsHash::digest(bytes).into_bytes(),
            challenge_hash,
            required_vram_mb,
            difficulty,
            created_height,
            partition_index,
            partition_count,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskAssignment {
    pub task_id: TaskId,
    pub provider_id: ProviderId,
    pub assigned_height: u64,
    pub deadline_height: u64,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActiveTaskMetadata {
    pub task: ComputeTask,
    pub min_tier: HardwareTier,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskReassignmentReason {
    ProviderDisconnected,
    DeadlineApproaching,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskReassignment {
    pub task_id: TaskId,
    pub partition_index: u32,
    pub from_provider_id: ProviderId,
    pub to_provider_id: ProviderId,
    pub reason: TaskReassignmentReason,
    pub assigned_height: u64,
    pub deadline_height: u64,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskReassignmentOutcome {
    Reassigned(TaskReassignment),
    NoCandidate {
        task_id: TaskId,
        partition_index: u32,
        from_provider_id: ProviderId,
        reason: TaskReassignmentReason,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Share {
    pub provider_id: ProviderId,
    pub task_id: TaskId,
    pub epoch: u64,
    pub height: u64,
    pub difficulty: u64,
    pub accepted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModelDistributionPolicy {
    OpenSource,
    PreloadFromSource {
        source_url: String,
        expected_hash: [u8; NulsHash::LENGTH],
    },
    EncryptedTransfer {
        encryption_key_id: [u8; NulsHash::LENGTH],
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelLicenseType {
    FullyOpen,
    RestrictedOpen,
    Proprietary,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelExecutionMode {
    Solo,
    Pool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelSecurityConfig {
    pub distribution_policy: ModelDistributionPolicy,
    pub license_type: ModelLicenseType,
    pub weight_hash: [u8; NulsHash::LENGTH],
    pub shard_hashes: HashMap<u32, [u8; NulsHash::LENGTH]>,
    pub trusted_sources: Vec<String>,
    pub max_cache_duration_secs: u64,
    pub require_tee: bool,
    pub preload_rate_limit_per_hour: u8,
}

impl ModelSecurityConfig {
    pub fn new(
        distribution_policy: ModelDistributionPolicy,
        license_type: ModelLicenseType,
        weight_hash: [u8; NulsHash::LENGTH],
    ) -> Self {
        Self {
            distribution_policy,
            license_type,
            weight_hash,
            shard_hashes: HashMap::new(),
            trusted_sources: Vec::new(),
            max_cache_duration_secs: MODEL_PRELOAD_WINDOW_SECS,
            require_tee: false,
            preload_rate_limit_per_hour: MODEL_PRELOAD_RATE_LIMIT_PER_HOUR,
        }
    }

    pub fn validate_distribution(&self, mode: ModelExecutionMode) -> Result<()> {
        if self.license_type == ModelLicenseType::Proprietary && mode == ModelExecutionMode::Pool {
            return Err(ComputePoolError::ModelDistributionNotAllowed {
                license_type: self.license_type,
                policy: self.distribution_policy.clone(),
                mode,
            });
        }

        if let ModelDistributionPolicy::PreloadFromSource {
            source_url,
            expected_hash,
        } = &self.distribution_policy
        {
            if !self
                .trusted_sources
                .iter()
                .any(|source| source == source_url)
            {
                return Err(ComputePoolError::UntrustedModelSource(source_url.clone()));
            }
            if *expected_hash != self.weight_hash {
                return Err(ComputePoolError::ModelHashMismatch {
                    expected: self.weight_hash,
                    actual: *expected_hash,
                });
            }
        }

        Ok(())
    }

    pub fn validate_weight_bytes(&self, weights: &[u8]) -> Result<()> {
        let actual = model_weight_hash(weights);
        if actual != self.weight_hash {
            return Err(ComputePoolError::ModelHashMismatch {
                expected: self.weight_hash,
                actual,
            });
        }
        Ok(())
    }

    pub fn validate_shard_bytes(&self, shard_id: u32, shard_weights: &[u8]) -> Result<()> {
        let expected = self
            .shard_hashes
            .get(&shard_id)
            .copied()
            .ok_or(ComputePoolError::MissingShardHash(shard_id))?;
        let actual = model_weight_hash(shard_weights);
        if actual != expected {
            return Err(ComputePoolError::ModelHashMismatch { expected, actual });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default)]
pub struct ModelPreloadRateLimiter {
    attempts: HashMap<(ProviderId, [u8; NulsHash::LENGTH]), Vec<u64>>,
}

impl ModelPreloadRateLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_preload_attempt(
        &mut self,
        provider_id: ProviderId,
        model_hash: [u8; NulsHash::LENGTH],
        now_secs: u64,
        limit_per_hour: u8,
    ) -> Result<()> {
        let attempts = self.attempts.entry((provider_id, model_hash)).or_default();
        attempts.retain(|attempted_at| {
            now_secs.saturating_sub(*attempted_at) < MODEL_PRELOAD_WINDOW_SECS
        });
        if attempts.len() >= usize::from(limit_per_hour) {
            return Err(ComputePoolError::ModelPreloadRateLimited {
                limit: limit_per_hour,
                window_secs: MODEL_PRELOAD_WINDOW_SECS,
            });
        }
        attempts.push(now_secs);
        Ok(())
    }

    pub fn attempts_in_window(
        &self,
        provider_id: &ProviderId,
        model_hash: &[u8; NulsHash::LENGTH],
        now_secs: u64,
    ) -> usize {
        self.attempts
            .get(&(*provider_id, *model_hash))
            .map_or(0, |attempts| {
                attempts
                    .iter()
                    .filter(|attempted_at| {
                        now_secs.saturating_sub(**attempted_at) < MODEL_PRELOAD_WINDOW_SECS
                    })
                    .count()
            })
    }
}

pub fn model_weight_hash(weights: &[u8]) -> [u8; NulsHash::LENGTH] {
    let mut bytes = Vec::with_capacity(MODEL_WEIGHT_HASH_DOMAIN.len() + 8 + weights.len());
    bytes.extend_from_slice(MODEL_WEIGHT_HASH_DOMAIN);
    bytes.extend_from_slice(&(weights.len() as u64).to_le_bytes());
    bytes.extend_from_slice(weights);
    NulsHash::digest(bytes).into_bytes()
}

pub fn canonicalize_fp16_bits(bits: u16) -> u16 {
    if bits & !0x8000 == 0 {
        return 0;
    }

    let exponent = bits & 0x7c00;
    let mantissa = bits & CANONICAL_FP16_MANTISSA_MASK;
    if exponent == 0x7c00 && mantissa != 0 {
        return 0x7e00;
    }

    bits & !((1u16 << CANONICAL_FP16_TRUNCATE_BITS) - 1)
}

pub fn canonicalize_fp16_bytes(bytes: &mut [u8]) -> Result<()> {
    if !bytes.len().is_multiple_of(2) {
        return Err(ComputePoolError::InvalidFp16BufferLength(bytes.len()));
    }

    for chunk in bytes.chunks_exact_mut(2) {
        let bits = u16::from_le_bytes([chunk[0], chunk[1]]);
        let canonical = canonicalize_fp16_bits(bits).to_le_bytes();
        chunk[0] = canonical[0];
        chunk[1] = canonical[1];
    }
    Ok(())
}

pub fn canonical_fp16_bits_from_f32(value: f32) -> u16 {
    canonicalize_fp16_bits(f32_to_fp16_bits(value))
}

pub fn canonical_fp16_tensor_bytes(tensor: &[f32]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(tensor.len() * 2);
    for value in tensor {
        bytes.extend_from_slice(&canonical_fp16_bits_from_f32(*value).to_le_bytes());
    }
    bytes
}

fn f32_to_fp16_bits(value: f32) -> u16 {
    let bits = value.to_bits();
    let sign = ((bits >> 16) & 0x8000) as u16;
    let exponent = ((bits >> 23) & 0xff) as i32;
    let mantissa = bits & 0x7f_ffff;

    if exponent == 0xff {
        if mantissa == 0 {
            return sign | 0x7c00;
        }
        return sign | 0x7e00;
    }

    let half_exponent = exponent - 127 + 15;
    if half_exponent >= 0x1f {
        return sign | 0x7c00;
    }
    if half_exponent <= 0 {
        if half_exponent < -10 {
            return sign;
        }

        let mantissa_with_hidden_bit = mantissa | 0x80_0000;
        let shift = (14 - half_exponent) as u32;
        let mut half_mantissa = (mantissa_with_hidden_bit >> shift) as u16;
        let remainder = mantissa_with_hidden_bit & ((1u32 << shift) - 1);
        let halfway = 1u32 << (shift - 1);
        if remainder > halfway || (remainder == halfway && (half_mantissa & 1) == 1) {
            half_mantissa = half_mantissa.saturating_add(1);
        }
        return sign | half_mantissa;
    }

    let mut half_exponent = half_exponent as u16;
    let mut half_mantissa = (mantissa >> 13) as u16;
    let remainder = mantissa & 0x1fff;
    if remainder > 0x1000 || (remainder == 0x1000 && (half_mantissa & 1) == 1) {
        half_mantissa = half_mantissa.saturating_add(1);
        if half_mantissa == 0x0400 {
            half_mantissa = 0;
            half_exponent = half_exponent.saturating_add(1);
            if half_exponent >= 0x1f {
                return sign | 0x7c00;
            }
        }
    }

    sign | (half_exponent << 10) | half_mantissa
}

#[derive(Debug, Clone, PartialEq)]
pub struct ActivationCheckpoint {
    pub stage_id: u32,
    pub activation_hash: [u8; NulsHash::LENGTH],
    pub tensor_stats: TensorStats,
}

impl ActivationCheckpoint {
    pub fn from_tensor(stage_id: u32, tensor: &[f32]) -> Self {
        Self {
            stage_id,
            activation_hash: activation_hash(stage_id, tensor),
            tensor_stats: TensorStats::from_tensor(tensor),
        }
    }

    pub fn verify_tensor(&self, tensor: &[f32]) -> bool {
        self.activation_hash == activation_hash(self.stage_id, tensor)
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TensorStats {
    pub element_count: u32,
    pub mean: f32,
    pub variance: f32,
    pub min: f32,
    pub max: f32,
    pub nan_count: u32,
    pub inf_count: u32,
}

impl TensorStats {
    pub fn from_tensor(tensor: &[f32]) -> Self {
        let mut finite_count = 0u32;
        let mut nan_count = 0u32;
        let mut inf_count = 0u32;
        let mut sum = 0f64;
        let mut min = f32::INFINITY;
        let mut max = f32::NEG_INFINITY;

        for value in tensor {
            if value.is_nan() {
                nan_count = nan_count.saturating_add(1);
            } else if value.is_infinite() {
                inf_count = inf_count.saturating_add(1);
            } else {
                finite_count = finite_count.saturating_add(1);
                sum += f64::from(*value);
                min = min.min(*value);
                max = max.max(*value);
            }
        }

        if finite_count == 0 {
            return Self {
                element_count: tensor.len().min(u32::MAX as usize) as u32,
                mean: 0.0,
                variance: 0.0,
                min: 0.0,
                max: 0.0,
                nan_count,
                inf_count,
            };
        }

        let mean = sum / f64::from(finite_count);
        let mut squared_error = 0f64;
        for value in tensor.iter().copied().filter(|value| value.is_finite()) {
            let delta = f64::from(value) - mean;
            squared_error += delta * delta;
        }
        let variance = squared_error / f64::from(finite_count);

        Self {
            element_count: tensor.len().min(u32::MAX as usize) as u32,
            mean: mean as f32,
            variance: variance as f32,
            min,
            max,
            nan_count,
            inf_count,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ActivationValidationPolicy {
    pub min_variance: f32,
    pub max_variance: f32,
    pub max_abs_mean: f32,
    pub max_abs_value: f32,
    pub spot_check_rate_percent: u8,
}

impl Default for ActivationValidationPolicy {
    fn default() -> Self {
        Self {
            min_variance: 0.0,
            max_variance: 1_000_000.0,
            max_abs_mean: 100_000.0,
            max_abs_value: 1_000_000.0,
            spot_check_rate_percent: ACTIVATION_SPOT_CHECK_RATE_PERCENT,
        }
    }
}

impl ActivationValidationPolicy {
    pub fn validate_checkpoint(&self, checkpoint: &ActivationCheckpoint) -> ActivationValidation {
        let stats = checkpoint.tensor_stats;
        if stats.element_count == 0 {
            return ActivationValidation::Rejected(ActivationRejectReason::EmptyTensor);
        }
        if stats.nan_count > 0 || stats.inf_count > 0 {
            return ActivationValidation::Rejected(ActivationRejectReason::NonFiniteValue);
        }
        if !stats.mean.is_finite()
            || !stats.variance.is_finite()
            || !stats.min.is_finite()
            || !stats.max.is_finite()
        {
            return ActivationValidation::Rejected(ActivationRejectReason::NonFiniteValue);
        }
        if stats.variance < self.min_variance || stats.variance > self.max_variance {
            return ActivationValidation::Rejected(ActivationRejectReason::VarianceOutOfRange);
        }
        if stats.mean.abs() > self.max_abs_mean {
            return ActivationValidation::Rejected(ActivationRejectReason::MeanOutOfRange);
        }
        if stats.min < -self.max_abs_value
            || stats.max > self.max_abs_value
            || stats.min > stats.max
        {
            return ActivationValidation::Rejected(ActivationRejectReason::ValueOutOfRange);
        }
        ActivationValidation::Accepted
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivationValidation {
    Accepted,
    Rejected(ActivationRejectReason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivationRejectReason {
    EmptyTensor,
    NonFiniteValue,
    VarianceOutOfRange,
    MeanOutOfRange,
    ValueOutOfRange,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivationArbitrationDecision {
    MatchingCheckpoints,
    OriginalConfirmed,
    ChallengerConfirmed,
    Inconclusive,
}

pub fn activation_hash(stage_id: u32, tensor: &[f32]) -> [u8; NulsHash::LENGTH] {
    let tensor_bytes = canonical_fp16_tensor_bytes(tensor);
    let mut bytes = Vec::with_capacity(ACTIVATION_HASH_DOMAIN.len() + 4 + 8 + tensor_bytes.len());
    bytes.extend_from_slice(ACTIVATION_HASH_DOMAIN);
    bytes.extend_from_slice(&stage_id.to_le_bytes());
    bytes.extend_from_slice(&(tensor.len() as u64).to_le_bytes());
    bytes.extend_from_slice(&tensor_bytes);
    NulsHash::digest(bytes).into_bytes()
}

pub fn should_spot_check_activation(
    seed: NulsHash,
    provider_id: &ProviderId,
    checkpoint: &ActivationCheckpoint,
    rate_percent: u8,
) -> bool {
    let rate_percent = rate_percent.min(100);
    if rate_percent == 0 {
        return false;
    }
    if rate_percent == 100 {
        return true;
    }

    let mut bytes = Vec::with_capacity(ACTIVATION_SPOT_CHECK_DOMAIN.len() + 32 + 32 + 4 + 32);
    bytes.extend_from_slice(ACTIVATION_SPOT_CHECK_DOMAIN);
    bytes.extend_from_slice(seed.as_bytes());
    bytes.extend_from_slice(provider_id);
    bytes.extend_from_slice(&checkpoint.stage_id.to_le_bytes());
    bytes.extend_from_slice(&checkpoint.activation_hash);
    let digest = NulsHash::digest(bytes).into_bytes();
    let draw = u64::from_le_bytes(digest[0..8].try_into().expect("digest slice length")) % 100;
    draw < u64::from(rate_percent)
}

pub fn arbitrate_activation_checkpoints(
    original: &ActivationCheckpoint,
    challenger: &ActivationCheckpoint,
    arbiter: &ActivationCheckpoint,
) -> ActivationArbitrationDecision {
    if original.activation_hash == challenger.activation_hash {
        ActivationArbitrationDecision::MatchingCheckpoints
    } else if arbiter.activation_hash == original.activation_hash {
        ActivationArbitrationDecision::OriginalConfirmed
    } else if arbiter.activation_hash == challenger.activation_hash {
        ActivationArbitrationDecision::ChallengerConfirmed
    } else {
        ActivationArbitrationDecision::Inconclusive
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartitionProof {
    pub partition_id: u32,
    pub provider_id: ProviderId,
    pub row_range: (u32, u32),
    pub result_hash: [u8; NulsHash::LENGTH],
    pub intermediate_hashes: Vec<[u8; NulsHash::LENGTH]>,
}

impl PartitionProof {
    fn from_partial_result(result: &PartialComputationResult) -> Self {
        Self {
            partition_id: result.partition_id,
            provider_id: result.provider_id,
            row_range: (result.row_range_start, result.row_range_end),
            result_hash: result.result_hash,
            intermediate_hashes: result.intermediate_hashes.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ComputeProofType {
    Solo,
    Aggregated {
        partition_count: u32,
        partition_proofs: Vec<PartitionProof>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComputeProof {
    pub proof_id: NulsHash,
    pub challenge_id: TaskId,
    pub miner_address: Address,
    pub proof_type: ComputeProofType,
    pub result_hash: [u8; NulsHash::LENGTH],
    pub computation_time_ms: u32,
    pub intermediate_hashes: Vec<[u8; NulsHash::LENGTH]>,
    pub quantization_level: u8,
    pub timestamp_secs: u64,
    pub miner_signature: Vec<u8>,
}

pub fn build_aggregated_compute_proof(
    challenge_id: TaskId,
    miner_address: Address,
    partial_results: &[PartialComputationResult],
    partition_count: u32,
    timestamp_secs: u64,
    miner_signature: Vec<u8>,
) -> Result<ComputeProof> {
    if partition_count == 0 {
        return Err(ComputePoolError::InvalidAggregatedProof(
            "partition_count must be non-zero".to_string(),
        ));
    }
    if partial_results.len() != partition_count as usize {
        return Err(ComputePoolError::InvalidAggregatedProof(format!(
            "expected {partition_count} partition results, got {}",
            partial_results.len()
        )));
    }

    let mut ordered_results = partial_results.iter().collect::<Vec<_>>();
    ordered_results.sort_by_key(|result| result.partition_id);
    let mut previous_partition_id = None;
    let mut previous_row_end = 0u32;
    let mut partition_proofs = Vec::with_capacity(ordered_results.len());
    let mut computation_time_ms = 0u32;

    for (index, result) in ordered_results.into_iter().enumerate() {
        if result.challenge_id != challenge_id {
            return Err(ComputePoolError::InvalidAggregatedProof(
                "partial result challenge_id does not match proof challenge_id".to_string(),
            ));
        }
        if previous_partition_id == Some(result.partition_id) {
            return Err(ComputePoolError::InvalidAggregatedProof(format!(
                "duplicate partition {}",
                result.partition_id
            )));
        }
        if result.partition_id != index as u32 {
            return Err(ComputePoolError::InvalidAggregatedProof(format!(
                "missing partition {index}; found partition {}",
                result.partition_id
            )));
        }
        if result.row_range_start >= result.row_range_end {
            return Err(ComputePoolError::InvalidAggregatedProof(format!(
                "partition {} has empty row range",
                result.partition_id
            )));
        }
        if index > 0 && result.row_range_start < previous_row_end {
            return Err(ComputePoolError::InvalidAggregatedProof(format!(
                "partition {} row range overlaps previous partition",
                result.partition_id
            )));
        }

        previous_partition_id = Some(result.partition_id);
        previous_row_end = result.row_range_end;
        computation_time_ms = computation_time_ms.max(result.computation_time_ms);
        partition_proofs.push(PartitionProof::from_partial_result(result));
    }

    let result_hash = aggregated_compute_result_hash(challenge_id, &partition_proofs);
    let intermediate_hashes = partition_proofs
        .iter()
        .map(|proof| proof.result_hash)
        .collect::<Vec<_>>();
    let proof_type = ComputeProofType::Aggregated {
        partition_count,
        partition_proofs,
    };
    let proof_id = compute_proof_id(
        challenge_id,
        miner_address,
        &proof_type,
        result_hash,
        timestamp_secs,
    );

    Ok(ComputeProof {
        proof_id,
        challenge_id,
        miner_address,
        proof_type,
        result_hash,
        computation_time_ms,
        intermediate_hashes,
        quantization_level: CANONICAL_FP16_MANTISSA_KEEP_BITS,
        timestamp_secs,
        miner_signature,
    })
}

pub fn verify_aggregated_compute_proof(proof: &ComputeProof) -> Result<()> {
    let ComputeProofType::Aggregated {
        partition_count,
        partition_proofs,
    } = &proof.proof_type
    else {
        return Err(ComputePoolError::InvalidAggregatedProof(
            "proof_type is not Aggregated".to_string(),
        ));
    };

    if *partition_count as usize != partition_proofs.len() {
        return Err(ComputePoolError::InvalidAggregatedProof(format!(
            "partition_count {partition_count} does not match proof count {}",
            partition_proofs.len()
        )));
    }
    validate_partition_proofs(*partition_count, partition_proofs)?;
    if proof.result_hash != aggregated_compute_result_hash(proof.challenge_id, partition_proofs) {
        return Err(ComputePoolError::InvalidAggregatedProof(
            "aggregated result_hash does not match partition proofs".to_string(),
        ));
    }
    let expected_intermediate_hashes = partition_proofs
        .iter()
        .map(|partition| partition.result_hash)
        .collect::<Vec<_>>();
    if proof.intermediate_hashes != expected_intermediate_hashes {
        return Err(ComputePoolError::InvalidAggregatedProof(
            "top-level intermediate hashes must mirror partition result hashes".to_string(),
        ));
    }
    if proof.quantization_level != CANONICAL_FP16_MANTISSA_KEEP_BITS {
        return Err(ComputePoolError::InvalidAggregatedProof(format!(
            "unsupported quantization level {}",
            proof.quantization_level
        )));
    }
    Ok(())
}

fn validate_partition_proofs(
    partition_count: u32,
    partition_proofs: &[PartitionProof],
) -> Result<()> {
    if partition_count == 0 {
        return Err(ComputePoolError::InvalidAggregatedProof(
            "partition_count must be non-zero".to_string(),
        ));
    }
    if partition_count as usize != partition_proofs.len() {
        return Err(ComputePoolError::InvalidAggregatedProof(format!(
            "expected {partition_count} partition proofs, got {}",
            partition_proofs.len()
        )));
    }

    let mut ordered_proofs = partition_proofs.iter().collect::<Vec<_>>();
    ordered_proofs.sort_by_key(|proof| proof.partition_id);
    let mut previous_partition_id = None;
    let mut previous_row_end = 0u32;
    for (index, proof) in ordered_proofs.into_iter().enumerate() {
        if previous_partition_id == Some(proof.partition_id) {
            return Err(ComputePoolError::InvalidAggregatedProof(format!(
                "duplicate partition {}",
                proof.partition_id
            )));
        }
        if proof.partition_id != index as u32 {
            return Err(ComputePoolError::InvalidAggregatedProof(format!(
                "missing partition {index}; found partition {}",
                proof.partition_id
            )));
        }
        if proof.row_range.0 >= proof.row_range.1 {
            return Err(ComputePoolError::InvalidAggregatedProof(format!(
                "partition {} has empty row range",
                proof.partition_id
            )));
        }
        if index > 0 && proof.row_range.0 < previous_row_end {
            return Err(ComputePoolError::InvalidAggregatedProof(format!(
                "partition {} row range overlaps previous partition",
                proof.partition_id
            )));
        }
        previous_partition_id = Some(proof.partition_id);
        previous_row_end = proof.row_range.1;
    }
    Ok(())
}

pub fn aggregated_compute_result_hash(
    challenge_id: TaskId,
    partition_proofs: &[PartitionProof],
) -> [u8; NulsHash::LENGTH] {
    let mut ordered_proofs = partition_proofs.iter().collect::<Vec<_>>();
    ordered_proofs.sort_by_key(|proof| proof.partition_id);
    let mut bytes = Vec::with_capacity(
        AGGREGATED_COMPUTE_PROOF_HASH_DOMAIN.len() + 32 + 4 + ordered_proofs.len() * 88,
    );
    bytes.extend_from_slice(AGGREGATED_COMPUTE_PROOF_HASH_DOMAIN);
    bytes.extend_from_slice(&challenge_id);
    bytes.extend_from_slice(&(ordered_proofs.len() as u32).to_le_bytes());
    for proof in ordered_proofs {
        bytes.extend_from_slice(&proof.partition_id.to_le_bytes());
        bytes.extend_from_slice(&proof.row_range.0.to_le_bytes());
        bytes.extend_from_slice(&proof.row_range.1.to_le_bytes());
        bytes.extend_from_slice(&proof.result_hash);
        bytes.extend_from_slice(&(proof.intermediate_hashes.len() as u32).to_le_bytes());
        for intermediate_hash in &proof.intermediate_hashes {
            bytes.extend_from_slice(intermediate_hash);
        }
    }
    NulsHash::digest(bytes).into_bytes()
}

fn compute_proof_id(
    challenge_id: TaskId,
    miner_address: Address,
    proof_type: &ComputeProofType,
    result_hash: [u8; NulsHash::LENGTH],
    timestamp_secs: u64,
) -> NulsHash {
    let mut bytes = Vec::with_capacity(COMPUTE_PROOF_ID_DOMAIN.len() + 32 + 37 + 32 + 8 + 8);
    bytes.extend_from_slice(COMPUTE_PROOF_ID_DOMAIN);
    bytes.extend_from_slice(&challenge_id);
    bytes.extend_from_slice(miner_address.as_bytes());
    bytes.extend_from_slice(&result_hash);
    bytes.extend_from_slice(&timestamp_secs.to_le_bytes());
    match proof_type {
        ComputeProofType::Solo => bytes.push(0),
        ComputeProofType::Aggregated {
            partition_count, ..
        } => {
            bytes.push(1);
            bytes.extend_from_slice(&partition_count.to_le_bytes());
        }
    }
    NulsHash::digest(bytes)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProviderSettlementAllocation {
    pub provider_id: ProviderId,
    pub epoch: u64,
    pub share_weight: u128,
    pub reward_amount: u128,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettlementMerkleProof {
    pub allocation: ProviderSettlementAllocation,
    pub leaf_index: usize,
    pub sibling_hashes: Vec<[u8; NulsHash::LENGTH]>,
    pub merkle_root: [u8; NulsHash::LENGTH],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochSettlementSnapshot {
    pub epoch: u64,
    pub total_reward_na: u128,
    pub merkle_root: [u8; NulsHash::LENGTH],
    pub allocations: Vec<ProviderSettlementAllocation>,
}

pub fn build_settlement_merkle_root(
    allocations: &[ProviderSettlementAllocation],
) -> [u8; NulsHash::LENGTH] {
    let mut ordered = allocations.to_vec();
    ordered.sort_by_key(|allocation| allocation.provider_id);
    let leaves = ordered
        .iter()
        .enumerate()
        .map(|(index, allocation)| settlement_leaf_hash(index, allocation))
        .collect::<Vec<_>>();
    merkle_root_from_leaves(&leaves)
}

pub fn build_settlement_proof(
    allocations: &[ProviderSettlementAllocation],
    provider_id: ProviderId,
) -> Result<SettlementMerkleProof> {
    let mut ordered = allocations.to_vec();
    ordered.sort_by_key(|allocation| allocation.provider_id);
    let leaf_index = ordered
        .iter()
        .position(|allocation| allocation.provider_id == provider_id)
        .ok_or_else(|| {
            ComputePoolError::InvalidSettlementProof("provider allocation not found".to_string())
        })?;

    let allocation = ordered[leaf_index];
    let leaves = ordered
        .iter()
        .enumerate()
        .map(|(index, allocation)| settlement_leaf_hash(index, allocation))
        .collect::<Vec<_>>();
    let merkle_root = merkle_root_from_leaves(&leaves);
    let sibling_hashes = merkle_sibling_path(&leaves, leaf_index);

    Ok(SettlementMerkleProof {
        allocation,
        leaf_index,
        sibling_hashes,
        merkle_root,
    })
}

pub fn verify_settlement_proof(proof: &SettlementMerkleProof) -> bool {
    let mut hash = settlement_leaf_hash(proof.leaf_index, &proof.allocation);
    let mut index = proof.leaf_index;
    for sibling in &proof.sibling_hashes {
        hash = if index.is_multiple_of(2) {
            merkle_parent(hash, *sibling)
        } else {
            merkle_parent(*sibling, hash)
        };
        index /= 2;
    }
    hash == proof.merkle_root
}

fn settlement_leaf_hash(
    index: usize,
    allocation: &ProviderSettlementAllocation,
) -> [u8; NulsHash::LENGTH] {
    let mut bytes = Vec::with_capacity(SETTLEMENT_MERKLE_DOMAIN.len() + 8 + 32 + 8 + 16 + 16);
    bytes.extend_from_slice(SETTLEMENT_MERKLE_DOMAIN);
    bytes.extend_from_slice(&(index as u64).to_le_bytes());
    bytes.extend_from_slice(&allocation.provider_id);
    bytes.extend_from_slice(&allocation.epoch.to_le_bytes());
    bytes.extend_from_slice(&allocation.share_weight.to_le_bytes());
    bytes.extend_from_slice(&allocation.reward_amount.to_le_bytes());
    NulsHash::digest(bytes).into_bytes()
}

fn merkle_root_from_leaves(leaves: &[[u8; NulsHash::LENGTH]]) -> [u8; NulsHash::LENGTH] {
    if leaves.is_empty() {
        return NulsHash::digest(SETTLEMENT_MERKLE_DOMAIN).into_bytes();
    }
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut index = 0usize;
        while index < level.len() {
            let left = level[index];
            let right = if index + 1 < level.len() {
                level[index + 1]
            } else {
                left
            };
            next.push(merkle_parent(left, right));
            index += 2;
        }
        level = next;
    }
    level[0]
}

fn merkle_sibling_path(
    leaves: &[[u8; NulsHash::LENGTH]],
    leaf_index: usize,
) -> Vec<[u8; NulsHash::LENGTH]> {
    if leaves.is_empty() {
        return Vec::new();
    }
    let mut path = Vec::new();
    let mut index = leaf_index;
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        let sibling_index = if index.is_multiple_of(2) {
            (index + 1).min(level.len() - 1)
        } else {
            index - 1
        };
        path.push(level[sibling_index]);

        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut cursor = 0usize;
        while cursor < level.len() {
            let left = level[cursor];
            let right = if cursor + 1 < level.len() {
                level[cursor + 1]
            } else {
                left
            };
            next.push(merkle_parent(left, right));
            cursor += 2;
        }
        index /= 2;
        level = next;
    }
    path
}

fn merkle_parent(
    left: [u8; NulsHash::LENGTH],
    right: [u8; NulsHash::LENGTH],
) -> [u8; NulsHash::LENGTH] {
    let mut bytes = Vec::with_capacity(SETTLEMENT_MERKLE_DOMAIN.len() + 64);
    bytes.extend_from_slice(SETTLEMENT_MERKLE_DOMAIN);
    bytes.extend_from_slice(&left);
    bytes.extend_from_slice(&right);
    NulsHash::digest(bytes).into_bytes()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelPartition {
    pub model_id: [u8; NulsHash::LENGTH],
    pub total_layers: u32,
    pub total_size_mb: u32,
    pub shards: Vec<ShardAssignment>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShardAssignment {
    pub shard_id: u32,
    pub layer_range: (u32, u32),
    pub provider_id: ProviderId,
    pub estimated_memory_mb: u32,
    pub estimated_compute_ms: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InferenceShardPlan {
    pub request_id: [u8; NulsHash::LENGTH],
    pub model_id: [u8; NulsHash::LENGTH],
    pub shard_id: u32,
    pub layer_range: (u32, u32),
    pub primary_provider_id: ProviderId,
    pub replica_provider_ids: Vec<ProviderId>,
    pub required_vram_mb: u32,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct InferenceRequestState {
    pub request_id: [u8; NulsHash::LENGTH],
    pub model_id: [u8; NulsHash::LENGTH],
    pub current_shard: u32,
    pub total_shards: u32,
    pub shard_results: HashMap<u32, ShardStatus>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ShardStatus {
    Pending,
    InProgress {
        provider_id: ProviderId,
        replica_provider_ids: Vec<ProviderId>,
        assigned_height: u64,
        timeout_ms: u64,
    },
    Completed {
        output_hash: [u8; NulsHash::LENGTH],
        checkpoint: ActivationCheckpoint,
        elapsed_ms: u32,
    },
    Failed {
        error: String,
        retries: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InferenceAggregation {
    pub request_id: [u8; NulsHash::LENGTH],
    pub model_id: [u8; NulsHash::LENGTH],
    pub output_hash: [u8; NulsHash::LENGTH],
    pub completed_shards: u32,
}

#[derive(Debug, Clone)]
pub struct DistributedInferenceEngine {
    partitions: HashMap<[u8; NulsHash::LENGTH], ModelPartition>,
    active_requests: HashMap<[u8; NulsHash::LENGTH], InferenceRequestState>,
    pipeline_config: PipelineReliabilityConfig,
    activation_policy: ActivationValidationPolicy,
}

impl Default for DistributedInferenceEngine {
    fn default() -> Self {
        Self::new(
            PipelineReliabilityConfig::default(),
            ActivationValidationPolicy::default(),
        )
    }
}

impl DistributedInferenceEngine {
    pub fn new(
        pipeline_config: PipelineReliabilityConfig,
        activation_policy: ActivationValidationPolicy,
    ) -> Self {
        Self {
            partitions: HashMap::new(),
            active_requests: HashMap::new(),
            pipeline_config,
            activation_policy,
        }
    }

    pub fn partition_model(
        &mut self,
        registry: &ProviderRegistry,
        model_id: [u8; NulsHash::LENGTH],
        total_layers: u32,
        layer_sizes_mb: &[u32],
        security_config: &ModelSecurityConfig,
        now_secs: u64,
    ) -> Result<ModelPartition> {
        if self.partitions.contains_key(&model_id) {
            return Err(ComputePoolError::ModelAlreadyPartitioned);
        }
        security_config.validate_distribution(ModelExecutionMode::Pool)?;
        if total_layers == 0 || total_layers as usize != layer_sizes_mb.len() {
            return Err(ComputePoolError::InvalidModelPartition(
                "total_layers must match layer_sizes_mb length".to_string(),
            ));
        }

        let mut providers = registry.idle_providers(HardwareTier::Tier0Cpu, 0, now_secs);
        providers.retain(|provider| provider.hardware.allocatable_vram_mb() > 0);
        if providers.is_empty() {
            return Err(ComputePoolError::NoIdleProviders);
        }

        let total_size_mb = layer_sizes_mb.iter().copied().sum::<u32>();
        let mut shards = Vec::new();
        let mut layer_start = 0u32;
        let mut remaining_tflops_x100 = providers
            .iter()
            .map(|provider| provider.hardware.fp16_tflops_x100.max(1))
            .sum::<u64>();

        for (index, provider) in providers.iter().enumerate() {
            if layer_start >= total_layers {
                break;
            }
            let remaining_layers = total_layers - layer_start;
            let tflops = provider.hardware.fp16_tflops_x100.max(1);
            let mut layer_count =
                if index == providers.len() - 1 || remaining_tflops_x100 <= tflops {
                    remaining_layers
                } else {
                    ((u128::from(remaining_layers) * u128::from(tflops))
                        / u128::from(remaining_tflops_x100))
                    .max(1) as u32
                }
                .min(remaining_layers);

            while layer_count > 0 {
                let layer_end = layer_start + layer_count;
                let memory_mb = layer_sizes_mb[layer_start as usize..layer_end as usize]
                    .iter()
                    .copied()
                    .sum::<u32>();
                if provider.hardware.can_allocate(memory_mb) {
                    shards.push(ShardAssignment {
                        shard_id: shards.len() as u32,
                        layer_range: (layer_start, layer_end),
                        provider_id: provider.provider_id,
                        estimated_memory_mb: memory_mb,
                        estimated_compute_ms: estimate_shard_compute_ms(layer_count, tflops),
                    });
                    layer_start = layer_end;
                    break;
                }
                layer_count -= 1;
            }

            remaining_tflops_x100 = remaining_tflops_x100.saturating_sub(tflops);
        }

        if layer_start < total_layers {
            return Err(ComputePoolError::InsufficientVram {
                required_mb: total_size_mb,
                available_mb: providers
                    .iter()
                    .map(|provider| provider.hardware.allocatable_vram_mb())
                    .sum(),
            });
        }

        let partition = ModelPartition {
            model_id,
            total_layers,
            total_size_mb,
            shards,
        };
        self.partitions.insert(model_id, partition.clone());
        Ok(partition)
    }

    pub fn partition(&self, model_id: &[u8; NulsHash::LENGTH]) -> Option<&ModelPartition> {
        self.partitions.get(model_id)
    }

    pub fn active_request(
        &self,
        request_id: &[u8; NulsHash::LENGTH],
    ) -> Option<&InferenceRequestState> {
        self.active_requests.get(request_id)
    }

    pub fn plan_request(
        &mut self,
        registry: &ProviderRegistry,
        request_id: [u8; NulsHash::LENGTH],
        model_id: [u8; NulsHash::LENGTH],
        assigned_height: u64,
        now_secs: u64,
    ) -> Result<Vec<InferenceShardPlan>> {
        if self.active_requests.contains_key(&request_id) {
            return Err(ComputePoolError::InferenceRequestAlreadyExists);
        }
        let partition = self
            .partitions
            .get(&model_id)
            .ok_or(ComputePoolError::ModelPartitionNotFound)?;

        let mut plans = Vec::with_capacity(partition.shards.len());
        let mut shard_results = HashMap::new();
        for shard in &partition.shards {
            let provider = registry
                .provider(&shard.provider_id)
                .ok_or(ComputePoolError::ProviderNotFound)?;
            if !provider.hardware.can_allocate(shard.estimated_memory_mb) {
                return Err(ComputePoolError::InsufficientVram {
                    required_mb: shard.estimated_memory_mb,
                    available_mb: provider.hardware.allocatable_vram_mb(),
                });
            }
            let replica_provider_ids =
                self.replica_provider_ids(registry, shard, now_secs, shard.provider_id);
            let timeout_ms =
                registry.adaptive_timeout_ms(&shard.provider_id, &self.pipeline_config);
            shard_results.insert(
                shard.shard_id,
                ShardStatus::InProgress {
                    provider_id: shard.provider_id,
                    replica_provider_ids: replica_provider_ids.clone(),
                    assigned_height,
                    timeout_ms,
                },
            );
            plans.push(InferenceShardPlan {
                request_id,
                model_id,
                shard_id: shard.shard_id,
                layer_range: shard.layer_range,
                primary_provider_id: shard.provider_id,
                replica_provider_ids,
                required_vram_mb: shard.estimated_memory_mb,
                timeout_ms,
            });
        }

        self.active_requests.insert(
            request_id,
            InferenceRequestState {
                request_id,
                model_id,
                current_shard: 0,
                total_shards: partition.shards.len() as u32,
                shard_results,
            },
        );
        Ok(plans)
    }

    pub fn complete_shard(
        &mut self,
        request_id: &[u8; NulsHash::LENGTH],
        shard_id: u32,
        tensor: &[f32],
        checkpoint: ActivationCheckpoint,
        elapsed_ms: u32,
    ) -> Result<Option<InferenceAggregation>> {
        if !checkpoint.verify_tensor(tensor) {
            return Err(ComputePoolError::ActivationHashMismatch);
        }
        if let ActivationValidation::Rejected(reason) =
            self.activation_policy.validate_checkpoint(&checkpoint)
        {
            return Err(ComputePoolError::ActivationValidationFailed(reason));
        }
        let request = self
            .active_requests
            .get_mut(request_id)
            .ok_or(ComputePoolError::InferenceRequestNotFound)?;
        if !request.shard_results.contains_key(&shard_id) {
            return Err(ComputePoolError::InferenceShardNotFound);
        }
        request.shard_results.insert(
            shard_id,
            ShardStatus::Completed {
                output_hash: checkpoint.activation_hash,
                checkpoint,
                elapsed_ms,
            },
        );
        request.current_shard = (shard_id + 1).min(request.total_shards);

        if request
            .shard_results
            .values()
            .all(|status| matches!(status, ShardStatus::Completed { .. }))
        {
            let aggregation = aggregate_inference_outputs(request);
            self.active_requests.remove(request_id);
            Ok(Some(aggregation))
        } else {
            Ok(None)
        }
    }

    pub fn fail_shard(
        &mut self,
        request_id: &[u8; NulsHash::LENGTH],
        shard_id: u32,
        error: impl Into<String>,
    ) -> Result<()> {
        let request = self
            .active_requests
            .get_mut(request_id)
            .ok_or(ComputePoolError::InferenceRequestNotFound)?;
        let retries = match request.shard_results.get(&shard_id) {
            Some(ShardStatus::Failed { retries, .. }) => retries.saturating_add(1),
            Some(_) => 1,
            None => return Err(ComputePoolError::InferenceShardNotFound),
        };
        request.shard_results.insert(
            shard_id,
            ShardStatus::Failed {
                error: error.into(),
                retries,
            },
        );
        Ok(())
    }

    fn replica_provider_ids(
        &self,
        registry: &ProviderRegistry,
        shard: &ShardAssignment,
        now_secs: u64,
        primary_provider_id: ProviderId,
    ) -> Vec<ProviderId> {
        let replica_count = self
            .pipeline_config
            .effective_replica_count()
            .saturating_sub(1);
        if replica_count == 0 {
            return Vec::new();
        }
        registry
            .idle_providers(HardwareTier::Tier0Cpu, shard.estimated_memory_mb, now_secs)
            .into_iter()
            .filter(|provider| provider.provider_id != primary_provider_id)
            .take(replica_count)
            .map(|provider| provider.provider_id)
            .collect()
    }
}

fn estimate_shard_compute_ms(layer_count: u32, tflops_x100: u64) -> u32 {
    let denominator = tflops_x100.max(1);
    ((u64::from(layer_count).saturating_mul(100_000)) / denominator)
        .max(1)
        .min(u64::from(u32::MAX)) as u32
}

fn aggregate_inference_outputs(request: &InferenceRequestState) -> InferenceAggregation {
    let mut shard_ids = request.shard_results.keys().copied().collect::<Vec<_>>();
    shard_ids.sort_unstable();
    let mut bytes = Vec::with_capacity(64 + shard_ids.len() * 36);
    bytes.extend_from_slice(&request.request_id);
    bytes.extend_from_slice(&request.model_id);
    for shard_id in shard_ids {
        bytes.extend_from_slice(&shard_id.to_le_bytes());
        if let Some(ShardStatus::Completed { output_hash, .. }) =
            request.shard_results.get(&shard_id)
        {
            bytes.extend_from_slice(output_hash);
        }
    }
    InferenceAggregation {
        request_id: request.request_id,
        model_id: request.model_id,
        output_hash: NulsHash::digest(bytes).into_bytes(),
        completed_shards: request.total_shards,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlacklistReason {
    InvalidShare,
    ConsecutiveFailures,
    BenchmarkMismatch,
    OperatorAction,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlacklistEntry {
    pub consecutive_blacklists: u32,
    pub blacklisted_at_secs: u64,
    pub expires_at_secs: u64,
    pub reason: BlacklistReason,
}

impl BlacklistEntry {
    pub fn ttl_secs(&self) -> u64 {
        self.expires_at_secs
            .saturating_sub(self.blacklisted_at_secs)
    }

    pub fn is_active(&self, now_secs: u64) -> bool {
        self.expires_at_secs > now_secs
    }

    pub fn remaining_secs(&self, now_secs: u64) -> u64 {
        self.expires_at_secs.saturating_sub(now_secs)
    }
}

#[derive(Debug, Clone, Default)]
pub struct Blacklist {
    entries: HashMap<ProviderId, BlacklistEntry>,
}

impl Blacklist {
    pub fn blacklist(
        &mut self,
        provider_id: ProviderId,
        now_secs: u64,
        reason: BlacklistReason,
    ) -> &BlacklistEntry {
        let consecutive_blacklists = self
            .entries
            .get(&provider_id)
            .filter(|entry| {
                now_secs.saturating_sub(entry.blacklisted_at_secs) < BLACKLIST_RESET_AFTER_SECS
            })
            .map_or(1, |entry| entry.consecutive_blacklists.saturating_add(1));
        let ttl = blacklist_ttl_secs(consecutive_blacklists);
        self.entries.insert(
            provider_id,
            BlacklistEntry {
                consecutive_blacklists,
                blacklisted_at_secs: now_secs,
                expires_at_secs: now_secs.saturating_add(ttl),
                reason,
            },
        );
        self.entries
            .get(&provider_id)
            .expect("blacklist entry inserted")
    }

    pub fn is_blacklisted(&self, provider_id: &ProviderId, now_secs: u64) -> bool {
        self.entries
            .get(provider_id)
            .is_some_and(|entry| entry.is_active(now_secs))
    }

    pub fn entry(&self, provider_id: &ProviderId) -> Option<&BlacklistEntry> {
        self.entries.get(provider_id)
    }

    pub fn cleanup_expired_reset_entries(&mut self, now_secs: u64) {
        self.entries.retain(|_, entry| {
            entry.is_active(now_secs)
                || now_secs.saturating_sub(entry.blacklisted_at_secs) <= BLACKLIST_RESET_AFTER_SECS
        });
    }
}

pub fn blacklist_ttl_secs(consecutive_blacklists: u32) -> u64 {
    let mut ttl = BLACKLIST_INITIAL_TTL_SECS;
    for _ in 1..consecutive_blacklists {
        ttl = ttl.saturating_mul(3);
        if ttl >= BLACKLIST_MAX_TTL_SECS {
            return BLACKLIST_MAX_TTL_SECS;
        }
    }
    ttl.min(BLACKLIST_MAX_TTL_SECS)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoordinatorPersistentState {
    pub providers: Vec<ProviderRecord>,
    pub current_epoch_shares: Vec<Share>,
    pub pending_rewards: Vec<PendingReward>,
    pub active_challenges: Vec<ActiveChallengeState>,
    pub partial_computation_results: Vec<PartialComputationResult>,
    pub provider_performance_scores: Vec<ProviderPerformanceRecord>,
    pub pplns_share_history: Vec<PplnsShareRecord>,
    pub blacklist_entries: Vec<BlacklistPersistEntry>,
    pub last_checkpoint_height: u64,
}

impl CoordinatorPersistentState {
    pub fn empty(last_checkpoint_height: u64) -> Self {
        Self {
            providers: Vec::new(),
            current_epoch_shares: Vec::new(),
            pending_rewards: Vec::new(),
            active_challenges: Vec::new(),
            partial_computation_results: Vec::new(),
            provider_performance_scores: Vec::new(),
            pplns_share_history: Vec::new(),
            blacklist_entries: Vec::new(),
            last_checkpoint_height,
        }
    }

    pub fn from_coordinator(
        coordinator: &PoolCoordinator,
        current_epoch: u64,
        last_checkpoint_height: u64,
    ) -> Self {
        let mut state = Self::empty(last_checkpoint_height);
        state.providers = coordinator
            .registry
            .providers
            .values()
            .map(ProviderRecord::from_provider)
            .collect();
        state.providers.sort_by_key(|provider| provider.provider_id);

        state.current_epoch_shares = coordinator
            .shares
            .shares()
            .iter()
            .copied()
            .filter(|share| share.epoch == current_epoch)
            .collect();
        state.current_epoch_shares.sort_by_key(|share| {
            (
                share.height,
                share.provider_id,
                share.task_id,
                share.difficulty,
            )
        });

        state.pending_rewards = coordinator.pending_rewards.clone();
        state
            .pending_rewards
            .sort_by_key(|reward| (reward.epoch, reward.provider_id));

        state.active_challenges = coordinator
            .assignments
            .iter()
            .map(|(task_id, assignments)| {
                ActiveChallengeState::from_task_assignments(
                    *task_id,
                    coordinator
                        .active_tasks
                        .get(task_id)
                        .map(|metadata| metadata.task),
                    assignments,
                )
            })
            .collect();
        state
            .active_challenges
            .sort_by_key(|challenge| challenge.challenge_id);

        state.partial_computation_results = coordinator.partial_results.clone();
        state
            .partial_computation_results
            .sort_by_key(|result| (result.challenge_id, result.partition_id, result.provider_id));

        state.provider_performance_scores = coordinator
            .registry
            .performance
            .values()
            .map(ProviderPerformanceRecord::from_score)
            .collect();
        state
            .provider_performance_scores
            .sort_by_key(|score| score.provider_id);

        state.pplns_share_history = coordinator
            .shares
            .shares()
            .iter()
            .copied()
            .map(PplnsShareRecord::from_share)
            .collect();
        state.pplns_share_history.sort_by_key(|share| {
            (
                share.block_height,
                share.provider_id,
                share.task_id,
                share.challenge_difficulty,
            )
        });

        state.blacklist_entries = coordinator
            .registry
            .blacklist
            .entries
            .iter()
            .map(|(provider_id, entry)| BlacklistPersistEntry::from_entry(*provider_id, entry))
            .collect();
        state
            .blacklist_entries
            .sort_by_key(|entry| entry.provider_id);

        state
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderRecord {
    pub provider_id: ProviderId,
    pub owner: Address,
    pub endpoint: String,
    pub hardware: HardwareInfo,
    pub tier: HardwareTier,
    pub status: ProviderStatus,
    pub total_accepted_shares: u64,
    pub total_settled_reward: u128,
    pub stake_amount: u128,
    pub verified_tflops_x100: u64,
    pub last_heartbeat_height: u64,
    pub last_rebenchmark_epoch: u64,
}

impl ProviderRecord {
    fn from_provider(provider: &RegisteredProvider) -> Self {
        Self {
            provider_id: provider.provider_id,
            owner: provider.owner,
            endpoint: provider.endpoint.clone(),
            hardware: provider.hardware.clone(),
            tier: provider.tier,
            status: provider.status,
            total_accepted_shares: provider.stats.accepted_shares,
            total_settled_reward: 0,
            stake_amount: provider.stake_amount,
            verified_tflops_x100: provider.hardware.fp16_tflops_x100,
            last_heartbeat_height: provider.last_heartbeat_height,
            last_rebenchmark_epoch: provider.last_benchmark_epoch,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingReward {
    pub provider_id: ProviderId,
    pub epoch: u64,
    pub amount: u128,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveChallengeState {
    pub challenge_id: TaskId,
    pub pending_partitions: Vec<u32>,
    pub assigned_providers: Vec<ProviderId>,
    pub assigned_height: u64,
    pub deadline_height: u64,
    pub timeout_ms: u64,
}

impl ActiveChallengeState {
    fn from_task_assignments(
        task_id: TaskId,
        task: Option<ComputeTask>,
        assignments: &[TaskAssignment],
    ) -> Self {
        let assigned_height = assignments
            .iter()
            .map(|assignment| assignment.assigned_height)
            .min()
            .unwrap_or_default();
        let deadline_height = assignments
            .iter()
            .map(|assignment| assignment.deadline_height)
            .max()
            .unwrap_or_default();
        let timeout_ms = assignments
            .iter()
            .map(|assignment| assignment.timeout_ms)
            .max()
            .unwrap_or_default();
        let mut assigned_providers = assignments
            .iter()
            .map(|assignment| assignment.provider_id)
            .collect::<Vec<_>>();
        assigned_providers.sort();
        Self {
            challenge_id: task_id,
            pending_partitions: task.map_or_else(|| vec![0], |task| vec![task.partition_index]),
            assigned_providers,
            assigned_height,
            deadline_height,
            timeout_ms,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartialComputationResult {
    pub challenge_id: TaskId,
    pub partition_id: u32,
    pub provider_id: ProviderId,
    pub result_hash: [u8; NulsHash::LENGTH],
    pub intermediate_hashes: Vec<[u8; NulsHash::LENGTH]>,
    pub row_range_start: u32,
    pub row_range_end: u32,
    pub computation_time_ms: u32,
    pub received_at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProviderPerformanceRecord {
    pub provider_id: ProviderId,
    pub avg_latency_ms: u64,
    pub p99_latency_ms: u64,
    pub success_rate_bps: u16,
    pub composite_score: u64,
    pub consecutive_failures: u8,
    pub circuit_open: bool,
    pub total_tasks_completed: u64,
    pub last_updated_epoch: u64,
}

impl ProviderPerformanceRecord {
    fn from_score(score: &DevicePerformanceScore) -> Self {
        Self {
            provider_id: score.provider_id,
            avg_latency_ms: score.avg_latency_ms,
            p99_latency_ms: score.p99_latency_ms,
            success_rate_bps: score.success_rate_bps,
            composite_score: score.score,
            consecutive_failures: score.consecutive_failures,
            circuit_open: score.circuit_open,
            total_tasks_completed: score.success_count,
            last_updated_epoch: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PplnsShareRecord {
    pub provider_id: ProviderId,
    pub task_id: TaskId,
    pub epoch: u64,
    pub block_height: u64,
    pub share_weight: u64,
    pub challenge_difficulty: u64,
    pub accepted: bool,
}

impl PplnsShareRecord {
    fn from_share(share: Share) -> Self {
        Self {
            provider_id: share.provider_id,
            task_id: share.task_id,
            epoch: share.epoch,
            block_height: share.height,
            share_weight: share.difficulty,
            challenge_difficulty: share.difficulty,
            accepted: share.accepted,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlacklistPersistEntry {
    pub provider_id: ProviderId,
    pub consecutive_blacklists: u32,
    pub blacklisted_at_secs: u64,
    pub ttl_secs: u64,
    pub reason: BlacklistReason,
}

impl BlacklistPersistEntry {
    fn from_entry(provider_id: ProviderId, entry: &BlacklistEntry) -> Self {
        Self {
            provider_id,
            consecutive_blacklists: entry.consecutive_blacklists,
            blacklisted_at_secs: entry.blacklisted_at_secs,
            ttl_secs: entry.ttl_secs(),
            reason: entry.reason,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoordinatorWalEntry {
    CheckpointSaved { last_checkpoint_height: u64 },
    ProviderRecorded(ProviderRecord),
    ActiveChallengeRecorded(ActiveChallengeState),
    ActiveChallengeCleared { challenge_id: TaskId },
    ShareRecorded(Share),
    PendingRewardRecorded(PendingReward),
    PartialResultRecorded(PartialComputationResult),
    ProviderPerformanceRecorded(ProviderPerformanceRecord),
    BlacklistRecorded(BlacklistPersistEntry),
}

impl CoordinatorPersistentState {
    pub fn apply_wal_entry(&mut self, entry: &CoordinatorWalEntry) {
        match entry {
            CoordinatorWalEntry::CheckpointSaved {
                last_checkpoint_height,
            } => {
                self.last_checkpoint_height = *last_checkpoint_height;
            }
            CoordinatorWalEntry::ProviderRecorded(record) => {
                self.upsert_provider_record(record.clone());
            }
            CoordinatorWalEntry::ActiveChallengeRecorded(challenge) => {
                self.upsert_active_challenge(challenge.clone());
            }
            CoordinatorWalEntry::ActiveChallengeCleared { challenge_id } => {
                self.active_challenges
                    .retain(|challenge| &challenge.challenge_id != challenge_id);
            }
            CoordinatorWalEntry::ShareRecorded(share) => {
                self.record_share(*share);
            }
            CoordinatorWalEntry::PendingRewardRecorded(reward) => {
                self.record_pending_reward(*reward);
            }
            CoordinatorWalEntry::PartialResultRecorded(result) => {
                self.upsert_partial_result(result.clone());
            }
            CoordinatorWalEntry::ProviderPerformanceRecorded(record) => {
                self.upsert_provider_performance_record(*record);
            }
            CoordinatorWalEntry::BlacklistRecorded(entry) => {
                self.upsert_blacklist_entry(*entry);
            }
        }
    }

    pub fn replay_wal_entries<'a>(
        &mut self,
        entries: impl IntoIterator<Item = &'a CoordinatorWalEntry>,
    ) {
        for entry in entries {
            self.apply_wal_entry(entry);
        }
    }

    fn upsert_provider_record(&mut self, record: ProviderRecord) {
        if let Some(existing) = self
            .providers
            .iter_mut()
            .find(|existing| existing.provider_id == record.provider_id)
        {
            *existing = record;
        } else {
            self.providers.push(record);
        }
        self.providers.sort_by_key(|provider| provider.provider_id);
    }

    fn upsert_active_challenge(&mut self, challenge: ActiveChallengeState) {
        if let Some(existing) = self
            .active_challenges
            .iter_mut()
            .find(|existing| existing.challenge_id == challenge.challenge_id)
        {
            *existing = challenge;
        } else {
            self.active_challenges.push(challenge);
        }
        self.active_challenges
            .sort_by_key(|challenge| challenge.challenge_id);
    }

    fn record_share(&mut self, share: Share) {
        if !self.current_epoch_shares.contains(&share) {
            self.current_epoch_shares.push(share);
            self.current_epoch_shares.sort_by_key(|share| {
                (
                    share.height,
                    share.provider_id,
                    share.task_id,
                    share.difficulty,
                )
            });
        }

        let history_record = PplnsShareRecord::from_share(share);
        if !self.pplns_share_history.contains(&history_record) {
            self.pplns_share_history.push(history_record);
            self.pplns_share_history.sort_by_key(|share| {
                (
                    share.block_height,
                    share.provider_id,
                    share.task_id,
                    share.challenge_difficulty,
                )
            });
        }
    }

    fn record_pending_reward(&mut self, reward: PendingReward) {
        if let Some(existing) = self.pending_rewards.iter_mut().find(|existing| {
            existing.provider_id == reward.provider_id && existing.epoch == reward.epoch
        }) {
            existing.amount = existing.amount.saturating_add(reward.amount);
        } else {
            self.pending_rewards.push(reward);
        }
        self.pending_rewards
            .sort_by_key(|reward| (reward.epoch, reward.provider_id));
    }

    fn upsert_partial_result(&mut self, result: PartialComputationResult) {
        if let Some(existing) = self
            .partial_computation_results
            .iter_mut()
            .find(|existing| {
                existing.challenge_id == result.challenge_id
                    && existing.partition_id == result.partition_id
            })
        {
            *existing = result;
        } else {
            self.partial_computation_results.push(result);
        }
        self.partial_computation_results
            .sort_by_key(|result| (result.challenge_id, result.partition_id, result.provider_id));
    }

    fn upsert_provider_performance_record(&mut self, record: ProviderPerformanceRecord) {
        if let Some(existing) = self
            .provider_performance_scores
            .iter_mut()
            .find(|existing| existing.provider_id == record.provider_id)
        {
            *existing = record;
        } else {
            self.provider_performance_scores.push(record);
        }
        self.provider_performance_scores
            .sort_by_key(|record| record.provider_id);
    }

    fn upsert_blacklist_entry(&mut self, entry: BlacklistPersistEntry) {
        if let Some(existing) = self
            .blacklist_entries
            .iter_mut()
            .find(|existing| existing.provider_id == entry.provider_id)
        {
            *existing = entry;
        } else {
            self.blacklist_entries.push(entry);
        }
        self.blacklist_entries
            .sort_by_key(|entry| entry.provider_id);
    }
}

pub trait CoordinatorStateStore {
    /// Atomically commits an optional checkpoint and all WAL entries.
    ///
    /// Validation errors leave the store unchanged. A durable backend may
    /// instead return [`ComputePoolError::PersistenceIndeterminate`] when the
    /// operating system cannot prove whether the all-or-nothing transaction
    /// reached stable storage; callers must fail-stop and recover on reopen.
    fn commit_atomic(
        &mut self,
        checkpoint: Option<&CoordinatorPersistentState>,
        wal_entries: &[CoordinatorWalEntry],
    ) -> Result<()>;

    fn save_checkpoint(&mut self, state: &CoordinatorPersistentState) -> Result<()> {
        self.commit_atomic(Some(state), &[])
    }

    fn load_latest_checkpoint(&self) -> Result<Option<CoordinatorPersistentState>>;

    fn append_wal(&mut self, entry: CoordinatorWalEntry) -> Result<()> {
        self.commit_atomic(None, &[entry])
    }

    fn append_wal_batch(&mut self, entries: &[CoordinatorWalEntry]) -> Result<()> {
        self.commit_atomic(None, entries)
    }

    fn wal_entry_count(&self) -> Result<usize>;

    fn wal_entries_from(
        &self,
        start_offset: usize,
        max_entries: usize,
    ) -> Result<Vec<CoordinatorWalEntry>>;

    fn latest_checkpoint_wal_offset(&self) -> Result<usize>;

    /// Returns the durable primary-source cursor for this standby, if it has
    /// applied at least one replication batch.
    fn replication_progress(&self) -> Result<Option<CoordinatorReplicationProgress>> {
        Ok(None)
    }

    /// Atomically applies a validated replication batch and advances its
    /// source cursor. Backends that cannot provide this atomicity fail closed.
    fn commit_replication_atomic(
        &mut self,
        _batch: &CoordinatorReplicationBatch,
    ) -> Result<CoordinatorReplicationProgress> {
        Err(ComputePoolError::PersistenceError(
            "coordinator state store does not support atomic replication progress".to_owned(),
        ))
    }

    fn replication_availability(&self) -> CoordinatorReplicationAvailability {
        CoordinatorReplicationAvailability::Experimental
    }

    fn validate_replication_for_production(&self) -> Result<()> {
        Err(ComputePoolError::PersistenceError(
            "coordinator replication is experimental until source authentication and promotion fencing are implemented"
                .to_owned(),
        ))
    }

    /// Reports whether this backend has durable production semantics. The
    /// default is deliberately fail-closed for test doubles and future stores.
    fn availability(&self) -> CoordinatorStateStoreAvailability {
        CoordinatorStateStoreAvailability::Experimental
    }

    fn validate_for_production(&self) -> Result<()> {
        Err(ComputePoolError::PersistenceError(
            "coordinator state store is experimental and cannot be used in production".to_owned(),
        ))
    }

    fn wal_entries_after_latest_checkpoint(&self) -> Result<Vec<CoordinatorWalEntry>> {
        let start = self.latest_checkpoint_wal_offset()?;
        let count = self.wal_entry_count()?;
        self.wal_entries_from(start, count.saturating_sub(start))
    }

    fn recover_latest_state(&self) -> Result<Option<CoordinatorPersistentState>> {
        let checkpoint = self.load_latest_checkpoint()?;
        let wal_entries = self.wal_entries_after_latest_checkpoint()?;
        if checkpoint.is_none() && wal_entries.is_empty() {
            return Ok(None);
        }

        let mut state = checkpoint.unwrap_or_else(|| CoordinatorPersistentState::empty(0));
        state.replay_wal_entries(wal_entries.iter());
        Ok(Some(state))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StoredCoordinatorCheckpoint {
    state: CoordinatorPersistentState,
    wal_offset_after_checkpoint: usize,
}

/// Non-durable coordinator store for tests and experiments only.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InMemoryCoordinatorStateStore {
    checkpoints: Vec<StoredCoordinatorCheckpoint>,
    wal: Vec<CoordinatorWalEntry>,
    replication_progress: Option<CoordinatorReplicationProgress>,
}

impl InMemoryCoordinatorStateStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn checkpoint_count(&self) -> usize {
        self.checkpoints.len()
    }

    pub fn wal_entries(&self) -> &[CoordinatorWalEntry] {
        &self.wal
    }
}

impl CoordinatorStateStore for InMemoryCoordinatorStateStore {
    fn commit_atomic(
        &mut self,
        checkpoint: Option<&CoordinatorPersistentState>,
        wal_entries: &[CoordinatorWalEntry],
    ) -> Result<()> {
        if self.replication_progress.is_some() {
            return Err(ComputePoolError::PersistenceError(
                "replication-bound standby rejects ordinary coordinator writes".to_owned(),
            ));
        }
        if let Some(state) = checkpoint {
            self.wal.push(CoordinatorWalEntry::CheckpointSaved {
                last_checkpoint_height: state.last_checkpoint_height,
            });
            self.checkpoints.push(StoredCoordinatorCheckpoint {
                state: state.clone(),
                wal_offset_after_checkpoint: self.wal.len(),
            });
        }
        self.wal.extend_from_slice(wal_entries);
        Ok(())
    }

    fn load_latest_checkpoint(&self) -> Result<Option<CoordinatorPersistentState>> {
        Ok(self
            .checkpoints
            .last()
            .map(|checkpoint| checkpoint.state.clone()))
    }

    fn wal_entry_count(&self) -> Result<usize> {
        Ok(self.wal.len())
    }

    fn wal_entries_from(
        &self,
        start_offset: usize,
        max_entries: usize,
    ) -> Result<Vec<CoordinatorWalEntry>> {
        if start_offset > self.wal.len() {
            return Err(ComputePoolError::PersistenceError(format!(
                "WAL start offset {start_offset} exceeds log length {}",
                self.wal.len()
            )));
        }
        let end_offset = start_offset.saturating_add(max_entries).min(self.wal.len());
        Ok(self.wal[start_offset..end_offset].to_vec())
    }

    fn latest_checkpoint_wal_offset(&self) -> Result<usize> {
        Ok(self
            .checkpoints
            .last()
            .map(|checkpoint| checkpoint.wal_offset_after_checkpoint)
            .unwrap_or_default())
    }

    fn replication_progress(&self) -> Result<Option<CoordinatorReplicationProgress>> {
        Ok(self.replication_progress)
    }

    fn commit_replication_atomic(
        &mut self,
        batch: &CoordinatorReplicationBatch,
    ) -> Result<CoordinatorReplicationProgress> {
        let current_checkpoint = self.load_latest_checkpoint()?;
        if self.replication_progress.is_none()
            && batch.checkpoint.is_none()
            && (!self.wal.is_empty() || current_checkpoint.is_some())
        {
            return Err(ComputePoolError::PersistenceError(
                "cannot bind replication source to a non-empty standby without a checkpoint jump"
                    .to_owned(),
            ));
        }
        let progress = validate_replication_batch(
            self.replication_progress,
            current_checkpoint.as_ref(),
            batch,
        )?;
        let mut staged = self.clone();
        staged.replication_progress = None;
        staged.commit_atomic(batch.checkpoint.as_ref(), &batch.wal_entries)?;
        staged.replication_progress = Some(progress);
        *self = staged;
        Ok(progress)
    }

    fn availability(&self) -> CoordinatorStateStoreAvailability {
        CoordinatorStateStoreAvailability::Experimental
    }

    fn validate_for_production(&self) -> Result<()> {
        Err(ComputePoolError::PersistenceError(
            "in-memory coordinator state store is non-durable and test-only".to_owned(),
        ))
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CoordinatorReplicationCursor {
    pub next_wal_offset: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoordinatorReplicationBatch {
    pub source: CoordinatorReplicationSource,
    pub checkpoint: Option<CoordinatorPersistentState>,
    pub wal_start_offset: usize,
    pub wal_entries: Vec<CoordinatorWalEntry>,
    pub next_wal_offset: usize,
}

impl CoordinatorReplicationBatch {
    pub fn is_empty(&self) -> bool {
        self.checkpoint.is_none() && self.wal_entries.is_empty()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoordinatorFailoverPolicy {
    pub provider_failover_delay_secs: u64,
    pub max_wal_entries_per_batch: usize,
}

impl Default for CoordinatorFailoverPolicy {
    fn default() -> Self {
        Self {
            provider_failover_delay_secs: DEFAULT_PROVIDER_FAILOVER_DELAY_SECS,
            max_wal_entries_per_batch: DEFAULT_WAL_REPLICATION_BATCH_ENTRIES,
        }
    }
}

impl CoordinatorFailoverPolicy {
    pub fn should_switch_to_standby(&self, last_primary_seen_secs: u64, now_secs: u64) -> bool {
        now_secs.saturating_sub(last_primary_seen_secs) >= self.provider_failover_delay_secs
    }
}

pub fn build_coordinator_replication_batch<S: CoordinatorStateStore>(
    primary_store: &S,
    source: CoordinatorReplicationSource,
    cursor: CoordinatorReplicationCursor,
    max_entries: usize,
) -> Result<CoordinatorReplicationBatch> {
    let wal_len = primary_store.wal_entry_count()?;
    if cursor.next_wal_offset > wal_len {
        return Err(ComputePoolError::PersistenceError(format!(
            "replication cursor {} exceeds primary WAL length {wal_len}",
            cursor.next_wal_offset
        )));
    }

    let latest_checkpoint_wal_offset = primary_store.latest_checkpoint_wal_offset()?;
    let must_send_checkpoint = cursor.next_wal_offset < latest_checkpoint_wal_offset;
    let start_offset = if must_send_checkpoint {
        latest_checkpoint_wal_offset
    } else {
        cursor.next_wal_offset
    };
    let wal_entries = primary_store.wal_entries_from(start_offset, max_entries.max(1))?;
    let checkpoint = if must_send_checkpoint {
        primary_store.load_latest_checkpoint()?
    } else {
        None
    };

    Ok(CoordinatorReplicationBatch {
        source,
        checkpoint,
        wal_start_offset: start_offset,
        next_wal_offset: start_offset.saturating_add(wal_entries.len()),
        wal_entries,
    })
}

pub fn apply_coordinator_replication_batch<S: CoordinatorStateStore>(
    standby_store: &mut S,
    batch: &CoordinatorReplicationBatch,
) -> Result<CoordinatorReplicationCursor> {
    let progress = standby_store.commit_replication_atomic(batch)?;
    Ok(CoordinatorReplicationCursor {
        next_wal_offset: progress.next_source_wal_offset(),
    })
}

fn validate_replication_batch(
    current: Option<CoordinatorReplicationProgress>,
    current_checkpoint: Option<&CoordinatorPersistentState>,
    batch: &CoordinatorReplicationBatch,
) -> Result<CoordinatorReplicationProgress> {
    if batch.is_empty() {
        return Err(ComputePoolError::PersistenceError(
            "coordinator replication batch does not advance checkpoint or WAL state".to_owned(),
        ));
    }
    if batch.wal_entries.len() > MAX_COORDINATOR_WAL_BATCH_ENTRIES {
        return Err(ComputePoolError::PersistenceError(format!(
            "coordinator replication batch has {} WAL entries; limit is {MAX_COORDINATOR_WAL_BATCH_ENTRIES}",
            batch.wal_entries.len()
        )));
    }
    if batch
        .wal_entries
        .iter()
        .any(|entry| matches!(entry, CoordinatorWalEntry::CheckpointSaved { .. }))
    {
        return Err(ComputePoolError::PersistenceError(
            "replication batch cannot contain a caller-supplied CheckpointSaved entry".to_owned(),
        ));
    }
    let expected_next = batch
        .wal_start_offset
        .checked_add(batch.wal_entries.len())
        .ok_or_else(|| {
            ComputePoolError::PersistenceError(
                "coordinator replication source WAL offset overflow".to_owned(),
            )
        })?;
    if batch.next_wal_offset != expected_next {
        return Err(ComputePoolError::PersistenceError(format!(
            "replication next WAL offset {} does not equal start {} plus entry count {}",
            batch.next_wal_offset,
            batch.wal_start_offset,
            batch.wal_entries.len()
        )));
    }
    if batch.next_wal_offset > MAX_COORDINATOR_WAL_ENTRIES {
        return Err(ComputePoolError::PersistenceError(format!(
            "replication source WAL offset {} exceeds capacity {MAX_COORDINATOR_WAL_ENTRIES}",
            batch.next_wal_offset
        )));
    }

    match current {
        None => {
            if batch.wal_start_offset > 0 && batch.checkpoint.is_none() {
                return Err(ComputePoolError::PersistenceError(format!(
                    "initial replication batch starts at {} without a checkpoint",
                    batch.wal_start_offset
                )));
            }
            if batch.wal_start_offset == 0 && batch.checkpoint.is_some() {
                return Err(ComputePoolError::PersistenceError(
                    "initial replication checkpoint must advance a non-zero source WAL offset"
                        .to_owned(),
                ));
            }
        }
        Some(progress) => {
            if progress.source() != batch.source {
                return Err(ComputePoolError::PersistenceError(
                    "coordinator replication source domain, primary identity, or epoch mismatch"
                        .to_owned(),
                ));
            }
            let expected_start = progress.next_source_wal_offset();
            if batch.wal_start_offset < expected_start {
                return Err(ComputePoolError::PersistenceError(format!(
                    "replication batch overlaps or replays source WAL: start {}, expected {expected_start}",
                    batch.wal_start_offset
                )));
            }
            if batch.wal_start_offset > expected_start && batch.checkpoint.is_none() {
                return Err(ComputePoolError::PersistenceError(format!(
                    "replication batch leaves a source WAL gap: start {}, expected {expected_start}",
                    batch.wal_start_offset
                )));
            }
            if batch.checkpoint.is_some() && batch.wal_start_offset == expected_start {
                return Err(ComputePoolError::PersistenceError(
                    "replication checkpoint must be an explicit forward source-cursor jump"
                        .to_owned(),
                ));
            }
        }
    }

    if let (Some(current_checkpoint), Some(next_checkpoint)) =
        (current_checkpoint, batch.checkpoint.as_ref())
    {
        if next_checkpoint.last_checkpoint_height < current_checkpoint.last_checkpoint_height {
            return Err(ComputePoolError::PersistenceError(format!(
                "replication checkpoint height {} regresses below current height {}",
                next_checkpoint.last_checkpoint_height, current_checkpoint.last_checkpoint_height
            )));
        }
    }

    Ok(CoordinatorReplicationProgress::new(
        batch.source,
        batch.next_wal_offset,
    ))
}

pub fn persistence_schema_contains_required_tables(schema: &str) -> bool {
    REQUIRED_PERSISTENCE_TABLES
        .iter()
        .all(|table| schema.contains(&format!("CREATE TABLE IF NOT EXISTS {table}")))
        && schema.contains("PRAGMA journal_mode = WAL")
}

#[derive(Debug, Clone, Default)]
pub struct ProviderRegistry {
    providers: HashMap<ProviderId, RegisteredProvider>,
    blacklist: Blacklist,
    performance: HashMap<ProviderId, DevicePerformanceScore>,
}

impl ProviderRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_provider(
        &mut self,
        owner: Address,
        endpoint: impl Into<String>,
        stake_amount: u128,
        hardware: HardwareInfo,
        benchmark: ProviderBenchmark,
        now_secs: u64,
    ) -> Result<ProviderId> {
        if stake_amount < PROVIDER_REGISTRATION_STAKE {
            return Err(ComputePoolError::InsufficientRegistrationStake {
                actual: stake_amount,
                minimum: PROVIDER_REGISTRATION_STAKE,
            });
        }
        if !benchmark.is_within_tolerance() {
            return Err(ComputePoolError::BenchmarkOutOfRange {
                claimed: benchmark.claimed_tflops_x100,
                measured: benchmark.measured_tflops_x100,
                tolerance_bps: BENCHMARK_TOLERANCE_BPS,
            });
        }
        if hardware.fp16_tflops_x100 != benchmark.claimed_tflops_x100 {
            return Err(ComputePoolError::HardwareBenchmarkMismatch {
                hardware_claimed: hardware.fp16_tflops_x100,
                benchmark_claimed: benchmark.claimed_tflops_x100,
            });
        }

        let endpoint = endpoint.into();
        let provider_id = compute_provider_id(&owner, &endpoint);
        if self.blacklist.is_blacklisted(&provider_id, now_secs) {
            return Err(ComputePoolError::ProviderBlacklisted);
        }
        if self.providers.contains_key(&provider_id) {
            return Err(ComputePoolError::ProviderAlreadyRegistered);
        }

        self.providers.insert(
            provider_id,
            RegisteredProvider {
                provider_id,
                owner,
                endpoint,
                stake_amount,
                tier: hardware.tier(),
                hardware,
                status: ProviderStatus::Idle,
                last_heartbeat_height: 0,
                assigned_tasks: Vec::new(),
                stats: ProviderStats::default(),
                last_benchmark_epoch: benchmark.epoch,
            },
        );
        self.performance
            .insert(provider_id, DevicePerformanceScore::new(provider_id));
        Ok(provider_id)
    }

    pub fn provider(&self, provider_id: &ProviderId) -> Option<&RegisteredProvider> {
        self.providers.get(provider_id)
    }

    pub fn provider_mut(&mut self, provider_id: &ProviderId) -> Option<&mut RegisteredProvider> {
        self.providers.get_mut(provider_id)
    }

    pub fn blacklist(&self) -> &Blacklist {
        &self.blacklist
    }

    pub fn blacklist_mut(&mut self) -> &mut Blacklist {
        &mut self.blacklist
    }

    pub fn performance_score(&self, provider_id: &ProviderId) -> Option<&DevicePerformanceScore> {
        self.performance.get(provider_id)
    }

    pub fn performance_score_mut(
        &mut self,
        provider_id: &ProviderId,
    ) -> Option<&mut DevicePerformanceScore> {
        self.performance.get_mut(provider_id)
    }

    pub fn adaptive_timeout_ms(
        &self,
        provider_id: &ProviderId,
        config: &PipelineReliabilityConfig,
    ) -> u64 {
        if !config.adaptive_timeout {
            return config.base_timeout_ms;
        }
        self.performance
            .get(provider_id)
            .map_or(config.base_timeout_ms, |score| {
                score.adaptive_timeout_ms(config.base_timeout_ms)
            })
    }

    pub fn reset_provider_circuit(&mut self, provider_id: &ProviderId) -> Result<()> {
        let provider = self
            .providers
            .get_mut(provider_id)
            .ok_or(ComputePoolError::ProviderNotFound)?;
        let score = self
            .performance
            .get_mut(provider_id)
            .ok_or(ComputePoolError::ProviderNotFound)?;
        score.reset_circuit();
        provider.stats.consecutive_failures = 0;
        provider.status = if provider.assigned_tasks.is_empty() {
            ProviderStatus::Idle
        } else {
            ProviderStatus::Busy
        };
        Ok(())
    }

    pub fn heartbeat(
        &mut self,
        provider_id: &ProviderId,
        height: u64,
        current_vram_usage_mb: u32,
    ) -> Result<()> {
        let provider = self
            .providers
            .get_mut(provider_id)
            .ok_or(ComputePoolError::ProviderNotFound)?;
        provider
            .hardware
            .update_current_vram_usage(current_vram_usage_mb);
        provider.tier = provider.hardware.tier();
        provider.last_heartbeat_height = height;
        if provider.status == ProviderStatus::Stale {
            provider.status = if provider.assigned_tasks.is_empty() {
                ProviderStatus::Idle
            } else {
                ProviderStatus::Busy
            };
        }
        Ok(())
    }

    pub fn idle_providers(
        &self,
        min_tier: HardwareTier,
        required_vram_mb: u32,
        now_secs: u64,
    ) -> Vec<&RegisteredProvider> {
        let mut providers = self
            .providers
            .values()
            .filter(|provider| {
                provider.status == ProviderStatus::Idle
                    && provider.tier >= min_tier
                    && provider.hardware.can_allocate(required_vram_mb)
                    && !self
                        .performance
                        .get(&provider.provider_id)
                        .is_some_and(|score| score.circuit_open)
                    && !self
                        .blacklist
                        .is_blacklisted(&provider.provider_id, now_secs)
            })
            .collect::<Vec<_>>();
        providers.sort_by(|left, right| {
            left.load()
                .cmp(&right.load())
                .then_with(|| {
                    self.performance
                        .get(&right.provider_id)
                        .map_or(0, |score| score.score)
                        .cmp(
                            &self
                                .performance
                                .get(&left.provider_id)
                                .map_or(0, |score| score.score),
                        )
                })
                .then_with(|| right.tier.cmp(&left.tier))
                .then_with(|| {
                    right
                        .hardware
                        .allocatable_vram_mb()
                        .cmp(&left.hardware.allocatable_vram_mb())
                })
                .then_with(|| left.provider_id.cmp(&right.provider_id))
        });
        providers
    }

    fn idle_provider_ids(
        &self,
        min_tier: HardwareTier,
        required_vram_mb: u32,
        now_secs: u64,
        max_count: usize,
    ) -> Vec<ProviderId> {
        self.idle_providers(min_tier, required_vram_mb, now_secs)
            .into_iter()
            .take(max_count)
            .map(|provider| provider.provider_id)
            .collect()
    }

    fn mark_assigned(
        &mut self,
        provider_id: &ProviderId,
        task_id: TaskId,
        required_vram_mb: u32,
    ) -> Result<()> {
        let provider = self
            .providers
            .get_mut(provider_id)
            .ok_or(ComputePoolError::ProviderNotFound)?;
        if self
            .performance
            .get(provider_id)
            .is_some_and(|score| score.circuit_open)
        {
            return Err(ComputePoolError::CircuitBreakerOpen);
        }
        if !provider.hardware.can_allocate(required_vram_mb) {
            return Err(ComputePoolError::InsufficientVram {
                required_mb: required_vram_mb,
                available_mb: provider.hardware.allocatable_vram_mb(),
            });
        }
        provider.assigned_tasks.push(task_id);
        provider.status = ProviderStatus::Busy;
        Ok(())
    }

    fn complete_task(
        &mut self,
        provider_id: &ProviderId,
        task_id: &TaskId,
        success: bool,
        latency_ms: Option<u64>,
        circuit_breaker_failure_threshold: u8,
    ) -> Result<()> {
        let provider = self
            .providers
            .get_mut(provider_id)
            .ok_or(ComputePoolError::ProviderNotFound)?;
        provider.assigned_tasks.retain(|id| id != task_id);
        if success {
            provider.stats.completed_tasks = provider.stats.completed_tasks.saturating_add(1);
            provider.stats.consecutive_failures = 0;
        } else {
            provider.stats.failed_tasks = provider.stats.failed_tasks.saturating_add(1);
            provider.stats.consecutive_failures =
                provider.stats.consecutive_failures.saturating_add(1);
        }
        if let Some(latency_ms) = latency_ms {
            provider.stats.record_latency(latency_ms);
        }
        let score = self
            .performance
            .get_mut(provider_id)
            .ok_or(ComputePoolError::ProviderNotFound)?;
        if success {
            score.record_success(latency_ms);
        } else {
            score.record_failure(circuit_breaker_failure_threshold);
        }
        provider.status = if score.circuit_open {
            ProviderStatus::Disconnected
        } else if provider.assigned_tasks.is_empty() {
            ProviderStatus::Idle
        } else {
            ProviderStatus::Busy
        };
        Ok(())
    }

    fn cancel_task(&mut self, provider_id: &ProviderId, task_id: &TaskId) -> Result<()> {
        let provider = self
            .providers
            .get_mut(provider_id)
            .ok_or(ComputePoolError::ProviderNotFound)?;
        provider.assigned_tasks.retain(|id| id != task_id);
        if self
            .performance
            .get(provider_id)
            .is_some_and(|score| score.circuit_open)
        {
            provider.status = ProviderStatus::Disconnected;
        } else {
            provider.status = if provider.assigned_tasks.is_empty() {
                ProviderStatus::Idle
            } else {
                ProviderStatus::Busy
            };
        }
        Ok(())
    }

    fn disconnect_task(&mut self, provider_id: &ProviderId, task_id: &TaskId) -> Result<()> {
        let provider = self
            .providers
            .get_mut(provider_id)
            .ok_or(ComputePoolError::ProviderNotFound)?;
        provider.assigned_tasks.retain(|id| id != task_id);
        provider.status = ProviderStatus::Disconnected;
        Ok(())
    }

    fn mark_disconnected(&mut self, provider_id: &ProviderId) -> Result<()> {
        let provider = self
            .providers
            .get_mut(provider_id)
            .ok_or(ComputePoolError::ProviderNotFound)?;
        provider.assigned_tasks.clear();
        provider.status = ProviderStatus::Disconnected;
        Ok(())
    }

    fn record_share_result(&mut self, provider_id: &ProviderId, accepted: bool) -> Result<()> {
        let provider = self
            .providers
            .get_mut(provider_id)
            .ok_or(ComputePoolError::ProviderNotFound)?;
        if accepted {
            provider.stats.accepted_shares = provider.stats.accepted_shares.saturating_add(1);
        } else {
            provider.stats.rejected_shares = provider.stats.rejected_shares.saturating_add(1);
        }
        Ok(())
    }

    pub fn cleanup_stale(&mut self, current_height: u64, stale_after_heights: u64) {
        for provider in self.providers.values_mut() {
            if provider.status != ProviderStatus::Disconnected
                && current_height.saturating_sub(provider.last_heartbeat_height)
                    > stale_after_heights
            {
                provider.status = ProviderStatus::Stale;
            }
        }
    }

    pub fn blacklist_provider(
        &mut self,
        provider_id: ProviderId,
        now_secs: u64,
        reason: BlacklistReason,
    ) -> Result<BlacklistEntry> {
        if let Some(provider) = self.providers.get_mut(&provider_id) {
            provider.status = ProviderStatus::Disconnected;
        }
        let entry = self
            .blacklist
            .blacklist(provider_id, now_secs, reason)
            .clone();
        Ok(entry)
    }
}

#[derive(Debug, Clone)]
pub struct ShareTracker {
    shares: Vec<Share>,
    window_epochs: u64,
}

impl Default for ShareTracker {
    fn default() -> Self {
        Self::new(PPLNS_WINDOW_EPOCHS)
    }
}

impl ShareTracker {
    pub fn new(window_epochs: u64) -> Self {
        Self {
            shares: Vec::new(),
            window_epochs,
        }
    }

    pub fn record_share(&mut self, share: Share) -> Result<()> {
        if share.difficulty == 0 {
            return Err(ComputePoolError::InvalidShare);
        }
        self.shares.push(share);
        Ok(())
    }

    pub fn shares(&self) -> &[Share] {
        &self.shares
    }

    pub fn weighted_shares(
        &self,
        current_epoch: u64,
        current_height: u64,
    ) -> HashMap<ProviderId, u128> {
        let mut weights = HashMap::<ProviderId, u128>::new();
        for share in &self.shares {
            if !share.accepted || share.epoch > current_epoch {
                continue;
            }
            if current_epoch.saturating_sub(share.epoch) >= self.window_epochs {
                continue;
            }
            let blocks_elapsed = current_height.saturating_sub(share.height);
            let weight = decayed_share_weight(share.difficulty, blocks_elapsed);
            if weight == 0 {
                continue;
            }
            weights
                .entry(share.provider_id)
                .and_modify(|total| *total = total.saturating_add(weight))
                .or_insert(weight);
        }
        weights
    }

    pub fn reward_split(
        &self,
        total_reward_na: u128,
        current_epoch: u64,
        current_height: u64,
    ) -> Vec<(ProviderId, u128)> {
        let weights = self.weighted_shares(current_epoch, current_height);
        let total_weight = weights.values().copied().sum::<u128>();
        if total_reward_na == 0 || total_weight == 0 {
            return Vec::new();
        }

        let mut ordered = weights.into_iter().collect::<Vec<_>>();
        ordered.sort_by_key(|(provider_id, _)| *provider_id);

        let mut allocated = 0u128;
        let last_index = ordered.len().saturating_sub(1);
        ordered
            .into_iter()
            .enumerate()
            .map(|(index, (provider_id, weight))| {
                let amount = if index == last_index {
                    total_reward_na.saturating_sub(allocated)
                } else {
                    total_reward_na.saturating_mul(weight) / total_weight
                };
                allocated = allocated.saturating_add(amount);
                (provider_id, amount)
            })
            .collect()
    }
}

pub fn decayed_share_weight(difficulty: u64, blocks_elapsed: u64) -> u128 {
    if difficulty == 0 {
        return 0;
    }
    let factor = decay_factor_ppm(blocks_elapsed);
    u128::from(difficulty).saturating_mul(factor) / PPM_SCALE
}

pub fn decay_factor_ppm(blocks_elapsed: u64) -> u128 {
    let mut result = PPM_SCALE;
    let mut base = SHARE_WEIGHT_DECAY_PPM;
    let mut exponent = blocks_elapsed;
    while exponent > 0 {
        if exponent & 1 == 1 {
            result = result.saturating_mul(base) / PPM_SCALE;
        }
        exponent >>= 1;
        if exponent > 0 {
            base = base.saturating_mul(base) / PPM_SCALE;
        }
    }
    result
}

#[derive(Debug, Clone, Default)]
pub struct PoolCoordinator {
    pub registry: ProviderRegistry,
    pub shares: ShareTracker,
    reliability_config: PipelineReliabilityConfig,
    response_window_config: TieredResponseWindowConfig,
    assignments: HashMap<TaskId, Vec<TaskAssignment>>,
    active_tasks: HashMap<TaskId, ActiveTaskMetadata>,
    pending_rewards: Vec<PendingReward>,
    partial_results: Vec<PartialComputationResult>,
}

impl PoolCoordinator {
    fn active_challenge_wal_entry(&self, task_id: &TaskId) -> Option<CoordinatorWalEntry> {
        self.active_challenge_state_for_task(task_id)
            .map(CoordinatorWalEntry::ActiveChallengeRecorded)
    }

    fn reassignment_wal_entries(
        &self,
        outcomes: &[TaskReassignmentOutcome],
    ) -> Vec<CoordinatorWalEntry> {
        outcomes
            .iter()
            .filter_map(|outcome| match outcome {
                TaskReassignmentOutcome::Reassigned(reassignment) => {
                    self.active_challenge_wal_entry(&reassignment.task_id)
                }
                TaskReassignmentOutcome::NoCandidate { task_id, .. } => {
                    Some(CoordinatorWalEntry::ActiveChallengeCleared {
                        challenge_id: *task_id,
                    })
                }
            })
            .collect()
    }

    fn active_challenge_state_for_task(&self, task_id: &TaskId) -> Option<ActiveChallengeState> {
        let task = self.active_task(task_id);
        let assignments = self.task_assignments(task_id)?;
        Some(ActiveChallengeState::from_task_assignments(
            *task_id,
            task,
            assignments,
        ))
    }

    pub fn new(registry: ProviderRegistry) -> Self {
        Self::with_configs(
            registry,
            PipelineReliabilityConfig::default(),
            TieredResponseWindowConfig::default(),
        )
    }

    pub fn with_reliability_config(
        registry: ProviderRegistry,
        reliability_config: PipelineReliabilityConfig,
    ) -> Self {
        Self::with_configs(
            registry,
            reliability_config,
            TieredResponseWindowConfig::default(),
        )
    }

    pub fn with_configs(
        registry: ProviderRegistry,
        reliability_config: PipelineReliabilityConfig,
        response_window_config: TieredResponseWindowConfig,
    ) -> Self {
        Self {
            registry,
            shares: ShareTracker::default(),
            reliability_config,
            response_window_config,
            assignments: HashMap::new(),
            active_tasks: HashMap::new(),
            pending_rewards: Vec::new(),
            partial_results: Vec::new(),
        }
    }

    pub fn reliability_config(&self) -> &PipelineReliabilityConfig {
        &self.reliability_config
    }

    pub fn response_window_config(&self) -> &TieredResponseWindowConfig {
        &self.response_window_config
    }

    pub fn assignments(&self) -> &HashMap<TaskId, Vec<TaskAssignment>> {
        &self.assignments
    }

    pub fn task_assignments(&self, task_id: &TaskId) -> Option<&[TaskAssignment]> {
        self.assignments
            .get(task_id)
            .map(|assignments| assignments.as_slice())
    }

    pub fn active_task(&self, task_id: &TaskId) -> Option<ComputeTask> {
        self.active_tasks.get(task_id).map(|metadata| metadata.task)
    }

    pub fn pending_rewards(&self) -> &[PendingReward] {
        &self.pending_rewards
    }

    pub fn partial_results(&self) -> &[PartialComputationResult] {
        &self.partial_results
    }

    pub fn record_pending_reward(&mut self, reward: PendingReward) {
        if let Some(existing) = self.pending_rewards.iter_mut().find(|existing| {
            existing.provider_id == reward.provider_id && existing.epoch == reward.epoch
        }) {
            existing.amount = existing.amount.saturating_add(reward.amount);
        } else {
            self.pending_rewards.push(reward);
        }
    }

    pub fn record_partial_result(&mut self, result: PartialComputationResult) {
        if let Some(existing) = self.partial_results.iter_mut().find(|existing| {
            existing.challenge_id == result.challenge_id
                && existing.partition_id == result.partition_id
        }) {
            *existing = result;
        } else {
            self.partial_results.push(result);
        }
    }

    pub fn persistent_state(
        &self,
        current_epoch: u64,
        last_checkpoint_height: u64,
    ) -> CoordinatorPersistentState {
        CoordinatorPersistentState::from_coordinator(self, current_epoch, last_checkpoint_height)
    }

    pub fn checkpoint_to_store<S: CoordinatorStateStore>(
        &self,
        store: &mut S,
        current_epoch: u64,
        last_checkpoint_height: u64,
    ) -> Result<CoordinatorPersistentState> {
        let state = self.persistent_state(current_epoch, last_checkpoint_height);
        store.save_checkpoint(&state)?;
        Ok(state)
    }

    pub fn record_pending_reward_persistent<S: CoordinatorStateStore>(
        &mut self,
        store: &mut S,
        reward: PendingReward,
    ) -> Result<()> {
        let mut staged = self.clone();
        staged.record_pending_reward(reward);
        store.append_wal(CoordinatorWalEntry::PendingRewardRecorded(reward))?;
        *self = staged;
        Ok(())
    }

    pub fn record_partial_result_persistent<S: CoordinatorStateStore>(
        &mut self,
        store: &mut S,
        result: PartialComputationResult,
    ) -> Result<()> {
        let mut staged = self.clone();
        staged.record_partial_result(result.clone());
        store.append_wal(CoordinatorWalEntry::PartialResultRecorded(result.clone()))?;
        *self = staged;
        Ok(())
    }

    pub fn build_aggregated_compute_proof(
        &self,
        challenge_id: TaskId,
        miner_address: Address,
        partition_count: u32,
        timestamp_secs: u64,
        miner_signature: Vec<u8>,
    ) -> Result<ComputeProof> {
        let partial_results = self
            .partial_results
            .iter()
            .filter(|result| result.challenge_id == challenge_id)
            .cloned()
            .collect::<Vec<_>>();
        build_aggregated_compute_proof(
            challenge_id,
            miner_address,
            &partial_results,
            partition_count,
            timestamp_secs,
            miner_signature,
        )
    }

    pub fn assign_task(
        &mut self,
        task: ComputeTask,
        min_tier: HardwareTier,
        assigned_height: u64,
        deadline_height: u64,
        now_secs: u64,
    ) -> Result<TaskAssignment> {
        self.assign_task_replicas(
            task,
            min_tier,
            assigned_height,
            deadline_height,
            now_secs,
            1,
        )
        .and_then(|mut assignments| assignments.pop().ok_or(ComputePoolError::NoIdleProviders))
    }

    pub fn assign_task_persistent<S: CoordinatorStateStore>(
        &mut self,
        store: &mut S,
        task: ComputeTask,
        min_tier: HardwareTier,
        assigned_height: u64,
        deadline_height: u64,
        now_secs: u64,
    ) -> Result<TaskAssignment> {
        let mut staged = self.clone();
        let assignment =
            staged.assign_task(task, min_tier, assigned_height, deadline_height, now_secs)?;
        let wal_entry = staged
            .active_challenge_wal_entry(&task.task_id)
            .ok_or_else(|| {
                ComputePoolError::PersistenceError(
                    "assigned task is missing its active challenge state".to_owned(),
                )
            })?;
        store.append_wal(wal_entry)?;
        *self = staged;
        Ok(assignment)
    }

    pub fn assign_task_with_tier_window(
        &mut self,
        task: ComputeTask,
        min_tier: HardwareTier,
        assigned_height: u64,
        now_secs: u64,
    ) -> Result<TaskAssignment> {
        let deadline_height = self
            .response_window_config
            .deadline_height(assigned_height, min_tier);
        self.assign_task(task, min_tier, assigned_height, deadline_height, now_secs)
    }

    pub fn assign_task_with_tier_window_persistent<S: CoordinatorStateStore>(
        &mut self,
        store: &mut S,
        task: ComputeTask,
        min_tier: HardwareTier,
        assigned_height: u64,
        now_secs: u64,
    ) -> Result<TaskAssignment> {
        let mut staged = self.clone();
        let assignment =
            staged.assign_task_with_tier_window(task, min_tier, assigned_height, now_secs)?;
        let wal_entry = staged
            .active_challenge_wal_entry(&task.task_id)
            .ok_or_else(|| {
                ComputePoolError::PersistenceError(
                    "assigned task is missing its active challenge state".to_owned(),
                )
            })?;
        store.append_wal(wal_entry)?;
        *self = staged;
        Ok(assignment)
    }

    pub fn assign_task_speculative(
        &mut self,
        task: ComputeTask,
        min_tier: HardwareTier,
        assigned_height: u64,
        deadline_height: u64,
        now_secs: u64,
    ) -> Result<Vec<TaskAssignment>> {
        let replica_count = self.reliability_config.effective_replica_count();
        self.assign_task_replicas(
            task,
            min_tier,
            assigned_height,
            deadline_height,
            now_secs,
            replica_count,
        )
    }

    pub fn assign_task_speculative_persistent<S: CoordinatorStateStore>(
        &mut self,
        store: &mut S,
        task: ComputeTask,
        min_tier: HardwareTier,
        assigned_height: u64,
        deadline_height: u64,
        now_secs: u64,
    ) -> Result<Vec<TaskAssignment>> {
        let mut staged = self.clone();
        let assignments = staged.assign_task_speculative(
            task,
            min_tier,
            assigned_height,
            deadline_height,
            now_secs,
        )?;
        let wal_entry = staged
            .active_challenge_wal_entry(&task.task_id)
            .ok_or_else(|| {
                ComputePoolError::PersistenceError(
                    "assigned task is missing its active challenge state".to_owned(),
                )
            })?;
        store.append_wal(wal_entry)?;
        *self = staged;
        Ok(assignments)
    }

    pub fn assign_task_speculative_with_tier_window(
        &mut self,
        task: ComputeTask,
        min_tier: HardwareTier,
        assigned_height: u64,
        now_secs: u64,
    ) -> Result<Vec<TaskAssignment>> {
        let deadline_height = self
            .response_window_config
            .deadline_height(assigned_height, min_tier);
        self.assign_task_speculative(task, min_tier, assigned_height, deadline_height, now_secs)
    }

    pub fn assign_task_speculative_with_tier_window_persistent<S: CoordinatorStateStore>(
        &mut self,
        store: &mut S,
        task: ComputeTask,
        min_tier: HardwareTier,
        assigned_height: u64,
        now_secs: u64,
    ) -> Result<Vec<TaskAssignment>> {
        let mut staged = self.clone();
        let assignments = staged.assign_task_speculative_with_tier_window(
            task,
            min_tier,
            assigned_height,
            now_secs,
        )?;
        let wal_entry = staged
            .active_challenge_wal_entry(&task.task_id)
            .ok_or_else(|| {
                ComputePoolError::PersistenceError(
                    "assigned task is missing its active challenge state".to_owned(),
                )
            })?;
        store.append_wal(wal_entry)?;
        *self = staged;
        Ok(assignments)
    }

    fn assign_task_replicas(
        &mut self,
        task: ComputeTask,
        min_tier: HardwareTier,
        assigned_height: u64,
        deadline_height: u64,
        now_secs: u64,
        replica_count: usize,
    ) -> Result<Vec<TaskAssignment>> {
        if self.assignments.contains_key(&task.task_id) {
            return Err(ComputePoolError::TaskAlreadyAssigned);
        }
        let provider_ids = self.registry.idle_provider_ids(
            min_tier,
            task.required_vram_mb,
            now_secs,
            replica_count.max(1),
        );
        if provider_ids.is_empty() {
            return Err(ComputePoolError::NoIdleProviders);
        }

        let mut assignments = Vec::with_capacity(provider_ids.len());
        for provider_id in provider_ids {
            let available_mb = self
                .registry
                .provider(&provider_id)
                .map(|provider| provider.hardware.allocatable_vram_mb())
                .unwrap_or_default();
            if available_mb < task.required_vram_mb {
                return Err(ComputePoolError::InsufficientVram {
                    required_mb: task.required_vram_mb,
                    available_mb,
                });
            }
            self.registry
                .mark_assigned(&provider_id, task.task_id, task.required_vram_mb)?;
            assignments.push(TaskAssignment {
                task_id: task.task_id,
                provider_id,
                assigned_height,
                deadline_height,
                timeout_ms: self
                    .registry
                    .adaptive_timeout_ms(&provider_id, &self.reliability_config),
            });
        }
        self.assignments.insert(task.task_id, assignments.clone());
        self.active_tasks
            .insert(task.task_id, ActiveTaskMetadata { task, min_tier });
        Ok(assignments)
    }

    pub fn reassign_provider_tasks(
        &mut self,
        provider_id: ProviderId,
        assigned_height: u64,
        deadline_height: u64,
        now_secs: u64,
    ) -> Result<Vec<TaskReassignmentOutcome>> {
        let task_ids = self
            .assignments
            .iter()
            .filter(|(_, assignments)| {
                assignments
                    .iter()
                    .any(|assignment| assignment.provider_id == provider_id)
            })
            .map(|(task_id, _)| *task_id)
            .collect::<Vec<_>>();

        if task_ids.is_empty() {
            self.registry.mark_disconnected(&provider_id)?;
            return Ok(Vec::new());
        }

        let mut outcomes = Vec::with_capacity(task_ids.len());
        for task_id in task_ids {
            outcomes.push(self.reassign_task_from_provider(
                task_id,
                provider_id,
                TaskReassignmentReason::ProviderDisconnected,
                assigned_height,
                deadline_height,
                now_secs,
            )?);
        }
        Ok(outcomes)
    }

    pub fn reassign_provider_tasks_persistent<S: CoordinatorStateStore>(
        &mut self,
        store: &mut S,
        provider_id: ProviderId,
        assigned_height: u64,
        deadline_height: u64,
        now_secs: u64,
    ) -> Result<Vec<TaskReassignmentOutcome>> {
        let mut staged = self.clone();
        let outcomes = staged.reassign_provider_tasks(
            provider_id,
            assigned_height,
            deadline_height,
            now_secs,
        )?;
        let wal_entries = staged.reassignment_wal_entries(&outcomes);
        store.append_wal_batch(&wal_entries)?;
        *self = staged;
        Ok(outcomes)
    }

    pub fn reassign_provider_tasks_with_tier_window(
        &mut self,
        provider_id: ProviderId,
        assigned_height: u64,
        now_secs: u64,
    ) -> Result<Vec<TaskReassignmentOutcome>> {
        let task_ids = self
            .assignments
            .iter()
            .filter(|(_, assignments)| {
                assignments
                    .iter()
                    .any(|assignment| assignment.provider_id == provider_id)
            })
            .map(|(task_id, _)| *task_id)
            .collect::<Vec<_>>();

        if task_ids.is_empty() {
            self.registry.mark_disconnected(&provider_id)?;
            return Ok(Vec::new());
        }

        let mut outcomes = Vec::with_capacity(task_ids.len());
        for task_id in task_ids {
            let deadline_height = self.reassignment_deadline_for_task(task_id, assigned_height)?;
            outcomes.push(self.reassign_task_from_provider(
                task_id,
                provider_id,
                TaskReassignmentReason::ProviderDisconnected,
                assigned_height,
                deadline_height,
                now_secs,
            )?);
        }
        Ok(outcomes)
    }

    pub fn reassign_provider_tasks_with_tier_window_persistent<S: CoordinatorStateStore>(
        &mut self,
        store: &mut S,
        provider_id: ProviderId,
        assigned_height: u64,
        now_secs: u64,
    ) -> Result<Vec<TaskReassignmentOutcome>> {
        let mut staged = self.clone();
        let outcomes = staged.reassign_provider_tasks_with_tier_window(
            provider_id,
            assigned_height,
            now_secs,
        )?;
        let wal_entries = staged.reassignment_wal_entries(&outcomes);
        store.append_wal_batch(&wal_entries)?;
        *self = staged;
        Ok(outcomes)
    }

    pub fn reassign_deadline_approaching_tasks(
        &mut self,
        current_height: u64,
        safety_margin_heights: u64,
        assigned_height: u64,
        deadline_height: u64,
        now_secs: u64,
    ) -> Result<Vec<TaskReassignmentOutcome>> {
        let threshold = current_height.saturating_add(safety_margin_heights);
        let stale_assignments = self
            .assignments
            .values()
            .flat_map(|assignments| assignments.iter())
            .filter(|assignment| assignment.deadline_height <= threshold)
            .map(|assignment| (assignment.task_id, assignment.provider_id))
            .collect::<Vec<_>>();

        let mut outcomes = Vec::with_capacity(stale_assignments.len());
        for (task_id, provider_id) in stale_assignments {
            if !self.assignment_contains_provider(&task_id, &provider_id) {
                continue;
            }
            outcomes.push(self.reassign_task_from_provider(
                task_id,
                provider_id,
                TaskReassignmentReason::DeadlineApproaching,
                assigned_height,
                deadline_height,
                now_secs,
            )?);
        }
        Ok(outcomes)
    }

    pub fn reassign_deadline_approaching_tasks_persistent<S: CoordinatorStateStore>(
        &mut self,
        store: &mut S,
        current_height: u64,
        safety_margin_heights: u64,
        assigned_height: u64,
        deadline_height: u64,
        now_secs: u64,
    ) -> Result<Vec<TaskReassignmentOutcome>> {
        let mut staged = self.clone();
        let outcomes = staged.reassign_deadline_approaching_tasks(
            current_height,
            safety_margin_heights,
            assigned_height,
            deadline_height,
            now_secs,
        )?;
        let wal_entries = staged.reassignment_wal_entries(&outcomes);
        store.append_wal_batch(&wal_entries)?;
        *self = staged;
        Ok(outcomes)
    }

    pub fn reassign_deadline_approaching_tasks_with_tier_window(
        &mut self,
        current_height: u64,
        safety_margin_heights: u64,
        assigned_height: u64,
        now_secs: u64,
    ) -> Result<Vec<TaskReassignmentOutcome>> {
        let threshold = current_height.saturating_add(safety_margin_heights);
        let stale_assignments = self
            .assignments
            .values()
            .flat_map(|assignments| assignments.iter())
            .filter(|assignment| assignment.deadline_height <= threshold)
            .map(|assignment| (assignment.task_id, assignment.provider_id))
            .collect::<Vec<_>>();

        let mut outcomes = Vec::with_capacity(stale_assignments.len());
        for (task_id, provider_id) in stale_assignments {
            if !self.assignment_contains_provider(&task_id, &provider_id) {
                continue;
            }
            let deadline_height = self.reassignment_deadline_for_task(task_id, assigned_height)?;
            outcomes.push(self.reassign_task_from_provider(
                task_id,
                provider_id,
                TaskReassignmentReason::DeadlineApproaching,
                assigned_height,
                deadline_height,
                now_secs,
            )?);
        }
        Ok(outcomes)
    }

    pub fn reassign_deadline_approaching_tasks_with_tier_window_persistent<
        S: CoordinatorStateStore,
    >(
        &mut self,
        store: &mut S,
        current_height: u64,
        safety_margin_heights: u64,
        assigned_height: u64,
        now_secs: u64,
    ) -> Result<Vec<TaskReassignmentOutcome>> {
        let mut staged = self.clone();
        let outcomes = staged.reassign_deadline_approaching_tasks_with_tier_window(
            current_height,
            safety_margin_heights,
            assigned_height,
            now_secs,
        )?;
        let wal_entries = staged.reassignment_wal_entries(&outcomes);
        store.append_wal_batch(&wal_entries)?;
        *self = staged;
        Ok(outcomes)
    }

    fn reassignment_deadline_for_task(&self, task_id: TaskId, assigned_height: u64) -> Result<u64> {
        let min_tier = self
            .active_tasks
            .get(&task_id)
            .ok_or(ComputePoolError::TaskNotAssigned)?
            .min_tier;
        Ok(self
            .response_window_config
            .deadline_height(assigned_height, min_tier))
    }

    fn reassign_task_from_provider(
        &mut self,
        task_id: TaskId,
        from_provider_id: ProviderId,
        reason: TaskReassignmentReason,
        assigned_height: u64,
        deadline_height: u64,
        now_secs: u64,
    ) -> Result<TaskReassignmentOutcome> {
        let metadata = *self
            .active_tasks
            .get(&task_id)
            .ok_or(ComputePoolError::TaskNotAssigned)?;
        if !self.assignment_contains_provider(&task_id, &from_provider_id) {
            return Err(ComputePoolError::ProviderNotAssignedToTask);
        }

        let excluded_provider_ids = self
            .assignments
            .get(&task_id)
            .map(|assignments| {
                assignments
                    .iter()
                    .map(|assignment| assignment.provider_id)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let candidate_provider_id = self
            .registry
            .idle_providers(metadata.min_tier, metadata.task.required_vram_mb, now_secs)
            .into_iter()
            .find(|provider| !excluded_provider_ids.contains(&provider.provider_id))
            .map(|provider| provider.provider_id);

        self.remove_assignment_from_provider(&task_id, &from_provider_id);
        match reason {
            TaskReassignmentReason::ProviderDisconnected => {
                self.registry.disconnect_task(&from_provider_id, &task_id)?
            }
            TaskReassignmentReason::DeadlineApproaching => {
                self.registry.cancel_task(&from_provider_id, &task_id)?
            }
        }

        let Some(to_provider_id) = candidate_provider_id else {
            if self
                .assignments
                .get(&task_id)
                .is_none_or(|assignments| assignments.is_empty())
            {
                self.assignments.remove(&task_id);
                self.active_tasks.remove(&task_id);
            }
            return Ok(TaskReassignmentOutcome::NoCandidate {
                task_id,
                partition_index: metadata.task.partition_index,
                from_provider_id,
                reason,
            });
        };

        self.registry
            .mark_assigned(&to_provider_id, task_id, metadata.task.required_vram_mb)?;
        let assignment = TaskAssignment {
            task_id,
            provider_id: to_provider_id,
            assigned_height,
            deadline_height,
            timeout_ms: self
                .registry
                .adaptive_timeout_ms(&to_provider_id, &self.reliability_config),
        };
        self.assignments
            .entry(task_id)
            .or_default()
            .push(assignment);

        Ok(TaskReassignmentOutcome::Reassigned(TaskReassignment {
            task_id,
            partition_index: metadata.task.partition_index,
            from_provider_id,
            to_provider_id,
            reason,
            assigned_height,
            deadline_height,
            timeout_ms: assignment.timeout_ms,
        }))
    }

    fn assignment_contains_provider(&self, task_id: &TaskId, provider_id: &ProviderId) -> bool {
        self.assignments.get(task_id).is_some_and(|assignments| {
            assignments
                .iter()
                .any(|assignment| &assignment.provider_id == provider_id)
        })
    }

    fn remove_assignment_from_provider(&mut self, task_id: &TaskId, provider_id: &ProviderId) {
        if let Some(assignments) = self.assignments.get_mut(task_id) {
            assignments.retain(|assignment| &assignment.provider_id != provider_id);
        }
    }

    pub fn submit_share(&mut self, share: Share, latency_ms: Option<u64>) -> Result<()> {
        if share.difficulty == 0 {
            return Err(ComputePoolError::InvalidShare);
        }
        let is_assigned = self
            .assignments
            .get(&share.task_id)
            .ok_or(ComputePoolError::TaskNotAssigned)?
            .iter()
            .any(|assignment| assignment.provider_id == share.provider_id);
        if !is_assigned {
            return Err(ComputePoolError::ProviderNotAssignedToTask);
        }

        self.registry
            .record_share_result(&share.provider_id, share.accepted)?;
        self.shares.record_share(share)?;
        if share.accepted {
            let assigned_provider_ids = self
                .assignments
                .get(&share.task_id)
                .map(|assignments| {
                    assignments
                        .iter()
                        .map(|assignment| assignment.provider_id)
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            for assigned_provider_id in assigned_provider_ids {
                if assigned_provider_id == share.provider_id {
                    self.registry.complete_task(
                        &assigned_provider_id,
                        &share.task_id,
                        true,
                        latency_ms,
                        self.reliability_config.circuit_breaker_failure_threshold,
                    )?;
                } else {
                    self.registry
                        .cancel_task(&assigned_provider_id, &share.task_id)?;
                }
            }
            self.assignments.remove(&share.task_id);
            self.active_tasks.remove(&share.task_id);
        } else {
            self.registry.complete_task(
                &share.provider_id,
                &share.task_id,
                false,
                latency_ms,
                self.reliability_config.circuit_breaker_failure_threshold,
            )?;
            let should_remove = if let Some(assignments) = self.assignments.get_mut(&share.task_id)
            {
                assignments.retain(|assignment| assignment.provider_id != share.provider_id);
                assignments.is_empty()
            } else {
                false
            };
            if should_remove {
                self.assignments.remove(&share.task_id);
                self.active_tasks.remove(&share.task_id);
            }
        }
        Ok(())
    }

    pub fn submit_share_persistent<S: CoordinatorStateStore>(
        &mut self,
        store: &mut S,
        share: Share,
        latency_ms: Option<u64>,
    ) -> Result<()> {
        let mut staged = self.clone();
        let was_assigned = staged.assignments.contains_key(&share.task_id);
        staged.submit_share(share, latency_ms)?;
        let mut wal_entries = vec![CoordinatorWalEntry::ShareRecorded(share)];
        if was_assigned && !staged.assignments.contains_key(&share.task_id) {
            wal_entries.push(CoordinatorWalEntry::ActiveChallengeCleared {
                challenge_id: share.task_id,
            });
        } else if staged.assignments.contains_key(&share.task_id) {
            let wal_entry = staged
                .active_challenge_wal_entry(&share.task_id)
                .ok_or_else(|| {
                    ComputePoolError::PersistenceError(
                        "assigned task is missing its active challenge state".to_owned(),
                    )
                })?;
            wal_entries.push(wal_entry);
        }
        store.append_wal_batch(&wal_entries)?;
        *self = staged;
        Ok(())
    }

    pub fn reward_split(
        &self,
        total_reward_na: u128,
        current_epoch: u64,
        current_height: u64,
    ) -> Vec<(ProviderId, u128)> {
        self.shares
            .reward_split(total_reward_na, current_epoch, current_height)
    }

    pub fn build_epoch_settlement_snapshot(
        &self,
        epoch: u64,
        total_reward_na: u128,
        current_height: u64,
    ) -> EpochSettlementSnapshot {
        let reward_split = self.reward_split(total_reward_na, epoch, current_height);
        let weighted_shares = self.shares.weighted_shares(epoch, current_height);
        let mut allocations = reward_split
            .into_iter()
            .map(
                |(provider_id, reward_amount)| ProviderSettlementAllocation {
                    provider_id,
                    epoch,
                    share_weight: weighted_shares
                        .get(&provider_id)
                        .copied()
                        .unwrap_or_default(),
                    reward_amount,
                },
            )
            .collect::<Vec<_>>();
        allocations.sort_by_key(|allocation| allocation.provider_id);
        EpochSettlementSnapshot {
            epoch,
            total_reward_na,
            merkle_root: build_settlement_merkle_root(&allocations),
            allocations,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nuls_core::{AddressType, ChainId, CryptoSuite};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[derive(Default)]
    struct FailingCoordinatorStateStore {
        inner: InMemoryCoordinatorStateStore,
        fail_writes: bool,
    }

    impl CoordinatorStateStore for FailingCoordinatorStateStore {
        fn commit_atomic(
            &mut self,
            checkpoint: Option<&CoordinatorPersistentState>,
            wal_entries: &[CoordinatorWalEntry],
        ) -> Result<()> {
            if self.fail_writes {
                return Err(ComputePoolError::PersistenceError(
                    "injected WAL failure".to_owned(),
                ));
            }
            self.inner.commit_atomic(checkpoint, wal_entries)
        }

        fn load_latest_checkpoint(&self) -> Result<Option<CoordinatorPersistentState>> {
            self.inner.load_latest_checkpoint()
        }

        fn wal_entry_count(&self) -> Result<usize> {
            self.inner.wal_entry_count()
        }

        fn wal_entries_from(
            &self,
            start_offset: usize,
            max_entries: usize,
        ) -> Result<Vec<CoordinatorWalEntry>> {
            self.inner.wal_entries_from(start_offset, max_entries)
        }

        fn latest_checkpoint_wal_offset(&self) -> Result<usize> {
            self.inner.latest_checkpoint_wal_offset()
        }

        fn replication_progress(&self) -> Result<Option<CoordinatorReplicationProgress>> {
            self.inner.replication_progress()
        }

        fn commit_replication_atomic(
            &mut self,
            batch: &CoordinatorReplicationBatch,
        ) -> Result<CoordinatorReplicationProgress> {
            if self.fail_writes {
                return Err(ComputePoolError::PersistenceError(
                    "injected WAL failure".to_owned(),
                ));
            }
            self.inner.commit_replication_atomic(batch)
        }
    }

    fn address(seed: u8) -> Address {
        Address::from_public_key(
            ChainId::new(1).unwrap(),
            AddressType::External,
            CryptoSuite::Ed25519,
            [seed; NulsHash::LENGTH],
        )
    }

    fn gpu(
        name: &str,
        total_vram_mb: u32,
        current_vram_usage_mb: u32,
        tflops_x100: u64,
    ) -> HardwareInfo {
        HardwareInfo::new(
            BackendType::Metal,
            name,
            1,
            total_vram_mb,
            current_vram_usage_mb,
            tflops_x100,
        )
    }

    fn coordinator_store_test_path(label: &str) -> PathBuf {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        std::env::temp_dir().join(format!(
            "nuls-compute-pool-{label}-{}-{}.redb",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ))
    }

    fn coordinator_store_test_domain(seed: u8) -> CoordinatorPersistenceDomain {
        CoordinatorPersistenceDomain::new(1, [seed; NulsHash::LENGTH]).unwrap()
    }

    fn coordinator_replication_test_source(
        domain_seed: u8,
        identity_seed: u8,
        epoch: u64,
    ) -> CoordinatorReplicationSource {
        CoordinatorReplicationSource::new(
            coordinator_store_test_domain(domain_seed),
            [identity_seed; NulsHash::LENGTH],
            epoch,
        )
        .unwrap()
    }

    fn coordinator_store_test_state() -> CoordinatorPersistentState {
        let provider_id = [7u8; NulsHash::LENGTH];
        let challenge_id = [8u8; NulsHash::LENGTH];
        CoordinatorPersistentState {
            providers: vec![ProviderRecord {
                provider_id,
                owner: address(7),
                endpoint: "https://compute.example.invalid/v1".to_owned(),
                hardware: HardwareInfo::new(
                    BackendType::Other("deterministic-test".to_owned()),
                    "test-device",
                    2,
                    24_576,
                    1_024,
                    2_500,
                ),
                tier: HardwareTier::Tier3HighGpu,
                status: ProviderStatus::Busy,
                total_accepted_shares: 9,
                total_settled_reward: 10,
                stake_amount: PROVIDER_REGISTRATION_STAKE,
                verified_tflops_x100: 2_500,
                last_heartbeat_height: 98,
                last_rebenchmark_epoch: 4,
            }],
            current_epoch_shares: vec![Share {
                provider_id,
                task_id: challenge_id,
                epoch: 4,
                height: 99,
                difficulty: 123,
                accepted: true,
            }],
            pending_rewards: vec![PendingReward {
                provider_id,
                epoch: 4,
                amount: 456,
            }],
            active_challenges: vec![ActiveChallengeState {
                challenge_id,
                pending_partitions: vec![0, 2],
                assigned_providers: vec![provider_id],
                assigned_height: 90,
                deadline_height: 120,
                timeout_ms: 30_000,
            }],
            partial_computation_results: vec![PartialComputationResult {
                challenge_id,
                partition_id: 0,
                provider_id,
                result_hash: [9u8; NulsHash::LENGTH],
                intermediate_hashes: vec![[10u8; NulsHash::LENGTH]],
                row_range_start: 0,
                row_range_end: 32,
                computation_time_ms: 77,
                received_at: 100,
            }],
            provider_performance_scores: vec![ProviderPerformanceRecord {
                provider_id,
                avg_latency_ms: 50,
                p99_latency_ms: 80,
                success_rate_bps: 9_900,
                composite_score: 2_000,
                consecutive_failures: 0,
                circuit_open: false,
                total_tasks_completed: 12,
                last_updated_epoch: 4,
            }],
            pplns_share_history: vec![PplnsShareRecord {
                provider_id,
                task_id: challenge_id,
                epoch: 3,
                block_height: 80,
                share_weight: 100,
                challenge_difficulty: 101,
                accepted: true,
            }],
            blacklist_entries: vec![BlacklistPersistEntry {
                provider_id,
                consecutive_blacklists: 1,
                blacklisted_at_secs: 1_000,
                ttl_secs: 300,
                reason: BlacklistReason::OperatorAction,
            }],
            last_checkpoint_height: 100,
        }
    }

    #[test]
    fn redb_coordinator_store_atomically_recovers_checkpoint_and_wal_after_reopen() {
        let path = coordinator_store_test_path("recover");
        let domain = coordinator_store_test_domain(1);
        let checkpoint = coordinator_store_test_state();
        let entries = vec![
            CoordinatorWalEntry::PendingRewardRecorded(PendingReward {
                provider_id: [7u8; NulsHash::LENGTH],
                epoch: 4,
                amount: 44,
            }),
            CoordinatorWalEntry::ActiveChallengeCleared {
                challenge_id: [8u8; NulsHash::LENGTH],
            },
        ];
        let mut expected = checkpoint.clone();
        expected.replay_wal_entries(entries.iter());

        {
            let mut store = RedbCoordinatorStateStore::open(&path, domain).unwrap();
            store.commit_atomic(Some(&checkpoint), &entries).unwrap();
            assert_eq!(store.wal_entry_count().unwrap(), entries.len() + 1);
            assert_eq!(store.latest_checkpoint_wal_offset().unwrap(), 1);
            store.validate_for_production().unwrap();
        }

        let reopened = RedbCoordinatorStateStore::open(&path, domain).unwrap();
        assert_eq!(reopened.load_latest_checkpoint().unwrap(), Some(checkpoint));
        assert_eq!(reopened.recover_latest_state().unwrap(), Some(expected));
        drop(reopened);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn redb_coordinator_store_round_trips_every_public_wal_variant() {
        let path = coordinator_store_test_path("wal-codec");
        let domain = coordinator_store_test_domain(8);
        let state = coordinator_store_test_state();
        let entries = vec![
            CoordinatorWalEntry::ProviderRecorded(state.providers[0].clone()),
            CoordinatorWalEntry::ActiveChallengeRecorded(state.active_challenges[0].clone()),
            CoordinatorWalEntry::ActiveChallengeCleared {
                challenge_id: state.active_challenges[0].challenge_id,
            },
            CoordinatorWalEntry::ShareRecorded(state.current_epoch_shares[0]),
            CoordinatorWalEntry::PendingRewardRecorded(state.pending_rewards[0]),
            CoordinatorWalEntry::PartialResultRecorded(
                state.partial_computation_results[0].clone(),
            ),
            CoordinatorWalEntry::ProviderPerformanceRecorded(state.provider_performance_scores[0]),
            CoordinatorWalEntry::BlacklistRecorded(state.blacklist_entries[0]),
        ];

        {
            let mut store = RedbCoordinatorStateStore::open(&path, domain).unwrap();
            store.append_wal_batch(&entries).unwrap();
        }
        let reopened = RedbCoordinatorStateStore::open(&path, domain).unwrap();
        assert_eq!(
            reopened.wal_entries_from(0, entries.len()).unwrap(),
            entries
        );
        drop(reopened);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn redb_coordinator_store_rejects_domain_mismatch_and_corrupt_tail() {
        use nuls_storage::{RedbEngine, StorageBackend, StorageConfig, StorageEngine};

        let domain_path = coordinator_store_test_path("domain");
        drop(
            RedbCoordinatorStateStore::open(&domain_path, coordinator_store_test_domain(2))
                .unwrap(),
        );
        assert!(
            RedbCoordinatorStateStore::open(&domain_path, coordinator_store_test_domain(3))
                .is_err()
        );
        std::fs::remove_file(domain_path).unwrap();

        let tail_path = coordinator_store_test_path("tail");
        let domain = coordinator_store_test_domain(4);
        drop(RedbCoordinatorStateStore::open(&tail_path, domain).unwrap());
        let engine = RedbEngine::open(
            &tail_path,
            &StorageConfig {
                backend: StorageBackend::Redb,
            },
        )
        .unwrap();
        engine
            .put(
                COORDINATOR_REDB_COLUMN_FAMILY,
                &coordinator_wal_key(0),
                b"damaged-tail",
            )
            .unwrap();
        drop(engine);
        assert!(RedbCoordinatorStateStore::open(&tail_path, domain).is_err());
        std::fs::remove_file(tail_path).unwrap();

        let record_path = coordinator_store_test_path("record-corruption");
        let domain = coordinator_store_test_domain(9);
        {
            let mut store = RedbCoordinatorStateStore::open(&record_path, domain).unwrap();
            store
                .append_wal(CoordinatorWalEntry::PendingRewardRecorded(PendingReward {
                    provider_id: [1u8; NulsHash::LENGTH],
                    epoch: 1,
                    amount: 1,
                }))
                .unwrap();
        }
        let engine = RedbEngine::open(
            &record_path,
            &StorageConfig {
                backend: StorageBackend::Redb,
            },
        )
        .unwrap();
        let mut record = engine
            .get(COORDINATOR_REDB_COLUMN_FAMILY, &coordinator_wal_key(0))
            .unwrap()
            .unwrap();
        *record.last_mut().unwrap() ^= 0x01;
        engine
            .put(
                COORDINATOR_REDB_COLUMN_FAMILY,
                &coordinator_wal_key(0),
                &record,
            )
            .unwrap();
        drop(engine);
        assert!(RedbCoordinatorStateStore::open(&record_path, domain).is_err());
        std::fs::remove_file(record_path).unwrap();
    }

    #[test]
    fn redb_coordinator_store_rejects_oversized_batch_without_partial_commit() {
        let path = coordinator_store_test_path("capacity");
        let domain = coordinator_store_test_domain(5);
        let mut store = RedbCoordinatorStateStore::open(&path, domain).unwrap();
        let entries = vec![
            CoordinatorWalEntry::CheckpointSaved {
                last_checkpoint_height: 1,
            };
            MAX_COORDINATOR_WAL_BATCH_ENTRIES + 1
        ];

        assert!(store
            .commit_atomic(Some(&CoordinatorPersistentState::empty(1)), &entries)
            .is_err());
        assert!(store
            .append_wal(CoordinatorWalEntry::CheckpointSaved {
                last_checkpoint_height: 1,
            })
            .is_err());
        assert_eq!(store.wal_entry_count().unwrap(), 0);
        assert_eq!(store.load_latest_checkpoint().unwrap(), None);
        drop(store);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn redb_coordinator_store_rejects_oversized_record_without_partial_commit() {
        let path = coordinator_store_test_path("record-capacity");
        let domain = coordinator_store_test_domain(6);
        let mut store = RedbCoordinatorStateStore::open(&path, domain).unwrap();
        let mut checkpoint = coordinator_store_test_state();
        checkpoint.providers[0].endpoint = "x".repeat(16 * 1024 + 1);

        assert!(store.commit_atomic(Some(&checkpoint), &[]).is_err());
        assert_eq!(store.wal_entry_count().unwrap(), 0);
        assert_eq!(store.load_latest_checkpoint().unwrap(), None);
        drop(store);
        std::fs::remove_file(path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn redb_coordinator_store_is_owner_only_single_writer_and_rejects_symlinks() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let path = coordinator_store_test_path("file-safety");
        let link_path = coordinator_store_test_path("file-safety-link");
        let domain = coordinator_store_test_domain(7);
        let store = RedbCoordinatorStateStore::open(&path, domain).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(RedbCoordinatorStateStore::open(&path, domain).is_err());
        drop(store);

        symlink(&path, &link_path).unwrap();
        assert!(RedbCoordinatorStateStore::open(&link_path, domain).is_err());
        std::fs::remove_file(link_path).unwrap();
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn in_memory_coordinator_store_is_rejected_for_production() {
        let memory = InMemoryCoordinatorStateStore::new();
        assert_eq!(
            memory.availability(),
            CoordinatorStateStoreAvailability::Experimental
        );
        assert!(memory.validate_for_production().is_err());
    }

    fn benchmark(tflops_x100: u64) -> ProviderBenchmark {
        ProviderBenchmark::new(tflops_x100, tflops_x100, 3)
    }

    fn register(
        registry: &mut ProviderRegistry,
        seed: u8,
        endpoint: &str,
        hardware: HardwareInfo,
    ) -> ProviderId {
        let tflops_x100 = hardware.fp16_tflops_x100;
        registry
            .register_provider(
                address(seed),
                endpoint,
                PROVIDER_REGISTRATION_STAKE,
                hardware,
                benchmark(tflops_x100),
                0,
            )
            .unwrap()
    }

    fn task(required_vram_mb: u32, partition_index: u32) -> ComputeTask {
        ComputeTask::new(
            NulsHash::digest([partition_index as u8; 8]),
            required_vram_mb,
            1_000,
            100,
            partition_index,
            4,
        )
    }

    fn partial_result(
        challenge_id: TaskId,
        partition_id: u32,
        provider_seed: u8,
        row_range: (u32, u32),
        result_seed: u8,
        computation_time_ms: u32,
    ) -> PartialComputationResult {
        PartialComputationResult {
            challenge_id,
            partition_id,
            provider_id: [provider_seed; NulsHash::LENGTH],
            result_hash: [result_seed; NulsHash::LENGTH],
            intermediate_hashes: vec![[result_seed.saturating_add(1); NulsHash::LENGTH]],
            row_range_start: row_range.0,
            row_range_end: row_range.1,
            computation_time_ms,
            received_at: 1_000 + u64::from(partition_id),
        }
    }

    fn allocation(
        provider_seed: u8,
        epoch: u64,
        share_weight: u128,
        reward_amount: u128,
    ) -> ProviderSettlementAllocation {
        ProviderSettlementAllocation {
            provider_id: [provider_seed; NulsHash::LENGTH],
            epoch,
            share_weight,
            reward_amount,
        }
    }

    fn assert_wal_tail_share_then_cleared(
        wal: &[CoordinatorWalEntry],
        task_id: TaskId,
        accepted: bool,
    ) {
        assert!(matches!(
            wal.get(wal.len().saturating_sub(2)),
            Some(CoordinatorWalEntry::ShareRecorded(Share {
                task_id: recorded_task_id,
                accepted: recorded_accepted,
                ..
            })) if *recorded_task_id == task_id && *recorded_accepted == accepted
        ));
        assert!(matches!(
            wal.last(),
            Some(CoordinatorWalEntry::ActiveChallengeCleared { challenge_id })
            if *challenge_id == task_id
        ));
    }

    fn assert_wal_tail_share_then_recorded(
        wal: &[CoordinatorWalEntry],
        task_id: TaskId,
        accepted: bool,
    ) {
        assert!(matches!(
            wal.get(wal.len().saturating_sub(2)),
            Some(CoordinatorWalEntry::ShareRecorded(Share {
                task_id: recorded_task_id,
                accepted: recorded_accepted,
                ..
            })) if *recorded_task_id == task_id && *recorded_accepted == accepted
        ));
        assert!(matches!(
            wal.last(),
            Some(CoordinatorWalEntry::ActiveChallengeRecorded(_))
        ));
    }

    fn assert_challenge_absent(state: &CoordinatorPersistentState, task_id: TaskId) {
        assert!(state
            .active_challenges
            .iter()
            .all(|challenge| challenge.challenge_id != task_id));
    }

    #[test]
    fn hardware_tier_and_allocatable_vram_use_current_usage() {
        let hardware = gpu("m2-pro", 16 * 1024, 4 * 1024, 800);

        assert_eq!(hardware.tier(), HardwareTier::Tier2MidGpu);
        assert_eq!(hardware.available_vram_mb(), 12 * 1024);
        assert_eq!(hardware.allocatable_vram_mb(), 10_598);

        let constrained = gpu("busy-gpu", 16 * 1024, 15 * 1024, 800);
        assert_eq!(constrained.allocatable_vram_mb(), 460);
        assert!(!constrained.can_allocate(512));
    }

    #[test]
    fn tiered_response_window_matches_prd_defaults() {
        let config = TieredResponseWindowConfig::default();

        assert_eq!(
            config.window_blocks_for_tier(HardwareTier::Tier0Cpu),
            DEFAULT_TIER01_RESPONSE_WINDOW_BLOCKS
        );
        assert_eq!(
            config.window_blocks_for_tier(HardwareTier::Tier1EntryGpu),
            DEFAULT_TIER01_RESPONSE_WINDOW_BLOCKS
        );
        assert_eq!(
            config.window_blocks_for_tier(HardwareTier::Tier2MidGpu),
            DEFAULT_TIER2_RESPONSE_WINDOW_BLOCKS
        );
        assert_eq!(
            config.window_blocks_for_tier(HardwareTier::Tier3HighGpu),
            DEFAULT_TIER34_RESPONSE_WINDOW_BLOCKS
        );
        assert_eq!(
            config.window_blocks_for_tier(HardwareTier::Tier4MultiGpu),
            DEFAULT_TIER34_RESPONSE_WINDOW_BLOCKS
        );
        assert_eq!(config.deadline_height(100, HardwareTier::Tier0Cpu), 110);
        assert_eq!(config.deadline_height(100, HardwareTier::Tier2MidGpu), 108);
        assert_eq!(
            config.deadline_height(100, HardwareTier::Tier4MultiGpu),
            105
        );
    }

    #[test]
    fn registration_enforces_stake_and_benchmark_tolerance() {
        let mut registry = ProviderRegistry::new();

        let low_stake = registry.register_provider(
            address(1),
            "edge://low-stake",
            PROVIDER_REGISTRATION_STAKE - 1,
            gpu("m2", 16 * 1024, 0, 800),
            benchmark(800),
            0,
        );
        assert!(matches!(
            low_stake,
            Err(ComputePoolError::InsufficientRegistrationStake { .. })
        ));

        let bad_benchmark = registry.register_provider(
            address(2),
            "edge://bad-benchmark",
            PROVIDER_REGISTRATION_STAKE,
            gpu("m2", 16 * 1024, 0, 1_400),
            ProviderBenchmark::new(1_400, 1_000, 3),
            0,
        );
        assert!(matches!(
            bad_benchmark,
            Err(ComputePoolError::BenchmarkOutOfRange { .. })
        ));

        let mismatched_claim = registry.register_provider(
            address(4),
            "edge://mismatched-claim",
            PROVIDER_REGISTRATION_STAKE,
            gpu("m2", 16 * 1024, 0, 1_400),
            benchmark(1_000),
            0,
        );
        assert!(matches!(
            mismatched_claim,
            Err(ComputePoolError::HardwareBenchmarkMismatch { .. })
        ));

        let provider_id = registry
            .register_provider(
                address(3),
                "edge://valid",
                PROVIDER_REGISTRATION_STAKE,
                gpu("m2", 16 * 1024, 0, 800),
                benchmark(800),
                0,
            )
            .unwrap();
        assert_eq!(
            registry.provider(&provider_id).unwrap().tier,
            HardwareTier::Tier2MidGpu
        );

        let duplicate = registry.register_provider(
            address(3),
            "edge://valid",
            PROVIDER_REGISTRATION_STAKE,
            gpu("m2", 16 * 1024, 0, 800),
            benchmark(800),
            0,
        );
        assert!(matches!(
            duplicate,
            Err(ComputePoolError::ProviderAlreadyRegistered)
        ));
    }

    #[test]
    fn idle_provider_selection_filters_status_blacklist_tier_and_vram() {
        let mut registry = ProviderRegistry::new();
        let mid = register(
            &mut registry,
            1,
            "edge://mid",
            gpu("mid", 16 * 1024, 0, 800),
        );
        let high = register(
            &mut registry,
            2,
            "edge://high",
            gpu("high", 48 * 1024, 0, 3_000),
        );
        let busy = register(
            &mut registry,
            3,
            "edge://busy-vram",
            gpu("busy", 16 * 1024, 15 * 1024, 800),
        );
        let tier1 = register(
            &mut registry,
            4,
            "edge://tier1",
            gpu("tier1", 8 * 1024, 0, 300),
        );

        registry.provider_mut(&mid).unwrap().status = ProviderStatus::Stale;
        registry
            .blacklist_provider(high, 10, BlacklistReason::OperatorAction)
            .unwrap();
        registry.heartbeat(&high, 100, 0).unwrap();
        assert_eq!(
            registry.provider(&high).unwrap().status,
            ProviderStatus::Disconnected
        );

        let none = registry.idle_providers(HardwareTier::Tier2MidGpu, 2_000, 20);
        assert!(none.is_empty());

        registry.heartbeat(&mid, 100, 0).unwrap();
        let selected = registry.idle_providers(HardwareTier::Tier2MidGpu, 2_000, 20);
        assert_eq!(
            selected
                .iter()
                .map(|provider| provider.provider_id)
                .collect::<Vec<_>>(),
            vec![mid]
        );
        assert!(!selected.iter().any(|provider| provider.provider_id == busy));
        assert!(!selected
            .iter()
            .any(|provider| provider.provider_id == tier1));
    }

    #[test]
    fn assigning_task_marks_provider_busy_and_respects_available_vram() {
        let mut registry = ProviderRegistry::new();
        let provider_id = register(
            &mut registry,
            1,
            "edge://provider",
            gpu("provider", 16 * 1024, 15 * 1024, 800),
        );
        let mut coordinator = PoolCoordinator::new(registry);

        let rejected =
            coordinator.assign_task(task(1_000, 0), HardwareTier::Tier2MidGpu, 110, 130, 0);
        assert!(matches!(rejected, Err(ComputePoolError::NoIdleProviders)));

        coordinator
            .registry
            .heartbeat(&provider_id, 111, 2 * 1024)
            .unwrap();
        let compute_task = task(1_000, 1);
        let assignment = coordinator
            .assign_task(compute_task, HardwareTier::Tier2MidGpu, 112, 130, 0)
            .unwrap();

        assert_eq!(assignment.provider_id, provider_id);
        assert_eq!(
            coordinator.registry.provider(&provider_id).unwrap().status,
            ProviderStatus::Busy
        );
        assert!(coordinator
            .assignments()
            .contains_key(&compute_task.task_id));
        assert_eq!(
            coordinator.active_task(&compute_task.task_id),
            Some(compute_task)
        );
    }

    #[test]
    fn tier_window_assignment_uses_tier_derived_deadline() {
        let mut registry = ProviderRegistry::new();
        register(
            &mut registry,
            1,
            "edge://tier-window-mid",
            gpu("tier-window-mid", 16 * 1024, 0, 800),
        );
        register(
            &mut registry,
            2,
            "edge://tier-window-high",
            gpu("tier-window-high", 48 * 1024, 0, 3_000),
        );
        let mut coordinator = PoolCoordinator::new(registry);

        let assigned_height = 200;
        let mid_assignment = coordinator
            .assign_task_with_tier_window(
                task(1_000, 5),
                HardwareTier::Tier2MidGpu,
                assigned_height,
                0,
            )
            .unwrap();
        assert_eq!(
            mid_assignment.deadline_height,
            assigned_height + DEFAULT_TIER2_RESPONSE_WINDOW_BLOCKS
        );

        coordinator
            .submit_share(
                Share {
                    provider_id: mid_assignment.provider_id,
                    task_id: mid_assignment.task_id,
                    epoch: 1,
                    height: assigned_height + 1,
                    difficulty: 1_000,
                    accepted: true,
                },
                Some(10),
            )
            .unwrap();

        let high_assignment = coordinator
            .assign_task_with_tier_window(
                task(1_000, 6),
                HardwareTier::Tier3HighGpu,
                assigned_height,
                0,
            )
            .unwrap();
        assert_eq!(
            high_assignment.deadline_height,
            assigned_height + DEFAULT_TIER34_RESPONSE_WINDOW_BLOCKS
        );
    }

    #[test]
    fn reassign_provider_tasks_moves_unfinished_task_to_idle_provider() {
        let mut registry = ProviderRegistry::new();
        register(
            &mut registry,
            1,
            "edge://first",
            gpu("first", 16 * 1024, 0, 800),
        );
        register(
            &mut registry,
            2,
            "edge://second",
            gpu("second", 16 * 1024, 0, 900),
        );
        let mut coordinator = PoolCoordinator::new(registry);
        let compute_task = task(1_000, 3);
        let original = coordinator
            .assign_task(compute_task, HardwareTier::Tier2MidGpu, 120, 140, 0)
            .unwrap();

        let outcomes = coordinator
            .reassign_provider_tasks(original.provider_id, 125, 150, 0)
            .unwrap();

        assert_eq!(outcomes.len(), 1);
        let reassignment = match outcomes[0] {
            TaskReassignmentOutcome::Reassigned(reassignment) => reassignment,
            TaskReassignmentOutcome::NoCandidate { .. } => panic!("expected reassignment"),
        };
        assert_eq!(reassignment.task_id, compute_task.task_id);
        assert_eq!(reassignment.partition_index, compute_task.partition_index);
        assert_eq!(reassignment.from_provider_id, original.provider_id);
        assert_ne!(reassignment.to_provider_id, original.provider_id);
        assert_eq!(
            reassignment.reason,
            TaskReassignmentReason::ProviderDisconnected
        );
        assert_eq!(
            coordinator
                .registry
                .provider(&original.provider_id)
                .unwrap()
                .status,
            ProviderStatus::Disconnected
        );
        assert_eq!(
            coordinator
                .registry
                .provider(&reassignment.to_provider_id)
                .unwrap()
                .status,
            ProviderStatus::Busy
        );
        assert_eq!(
            coordinator
                .task_assignments(&compute_task.task_id)
                .unwrap()
                .iter()
                .map(|assignment| assignment.provider_id)
                .collect::<Vec<_>>(),
            vec![reassignment.to_provider_id]
        );
        assert_eq!(
            coordinator.active_task(&compute_task.task_id),
            Some(compute_task)
        );
    }

    #[test]
    fn reassign_with_tier_window_uses_tier_derived_deadline() {
        let mut registry = ProviderRegistry::new();
        register(
            &mut registry,
            1,
            "edge://first",
            gpu("first", 16 * 1024, 0, 800),
        );
        register(
            &mut registry,
            2,
            "edge://second",
            gpu("second", 16 * 1024, 0, 900),
        );
        let mut coordinator = PoolCoordinator::new(registry);
        let compute_task = task(1_000, 11);
        let original = coordinator
            .assign_task_with_tier_window(compute_task, HardwareTier::Tier2MidGpu, 200, 0)
            .unwrap();

        let outcomes = coordinator
            .reassign_provider_tasks_with_tier_window(original.provider_id, 210, 0)
            .unwrap();

        assert_eq!(outcomes.len(), 1);
        let reassigned_provider = match outcomes[0] {
            TaskReassignmentOutcome::Reassigned(reassignment) => reassignment.to_provider_id,
            TaskReassignmentOutcome::NoCandidate { .. } => panic!("expected reassignment"),
        };
        let reassigned_assignment = coordinator
            .task_assignments(&compute_task.task_id)
            .unwrap()
            .iter()
            .find(|assignment| assignment.provider_id == reassigned_provider)
            .copied()
            .expect("reassigned assignment should exist");
        assert_eq!(
            reassigned_assignment.deadline_height,
            210 + DEFAULT_TIER2_RESPONSE_WINDOW_BLOCKS
        );
    }

    #[test]
    fn deadline_reassignment_uses_task_metadata_for_vram_and_partition() {
        let mut registry = ProviderRegistry::new();
        let original_provider = register(
            &mut registry,
            1,
            "edge://original",
            gpu("original", 24 * 1024, 0, 3_000),
        );
        let mut coordinator = PoolCoordinator::new(registry);
        let compute_task = task(10_000, 2);
        coordinator
            .assign_task(compute_task, HardwareTier::Tier1EntryGpu, 100, 130, 0)
            .unwrap();
        let low_vram = register(
            &mut coordinator.registry,
            2,
            "edge://low-vram",
            gpu("low-vram", 8 * 1024, 0, 600),
        );
        let high_vram = register(
            &mut coordinator.registry,
            3,
            "edge://high-vram",
            gpu("high-vram", 24 * 1024, 0, 1_000),
        );

        let outcomes = coordinator
            .reassign_deadline_approaching_tasks(128, 2, 129, 150, 0)
            .unwrap();

        assert_eq!(outcomes.len(), 1);
        let reassignment = match outcomes[0] {
            TaskReassignmentOutcome::Reassigned(reassignment) => reassignment,
            TaskReassignmentOutcome::NoCandidate { .. } => panic!("expected reassignment"),
        };
        assert_eq!(reassignment.from_provider_id, original_provider);
        assert_eq!(reassignment.to_provider_id, high_vram);
        assert_ne!(reassignment.to_provider_id, low_vram);
        assert_eq!(reassignment.partition_index, 2);
        assert_eq!(
            reassignment.reason,
            TaskReassignmentReason::DeadlineApproaching
        );
        assert_eq!(
            coordinator
                .registry
                .provider(&original_provider)
                .unwrap()
                .status,
            ProviderStatus::Idle
        );
    }

    #[test]
    fn deadline_reassignment_with_tier_window_derives_deadline_from_min_tier() {
        let mut registry = ProviderRegistry::new();
        let original_provider = register(
            &mut registry,
            1,
            "edge://original",
            gpu("original", 24 * 1024, 0, 3_000),
        );
        let mut coordinator = PoolCoordinator::new(registry);
        let compute_task = task(1_000, 12);
        coordinator
            .assign_task_with_tier_window(compute_task, HardwareTier::Tier3HighGpu, 300, 0)
            .unwrap();
        let reassigned_provider = register(
            &mut coordinator.registry,
            2,
            "edge://replacement",
            gpu("replacement", 24 * 1024, 0, 3_000),
        );

        let outcomes = coordinator
            .reassign_deadline_approaching_tasks_with_tier_window(304, 1, 305, 0)
            .unwrap();

        assert_eq!(outcomes.len(), 1);
        let reassigned = match outcomes[0] {
            TaskReassignmentOutcome::Reassigned(reassignment) => reassignment,
            TaskReassignmentOutcome::NoCandidate { .. } => panic!("expected reassignment"),
        };
        assert_eq!(reassigned.from_provider_id, original_provider);
        assert_eq!(reassigned.to_provider_id, reassigned_provider);
        let assignment = coordinator
            .task_assignments(&compute_task.task_id)
            .unwrap()
            .iter()
            .find(|entry| entry.provider_id == reassigned_provider)
            .copied()
            .expect("replacement assignment should exist");
        assert_eq!(
            assignment.deadline_height,
            305 + DEFAULT_TIER34_RESPONSE_WINDOW_BLOCKS
        );
    }

    #[test]
    fn reassignment_reports_no_candidate_and_abandons_unassigned_task() {
        let mut registry = ProviderRegistry::new();
        register(
            &mut registry,
            1,
            "edge://only",
            gpu("only", 16 * 1024, 0, 800),
        );
        let mut coordinator = PoolCoordinator::new(registry);
        let compute_task = task(1_000, 1);
        let original = coordinator
            .assign_task(compute_task, HardwareTier::Tier2MidGpu, 100, 130, 0)
            .unwrap();

        let outcomes = coordinator
            .reassign_provider_tasks(original.provider_id, 120, 150, 0)
            .unwrap();

        assert_eq!(
            outcomes,
            vec![TaskReassignmentOutcome::NoCandidate {
                task_id: compute_task.task_id,
                partition_index: compute_task.partition_index,
                from_provider_id: original.provider_id,
                reason: TaskReassignmentReason::ProviderDisconnected,
            }]
        );
        assert!(coordinator
            .task_assignments(&compute_task.task_id)
            .is_none());
        assert!(coordinator.active_task(&compute_task.task_id).is_none());
        assert_eq!(
            coordinator
                .registry
                .provider(&original.provider_id)
                .unwrap()
                .status,
            ProviderStatus::Disconnected
        );
    }

    #[test]
    fn submitting_accepted_share_updates_stats_and_returns_provider_idle() {
        let mut registry = ProviderRegistry::new();
        let provider_id = register(
            &mut registry,
            1,
            "edge://provider",
            gpu("provider", 16 * 1024, 0, 800),
        );
        let mut coordinator = PoolCoordinator::new(registry);
        let compute_task = task(1_000, 2);
        coordinator
            .assign_task(compute_task, HardwareTier::Tier2MidGpu, 112, 130, 0)
            .unwrap();

        coordinator
            .submit_share(
                Share {
                    provider_id,
                    task_id: compute_task.task_id,
                    epoch: 1,
                    height: 120,
                    difficulty: 1_000,
                    accepted: true,
                },
                Some(80),
            )
            .unwrap();

        let provider = coordinator.registry.provider(&provider_id).unwrap();
        assert_eq!(provider.status, ProviderStatus::Idle);
        assert_eq!(provider.stats.accepted_shares, 1);
        assert_eq!(provider.stats.completed_tasks, 1);
        assert_eq!(provider.stats.failed_tasks, 0);
        assert_eq!(provider.stats.ema_latency_ms, 80);
        assert!(!coordinator
            .assignments()
            .contains_key(&compute_task.task_id));
    }

    #[test]
    fn blacklist_uses_exponential_backoff_with_cap_and_reset() {
        let mut blacklist = Blacklist::default();
        let provider_id = [7u8; NulsHash::LENGTH];

        assert_eq!(
            blacklist
                .blacklist(provider_id, 0, BlacklistReason::InvalidShare)
                .ttl_secs(),
            300
        );
        assert_eq!(
            blacklist
                .blacklist(provider_id, 301, BlacklistReason::InvalidShare)
                .ttl_secs(),
            900
        );
        assert_eq!(
            blacklist
                .blacklist(provider_id, 1_202, BlacklistReason::InvalidShare)
                .ttl_secs(),
            2_700
        );

        let mut now = 1_203;
        for _ in 0..8 {
            now += BLACKLIST_MAX_TTL_SECS + 1;
            blacklist.blacklist(provider_id, now, BlacklistReason::InvalidShare);
        }
        assert_eq!(blacklist.entry(&provider_id).unwrap().ttl_secs(), 86_400);

        now += BLACKLIST_RESET_AFTER_SECS + 1;
        let reset = blacklist.blacklist(provider_id, now, BlacklistReason::InvalidShare);
        assert_eq!(reset.consecutive_blacklists, 1);
        assert_eq!(reset.ttl_secs(), 300);
    }

    #[test]
    fn pplns_rewards_only_accepted_recent_shares_with_decay() {
        let mut tracker = ShareTracker::new(10);
        let provider_a = [1u8; NulsHash::LENGTH];
        let provider_b = [2u8; NulsHash::LENGTH];
        let provider_rejected = [3u8; NulsHash::LENGTH];
        let provider_old = [4u8; NulsHash::LENGTH];

        tracker
            .record_share(Share {
                provider_id: provider_a,
                task_id: [10u8; NulsHash::LENGTH],
                epoch: 11,
                height: 90,
                difficulty: 1_000,
                accepted: true,
            })
            .unwrap();
        tracker
            .record_share(Share {
                provider_id: provider_b,
                task_id: [11u8; NulsHash::LENGTH],
                epoch: 12,
                height: 99,
                difficulty: 1_000,
                accepted: true,
            })
            .unwrap();
        tracker
            .record_share(Share {
                provider_id: provider_rejected,
                task_id: [12u8; NulsHash::LENGTH],
                epoch: 12,
                height: 99,
                difficulty: 10_000,
                accepted: false,
            })
            .unwrap();
        tracker
            .record_share(Share {
                provider_id: provider_old,
                task_id: [13u8; NulsHash::LENGTH],
                epoch: 2,
                height: 1,
                difficulty: 10_000,
                accepted: true,
            })
            .unwrap();

        let weights = tracker.weighted_shares(12, 100);
        assert!(weights[&provider_b] > weights[&provider_a]);
        assert!(!weights.contains_key(&provider_rejected));
        assert!(!weights.contains_key(&provider_old));

        let rewards = tracker.reward_split(1_000, 12, 100);
        assert_eq!(
            rewards.iter().map(|(_, amount)| amount).sum::<u128>(),
            1_000
        );
        let reward_a = rewards
            .iter()
            .find(|(provider_id, _)| *provider_id == provider_a)
            .unwrap()
            .1;
        let reward_b = rewards
            .iter()
            .find(|(provider_id, _)| *provider_id == provider_b)
            .unwrap()
            .1;
        assert!(reward_b > reward_a);
    }

    #[test]
    fn coordinator_rejects_unassigned_or_wrong_provider_shares() {
        let mut registry = ProviderRegistry::new();
        let provider_id = register(
            &mut registry,
            1,
            "edge://provider",
            gpu("provider", 16 * 1024, 0, 800),
        );
        let wrong_provider = register(
            &mut registry,
            2,
            "edge://wrong",
            gpu("wrong", 16 * 1024, 0, 800),
        );
        let mut coordinator = PoolCoordinator::new(registry);
        let compute_task = task(1_000, 3);

        let unassigned = coordinator.submit_share(
            Share {
                provider_id,
                task_id: compute_task.task_id,
                epoch: 1,
                height: 120,
                difficulty: 1_000,
                accepted: true,
            },
            None,
        );
        assert!(matches!(unassigned, Err(ComputePoolError::TaskNotAssigned)));

        let assignment = coordinator
            .assign_task(compute_task, HardwareTier::Tier2MidGpu, 112, 130, 0)
            .unwrap();
        // Provider selection is score/tier ordered and may legitimately pick
        // either equally qualified provider. Select the one that was not
        // assigned so this test checks the authorization boundary rather than
        // relying on an incidental tie-break order.
        let unassigned_provider = if assignment.provider_id == provider_id {
            wrong_provider
        } else {
            provider_id
        };
        let wrong = coordinator.submit_share(
            Share {
                provider_id: unassigned_provider,
                task_id: compute_task.task_id,
                epoch: 1,
                height: 120,
                difficulty: 1_000,
                accepted: true,
            },
            None,
        );
        assert!(matches!(
            wrong,
            Err(ComputePoolError::ProviderNotAssignedToTask)
        ));
    }

    #[test]
    fn performance_score_tracks_latency_and_adaptive_timeout_without_floats() {
        let mut score = DevicePerformanceScore::new([9u8; NulsHash::LENGTH]);

        assert_eq!(score.adaptive_timeout_ms(30_000), 30_000);

        score.record_success(Some(100));
        score.record_success(Some(20_000));
        score.record_success(Some(25_000));

        assert_eq!(score.success_count, 3);
        assert_eq!(score.failure_count, 0);
        assert_eq!(score.p99_latency_ms, 25_000);
        assert_eq!(score.adaptive_timeout_ms(30_000), 50_000);
        assert_eq!(score.success_rate_bps, 10_000);
        assert!(score.score > 0);
    }

    #[test]
    fn speculative_assignment_uses_two_replicas_and_cancels_loser() {
        let mut registry = ProviderRegistry::new();
        let first = register(
            &mut registry,
            1,
            "edge://first",
            gpu("first", 16 * 1024, 0, 800),
        );
        let second = register(
            &mut registry,
            2,
            "edge://second",
            gpu("second", 16 * 1024, 0, 800),
        );
        let third = register(
            &mut registry,
            3,
            "edge://third",
            gpu("third", 16 * 1024, 0, 800),
        );
        let mut coordinator = PoolCoordinator::new(registry);
        let compute_task = task(1_000, 20);

        let assignments = coordinator
            .assign_task_speculative(compute_task, HardwareTier::Tier2MidGpu, 112, 130, 0)
            .unwrap();

        assert_eq!(assignments.len(), 2);
        assert_eq!(
            coordinator
                .task_assignments(&compute_task.task_id)
                .unwrap()
                .len(),
            2
        );
        let assigned_ids = assignments
            .iter()
            .map(|assignment| assignment.provider_id)
            .collect::<Vec<_>>();
        assert!(assigned_ids.contains(&first) || assigned_ids.contains(&second));
        assert!(assigned_ids.contains(&third) || assigned_ids.contains(&second));
        for assignment in &assignments {
            assert_eq!(assignment.timeout_ms, DEFAULT_BASE_TIMEOUT_MS);
            assert_eq!(
                coordinator
                    .registry
                    .provider(&assignment.provider_id)
                    .unwrap()
                    .status,
                ProviderStatus::Busy
            );
        }

        let winner = assignments[0].provider_id;
        let loser = assignments[1].provider_id;
        coordinator
            .submit_share(
                Share {
                    provider_id: winner,
                    task_id: compute_task.task_id,
                    epoch: 1,
                    height: 120,
                    difficulty: 1_000,
                    accepted: true,
                },
                Some(70),
            )
            .unwrap();

        assert!(!coordinator
            .assignments()
            .contains_key(&compute_task.task_id));
        assert_eq!(
            coordinator
                .registry
                .provider(&winner)
                .unwrap()
                .stats
                .completed_tasks,
            1
        );
        assert_eq!(
            coordinator
                .registry
                .provider(&loser)
                .unwrap()
                .stats
                .completed_tasks,
            0
        );
        assert_eq!(
            coordinator
                .registry
                .provider(&loser)
                .unwrap()
                .stats
                .failed_tasks,
            0
        );
        assert_eq!(
            coordinator.registry.provider(&winner).unwrap().status,
            ProviderStatus::Idle
        );
        assert_eq!(
            coordinator.registry.provider(&loser).unwrap().status,
            ProviderStatus::Idle
        );
    }

    #[test]
    fn circuit_breaker_disconnects_provider_after_three_failed_shares() {
        let mut registry = ProviderRegistry::new();
        let provider_id = register(
            &mut registry,
            1,
            "edge://flaky",
            gpu("flaky", 16 * 1024, 0, 800),
        );
        let mut coordinator = PoolCoordinator::new(registry);

        for partition_index in 30..33 {
            let compute_task = task(1_000, partition_index);
            coordinator
                .assign_task(compute_task, HardwareTier::Tier2MidGpu, 112, 130, 0)
                .unwrap();
            coordinator
                .submit_share(
                    Share {
                        provider_id,
                        task_id: compute_task.task_id,
                        epoch: 1,
                        height: 120,
                        difficulty: 1_000,
                        accepted: false,
                    },
                    Some(40_000),
                )
                .unwrap();
        }

        let provider = coordinator.registry.provider(&provider_id).unwrap();
        assert_eq!(provider.status, ProviderStatus::Disconnected);
        assert_eq!(provider.stats.failed_tasks, 3);
        let score = coordinator
            .registry
            .performance_score(&provider_id)
            .unwrap();
        assert!(score.circuit_open);
        assert_eq!(score.consecutive_failures, 3);

        let selected = coordinator
            .registry
            .idle_providers(HardwareTier::Tier2MidGpu, 1_000, 0);
        assert!(selected.is_empty());

        coordinator
            .registry
            .reset_provider_circuit(&provider_id)
            .unwrap();
        assert_eq!(
            coordinator.registry.provider(&provider_id).unwrap().status,
            ProviderStatus::Idle
        );
        assert!(
            !coordinator
                .registry
                .performance_score(&provider_id)
                .unwrap()
                .circuit_open
        );
    }

    #[test]
    fn canonical_fp16_quantization_truncates_low_mantissa_bits() {
        assert_eq!(CANONICAL_FP16_TRUNCATE_BITS, 2);
        assert_eq!(canonicalize_fp16_bits(0x3c03), 0x3c00);
        assert_eq!(canonicalize_fp16_bits(0x3dff), 0x3dfc);
        assert_eq!(canonicalize_fp16_bits(0xbc03), 0xbc00);
        assert_eq!(canonicalize_fp16_bits(0x8000), 0x0000);
        assert_eq!(canonicalize_fp16_bits(0x7e01), 0x7e00);

        let mut bytes = vec![0x03, 0x3c, 0xff, 0x3d];
        canonicalize_fp16_bytes(&mut bytes).unwrap();
        assert_eq!(bytes, vec![0x00, 0x3c, 0xfc, 0x3d]);
        assert!(matches!(
            canonicalize_fp16_bytes(&mut [0u8; 3]),
            Err(ComputePoolError::InvalidFp16BufferLength(3))
        ));
    }

    #[test]
    fn canonical_fp16_quantization_converts_f32_to_stable_fp16_bits() {
        assert_eq!(canonical_fp16_bits_from_f32(0.0), 0x0000);
        assert_eq!(canonical_fp16_bits_from_f32(-0.0), 0x0000);
        assert_eq!(canonical_fp16_bits_from_f32(1.0), 0x3c00);
        assert_eq!(canonical_fp16_bits_from_f32(-2.0), 0xc000);
        assert_eq!(canonical_fp16_bits_from_f32(f32::INFINITY), 0x7c00);
        assert_eq!(canonical_fp16_bits_from_f32(f32::NEG_INFINITY), 0xfc00);
        assert_eq!(canonical_fp16_bits_from_f32(f32::NAN), 0x7e00);

        assert_eq!(
            canonical_fp16_tensor_bytes(&[1.0, -2.0]),
            vec![0x00, 0x3c, 0x00, 0xc0]
        );
    }

    #[test]
    fn activation_checkpoint_hash_uses_canonical_fp16_quantization() {
        let base = [1.0f32, 1.000_976_6, 2.0];
        let low_mantissa_delta = [1.0f32, 1.002_929_7, 2.0];
        assert_eq!(
            canonical_fp16_tensor_bytes(&base),
            canonical_fp16_tensor_bytes(&low_mantissa_delta)
        );
        assert_eq!(
            ActivationCheckpoint::from_tensor(2, &base).activation_hash,
            ActivationCheckpoint::from_tensor(2, &low_mantissa_delta).activation_hash
        );

        let material_delta = [1.0f32, 1.003_906_3, 2.0];
        assert_ne!(
            canonical_fp16_tensor_bytes(&base),
            canonical_fp16_tensor_bytes(&material_delta)
        );
        assert_ne!(
            ActivationCheckpoint::from_tensor(2, &base).activation_hash,
            ActivationCheckpoint::from_tensor(2, &material_delta).activation_hash
        );
    }

    #[test]
    fn activation_checkpoint_hash_and_stats_detect_tensor_mutation() {
        let tensor = [1.0f32, 2.0, 3.0, 4.0];
        let checkpoint = ActivationCheckpoint::from_tensor(2, &tensor);

        assert!(checkpoint.verify_tensor(&tensor));
        assert_eq!(checkpoint.stage_id, 2);
        assert_eq!(checkpoint.tensor_stats.element_count, 4);
        assert!((checkpoint.tensor_stats.mean - 2.5).abs() < 0.0001);
        assert!((checkpoint.tensor_stats.variance - 1.25).abs() < 0.0001);
        assert_eq!(checkpoint.tensor_stats.min, 1.0);
        assert_eq!(checkpoint.tensor_stats.max, 4.0);

        let mutated = [1.0f32, 2.0, 3.0, 5.0];
        assert!(!checkpoint.verify_tensor(&mutated));
        assert_ne!(
            checkpoint.activation_hash,
            ActivationCheckpoint::from_tensor(2, &mutated).activation_hash
        );
    }

    #[test]
    fn activation_policy_rejects_empty_non_finite_and_bad_variance() {
        let strict_policy = ActivationValidationPolicy {
            min_variance: 0.1,
            max_variance: 10.0,
            max_abs_mean: 10.0,
            max_abs_value: 10.0,
            spot_check_rate_percent: ACTIVATION_SPOT_CHECK_RATE_PERCENT,
        };

        let empty = ActivationCheckpoint::from_tensor(0, &[]);
        assert_eq!(
            strict_policy.validate_checkpoint(&empty),
            ActivationValidation::Rejected(ActivationRejectReason::EmptyTensor)
        );

        let non_finite = ActivationCheckpoint::from_tensor(0, &[1.0, f32::NAN, f32::INFINITY]);
        assert_eq!(
            strict_policy.validate_checkpoint(&non_finite),
            ActivationValidation::Rejected(ActivationRejectReason::NonFiniteValue)
        );

        let constant = ActivationCheckpoint::from_tensor(0, &[3.0, 3.0, 3.0]);
        assert_eq!(
            strict_policy.validate_checkpoint(&constant),
            ActivationValidation::Rejected(ActivationRejectReason::VarianceOutOfRange)
        );

        let accepted = ActivationCheckpoint::from_tensor(0, &[1.0, 2.0, 3.0, 4.0]);
        assert_eq!(
            strict_policy.validate_checkpoint(&accepted),
            ActivationValidation::Accepted
        );
    }

    #[test]
    fn activation_spot_check_selection_is_deterministic_and_respects_bounds() {
        let checkpoint = ActivationCheckpoint::from_tensor(5, &[0.25, 0.5, 0.75]);
        let seed = NulsHash::digest(b"request-seed");
        let provider_id = [42u8; NulsHash::LENGTH];

        assert!(!should_spot_check_activation(
            seed,
            &provider_id,
            &checkpoint,
            0
        ));
        assert!(should_spot_check_activation(
            seed,
            &provider_id,
            &checkpoint,
            100
        ));

        let first = should_spot_check_activation(
            seed,
            &provider_id,
            &checkpoint,
            ACTIVATION_SPOT_CHECK_RATE_PERCENT,
        );
        let second = should_spot_check_activation(
            seed,
            &provider_id,
            &checkpoint,
            ACTIVATION_SPOT_CHECK_RATE_PERCENT,
        );
        assert_eq!(first, second);
    }

    #[test]
    fn activation_arbitration_identifies_matching_party() {
        let original = ActivationCheckpoint::from_tensor(1, &[1.0, 2.0, 3.0]);
        let challenger = ActivationCheckpoint::from_tensor(1, &[1.0, 2.0, 4.0]);
        let arbiter_original = ActivationCheckpoint::from_tensor(1, &[1.0, 2.0, 3.0]);
        let arbiter_challenger = ActivationCheckpoint::from_tensor(1, &[1.0, 2.0, 4.0]);
        let arbiter_other = ActivationCheckpoint::from_tensor(1, &[9.0, 9.0, 9.0]);

        assert_eq!(
            arbitrate_activation_checkpoints(&original, &original, &arbiter_original),
            ActivationArbitrationDecision::MatchingCheckpoints
        );
        assert_eq!(
            arbitrate_activation_checkpoints(&original, &challenger, &arbiter_original),
            ActivationArbitrationDecision::OriginalConfirmed
        );
        assert_eq!(
            arbitrate_activation_checkpoints(&original, &challenger, &arbiter_challenger),
            ActivationArbitrationDecision::ChallengerConfirmed
        );
        assert_eq!(
            arbitrate_activation_checkpoints(&original, &challenger, &arbiter_other),
            ActivationArbitrationDecision::Inconclusive
        );
    }

    #[test]
    fn aggregated_compute_proof_sorts_partitions_and_hashes_deterministically() {
        let challenge_id = [77u8; NulsHash::LENGTH];
        let miner_address = address(9);
        let first = partial_result(challenge_id, 0, 10, (0, 128), 20, 70);
        let second = partial_result(challenge_id, 1, 11, (128, 256), 30, 90);
        let out_of_order_results = vec![second.clone(), first.clone()];

        let proof = build_aggregated_compute_proof(
            challenge_id,
            miner_address,
            &out_of_order_results,
            2,
            123_456,
            vec![1, 2, 3],
        )
        .unwrap();
        verify_aggregated_compute_proof(&proof).unwrap();

        assert_eq!(proof.challenge_id, challenge_id);
        assert_eq!(proof.miner_address, miner_address);
        assert_eq!(proof.computation_time_ms, 90);
        assert_eq!(proof.quantization_level, CANONICAL_FP16_MANTISSA_KEEP_BITS);
        assert_eq!(proof.miner_signature, vec![1, 2, 3]);

        let ComputeProofType::Aggregated {
            partition_count,
            partition_proofs,
        } = &proof.proof_type
        else {
            panic!("expected aggregated proof");
        };
        assert_eq!(*partition_count, 2);
        assert_eq!(
            partition_proofs
                .iter()
                .map(|partition| partition.partition_id)
                .collect::<Vec<_>>(),
            vec![0, 1]
        );
        assert_eq!(partition_proofs[0].provider_id, first.provider_id);
        assert_eq!(partition_proofs[1].provider_id, second.provider_id);
        assert_eq!(
            proof.intermediate_hashes,
            vec![first.result_hash, second.result_hash]
        );
        assert_eq!(
            proof.result_hash,
            aggregated_compute_result_hash(challenge_id, partition_proofs)
        );

        let sorted_proof = build_aggregated_compute_proof(
            challenge_id,
            miner_address,
            &[first, second],
            2,
            123_456,
            vec![1, 2, 3],
        )
        .unwrap();
        assert_eq!(proof.proof_id, sorted_proof.proof_id);
        assert_eq!(proof.result_hash, sorted_proof.result_hash);
    }

    #[test]
    fn aggregated_compute_proof_rejects_missing_duplicate_and_wrong_challenge() {
        let challenge_id = [88u8; NulsHash::LENGTH];
        let miner_address = address(10);
        let first = partial_result(challenge_id, 0, 10, (0, 128), 20, 70);

        assert!(matches!(
            build_aggregated_compute_proof(
                challenge_id,
                miner_address,
                std::slice::from_ref(&first),
                2,
                1,
                vec![],
            ),
            Err(ComputePoolError::InvalidAggregatedProof(_))
        ));

        let duplicate = partial_result(challenge_id, 0, 11, (128, 256), 30, 80);
        assert!(matches!(
            build_aggregated_compute_proof(
                challenge_id,
                miner_address,
                &[first.clone(), duplicate],
                2,
                1,
                vec![],
            ),
            Err(ComputePoolError::InvalidAggregatedProof(_))
        ));

        let wrong_challenge = partial_result([99u8; NulsHash::LENGTH], 0, 12, (0, 128), 40, 90);
        assert!(matches!(
            build_aggregated_compute_proof(
                challenge_id,
                miner_address,
                &[wrong_challenge],
                1,
                1,
                vec![],
            ),
            Err(ComputePoolError::InvalidAggregatedProof(_))
        ));
    }

    #[test]
    fn pool_coordinator_builds_aggregated_compute_proof_from_partial_results() {
        let challenge_id = [55u8; NulsHash::LENGTH];
        let other_challenge_id = [56u8; NulsHash::LENGTH];
        let mut coordinator = PoolCoordinator::new(ProviderRegistry::new());
        coordinator.record_partial_result(partial_result(challenge_id, 1, 2, (64, 128), 12, 31));
        coordinator.record_partial_result(partial_result(challenge_id, 0, 1, (0, 64), 11, 29));
        coordinator.record_partial_result(partial_result(
            other_challenge_id,
            0,
            3,
            (0, 64),
            99,
            40,
        ));

        let proof = coordinator
            .build_aggregated_compute_proof(challenge_id, address(11), 2, 500, vec![9, 9])
            .unwrap();

        verify_aggregated_compute_proof(&proof).unwrap();
        assert_eq!(proof.computation_time_ms, 31);
        assert_eq!(
            proof.intermediate_hashes,
            vec![[11u8; NulsHash::LENGTH], [12u8; NulsHash::LENGTH]]
        );

        let mut tampered = proof.clone();
        tampered.result_hash = [0u8; NulsHash::LENGTH];
        assert!(matches!(
            verify_aggregated_compute_proof(&tampered),
            Err(ComputePoolError::InvalidAggregatedProof(_))
        ));
    }

    #[test]
    fn settlement_merkle_root_is_deterministic_and_order_independent() {
        let allocations = vec![
            allocation(3, 42, 100, 400),
            allocation(1, 42, 300, 800),
            allocation(2, 42, 200, 600),
        ];
        let reordered = vec![allocations[1], allocations[2], allocations[0]];

        let first_root = build_settlement_merkle_root(&allocations);
        let second_root = build_settlement_merkle_root(&reordered);

        assert_eq!(first_root, second_root);
        assert_ne!(first_root, [0u8; NulsHash::LENGTH]);
    }

    #[test]
    fn settlement_proof_verifies_and_detects_tampering() {
        let allocations = vec![
            allocation(1, 7, 500, 900),
            allocation(2, 7, 200, 300),
            allocation(3, 7, 100, 200),
        ];

        let proof = build_settlement_proof(&allocations, [2u8; NulsHash::LENGTH]).unwrap();
        assert!(verify_settlement_proof(&proof));

        let mut tampered = proof.clone();
        tampered.allocation.reward_amount = tampered.allocation.reward_amount.saturating_add(1);
        assert!(!verify_settlement_proof(&tampered));

        let mut wrong_root = proof.clone();
        wrong_root.merkle_root = [9u8; NulsHash::LENGTH];
        assert!(!verify_settlement_proof(&wrong_root));
    }

    #[test]
    fn coordinator_builds_transparent_settlement_snapshot_with_merkle_root() {
        let mut registry = ProviderRegistry::new();
        let first = register(
            &mut registry,
            1,
            "edge://settlement-first",
            gpu("settlement-first", 16 * 1024, 0, 800),
        );
        let second = register(
            &mut registry,
            2,
            "edge://settlement-second",
            gpu("settlement-second", 16 * 1024, 0, 900),
        );
        let mut coordinator = PoolCoordinator::new(registry);

        coordinator
            .shares
            .record_share(Share {
                provider_id: first,
                task_id: [41u8; NulsHash::LENGTH],
                epoch: 12,
                height: 900,
                difficulty: 1_000,
                accepted: true,
            })
            .unwrap();
        coordinator
            .shares
            .record_share(Share {
                provider_id: second,
                task_id: [42u8; NulsHash::LENGTH],
                epoch: 12,
                height: 905,
                difficulty: 500,
                accepted: true,
            })
            .unwrap();

        let snapshot = coordinator.build_epoch_settlement_snapshot(12, 900, 910);

        assert_eq!(snapshot.epoch, 12);
        assert_eq!(snapshot.total_reward_na, 900);
        assert_eq!(snapshot.allocations.len(), 2);
        assert_eq!(
            snapshot.merkle_root,
            build_settlement_merkle_root(&snapshot.allocations)
        );

        let first_proof = build_settlement_proof(&snapshot.allocations, first).unwrap();
        let second_proof = build_settlement_proof(&snapshot.allocations, second).unwrap();
        assert!(verify_settlement_proof(&first_proof));
        assert!(verify_settlement_proof(&second_proof));
        assert_eq!(first_proof.merkle_root, snapshot.merkle_root);
        assert_eq!(second_proof.merkle_root, snapshot.merkle_root);
    }

    #[test]
    fn model_security_validates_full_and_shard_hashes() {
        let full_weights = b"full-model-weights";
        let shard_zero = b"layer-0-weights";
        let shard_one = b"layer-1-weights";
        let mut config = ModelSecurityConfig::new(
            ModelDistributionPolicy::OpenSource,
            ModelLicenseType::FullyOpen,
            model_weight_hash(full_weights),
        );
        config.shard_hashes.insert(0, model_weight_hash(shard_zero));
        config.shard_hashes.insert(1, model_weight_hash(shard_one));

        config.validate_weight_bytes(full_weights).unwrap();
        config.validate_shard_bytes(0, shard_zero).unwrap();

        assert!(matches!(
            config.validate_weight_bytes(b"tampered-full-model-weights"),
            Err(ComputePoolError::ModelHashMismatch { .. })
        ));
        assert!(matches!(
            config.validate_shard_bytes(1, b"tampered-layer-1-weights"),
            Err(ComputePoolError::ModelHashMismatch { .. })
        ));
        assert!(matches!(
            config.validate_shard_bytes(2, b"unknown-shard"),
            Err(ComputePoolError::MissingShardHash(2))
        ));
    }

    #[test]
    fn proprietary_models_are_forbidden_in_pool_distribution() {
        let config = ModelSecurityConfig::new(
            ModelDistributionPolicy::EncryptedTransfer {
                encryption_key_id: [9u8; NulsHash::LENGTH],
            },
            ModelLicenseType::Proprietary,
            model_weight_hash(b"proprietary-model"),
        );

        assert!(matches!(
            config.validate_distribution(ModelExecutionMode::Pool),
            Err(ComputePoolError::ModelDistributionNotAllowed { .. })
        ));
        config
            .validate_distribution(ModelExecutionMode::Solo)
            .unwrap();
    }

    #[test]
    fn preload_from_source_requires_trusted_source_and_expected_hash() {
        let model_hash = model_weight_hash(b"open-model");
        let mut config = ModelSecurityConfig::new(
            ModelDistributionPolicy::PreloadFromSource {
                source_url: "https://models.example/open-model.bin".to_string(),
                expected_hash: model_hash,
            },
            ModelLicenseType::RestrictedOpen,
            model_hash,
        );

        assert!(matches!(
            config.validate_distribution(ModelExecutionMode::Pool),
            Err(ComputePoolError::UntrustedModelSource(_))
        ));

        config
            .trusted_sources
            .push("https://models.example/open-model.bin".to_string());
        config
            .validate_distribution(ModelExecutionMode::Pool)
            .unwrap();

        config.distribution_policy = ModelDistributionPolicy::PreloadFromSource {
            source_url: "https://models.example/open-model.bin".to_string(),
            expected_hash: model_weight_hash(b"different-model"),
        };
        assert!(matches!(
            config.validate_distribution(ModelExecutionMode::Pool),
            Err(ComputePoolError::ModelHashMismatch { .. })
        ));
    }

    #[test]
    fn preload_rate_limiter_caps_each_provider_model_pair_per_hour() {
        let mut limiter = ModelPreloadRateLimiter::new();
        let provider_id = [3u8; NulsHash::LENGTH];
        let other_provider = [4u8; NulsHash::LENGTH];
        let model_hash = model_weight_hash(b"large-model");
        let other_model_hash = model_weight_hash(b"other-model");

        limiter
            .record_preload_attempt(
                provider_id,
                model_hash,
                0,
                MODEL_PRELOAD_RATE_LIMIT_PER_HOUR,
            )
            .unwrap();
        limiter
            .record_preload_attempt(
                provider_id,
                model_hash,
                10,
                MODEL_PRELOAD_RATE_LIMIT_PER_HOUR,
            )
            .unwrap();
        limiter
            .record_preload_attempt(
                provider_id,
                model_hash,
                20,
                MODEL_PRELOAD_RATE_LIMIT_PER_HOUR,
            )
            .unwrap();

        assert_eq!(limiter.attempts_in_window(&provider_id, &model_hash, 30), 3);
        assert!(matches!(
            limiter.record_preload_attempt(
                provider_id,
                model_hash,
                30,
                MODEL_PRELOAD_RATE_LIMIT_PER_HOUR
            ),
            Err(ComputePoolError::ModelPreloadRateLimited { .. })
        ));

        limiter
            .record_preload_attempt(
                other_provider,
                model_hash,
                30,
                MODEL_PRELOAD_RATE_LIMIT_PER_HOUR,
            )
            .unwrap();
        limiter
            .record_preload_attempt(
                provider_id,
                other_model_hash,
                30,
                MODEL_PRELOAD_RATE_LIMIT_PER_HOUR,
            )
            .unwrap();

        limiter
            .record_preload_attempt(
                provider_id,
                model_hash,
                MODEL_PRELOAD_WINDOW_SECS + 31,
                MODEL_PRELOAD_RATE_LIMIT_PER_HOUR,
            )
            .unwrap();
        assert_eq!(
            limiter.attempts_in_window(&provider_id, &model_hash, MODEL_PRELOAD_WINDOW_SECS + 31),
            1
        );
    }

    #[test]
    fn provider_epoch_reward_enforces_minimum_and_bootstrap_for_tier0_to_2() {
        let boosted_minimum =
            MIN_PROVIDER_REWARD_PER_EPOCH.saturating_mul(BOOTSTRAP_REWARD_MULTIPLIER);

        assert_eq!(
            calculate_provider_epoch_reward(1, HardwareTier::Tier0Cpu, 0),
            boosted_minimum
        );
        assert_eq!(
            calculate_provider_epoch_reward(1, HardwareTier::Tier2MidGpu, 42),
            boosted_minimum
        );
        assert_eq!(
            calculate_provider_epoch_reward(1, HardwareTier::Tier3HighGpu, 42),
            MIN_PROVIDER_REWARD_PER_EPOCH
        );
        assert_eq!(
            calculate_provider_epoch_reward(1, HardwareTier::Tier2MidGpu, BOOTSTRAP_PERIOD_BLOCKS),
            MIN_PROVIDER_REWARD_PER_EPOCH
        );
    }

    #[test]
    fn roi_estimate_accounts_for_share_tips_power_and_bootstrap() {
        let estimate = estimate_monthly_roi(RoiEstimateInput {
            hardware_tier: HardwareTier::Tier1EntryGpu,
            provider_tflops_x100: 260,
            pool_tflops_x100: 50_000,
            epoch_reward_na: 1_000 * COMPUTE_POOL_NA_PER_NULS,
            monthly_inference_tip_min_na: 3 * COMPUTE_POOL_NA_PER_NULS,
            monthly_inference_tip_max_na: 10 * COMPUTE_POOL_NA_PER_NULS,
            monthly_power_cost_cents: 500,
            nuls_price_cents: 100,
            current_block: 10,
        });

        let base_epoch_reward = 1_000 * COMPUTE_POOL_NA_PER_NULS * 260 / 50_000;
        let expected_mining = base_epoch_reward
            .saturating_mul(BOOTSTRAP_REWARD_MULTIPLIER)
            .saturating_mul(u128::from(ROI_MONTHLY_EPOCHS));

        assert_eq!(estimate.compute_share_ppm, 5_200);
        assert_eq!(estimate.bootstrap_multiplier, 2);
        assert_eq!(estimate.monthly_mining_reward_na, expected_mining);
        assert_eq!(estimate.monthly_power_cost_na, 5 * COMPUTE_POOL_NA_PER_NULS);
        assert_eq!(
            estimate.monthly_net_low_na,
            expected_mining + 3 * COMPUTE_POOL_NA_PER_NULS - 5 * COMPUTE_POOL_NA_PER_NULS
        );
        assert_eq!(
            estimate.monthly_net_high_na,
            expected_mining + 10 * COMPUTE_POOL_NA_PER_NULS - 5 * COMPUTE_POOL_NA_PER_NULS
        );
    }

    #[test]
    fn sqlite_schema_declares_all_required_persistence_tables_and_wal() {
        assert!(persistence_schema_contains_required_tables(
            COMPUTE_POOL_SQLITE_SCHEMA
        ));
        for table in REQUIRED_PERSISTENCE_TABLES {
            assert!(
                COMPUTE_POOL_SQLITE_SCHEMA.contains(&format!("CREATE TABLE IF NOT EXISTS {table}"))
            );
        }
        assert!(COMPUTE_POOL_SQLITE_SCHEMA.contains("CREATE TABLE IF NOT EXISTS coordinator_meta"));
        assert!(COMPUTE_POOL_SQLITE_SCHEMA.contains("PRAGMA synchronous = NORMAL"));
    }

    #[test]
    fn persistent_state_snapshot_covers_runtime_recovery_records() {
        let mut registry = ProviderRegistry::new();
        let first = register(
            &mut registry,
            1,
            "edge://first",
            gpu("first", 16 * 1024, 0, 800),
        );
        let second = register(
            &mut registry,
            2,
            "edge://second",
            gpu("second", 16 * 1024, 0, 800),
        );
        registry
            .performance_score_mut(&first)
            .unwrap()
            .record_success(Some(120));
        registry
            .blacklist_provider(second, 10, BlacklistReason::BenchmarkMismatch)
            .unwrap();

        let mut coordinator = PoolCoordinator::new(registry);
        let compute_task = task(1_000, 41);
        coordinator
            .assign_task(compute_task, HardwareTier::Tier2MidGpu, 500, 550, 20)
            .unwrap();
        coordinator
            .shares
            .record_share(Share {
                provider_id: first,
                task_id: [44u8; NulsHash::LENGTH],
                epoch: 7,
                height: 510,
                difficulty: 2_000,
                accepted: true,
            })
            .unwrap();
        coordinator.record_pending_reward(PendingReward {
            provider_id: first,
            epoch: 7,
            amount: 123_456,
        });
        coordinator.record_partial_result(PartialComputationResult {
            challenge_id: compute_task.task_id,
            partition_id: 0,
            provider_id: first,
            result_hash: [8u8; NulsHash::LENGTH],
            intermediate_hashes: vec![[9u8; NulsHash::LENGTH]],
            row_range_start: 0,
            row_range_end: 128,
            computation_time_ms: 77,
            received_at: 511,
        });

        let state = coordinator.persistent_state(7, 512);

        assert_eq!(state.last_checkpoint_height, 512);
        assert_eq!(state.providers.len(), 2);
        assert!(state.providers.iter().any(|provider| {
            provider.provider_id == first
                && provider.stake_amount == PROVIDER_REGISTRATION_STAKE
                && provider.verified_tflops_x100 == 800
        }));
        assert_eq!(state.current_epoch_shares.len(), 1);
        assert_eq!(state.pplns_share_history.len(), 1);
        assert_eq!(
            state.pending_rewards,
            coordinator.pending_rewards().to_vec()
        );
        assert_eq!(
            state.partial_computation_results,
            coordinator.partial_results().to_vec()
        );
        assert_eq!(state.active_challenges.len(), 1);
        assert_eq!(
            state.active_challenges[0].challenge_id,
            compute_task.task_id
        );
        assert_eq!(state.active_challenges[0].assigned_providers, vec![first]);
        assert!(state
            .provider_performance_scores
            .iter()
            .any(|score| score.provider_id == first && score.avg_latency_ms == 120));
        assert!(state.blacklist_entries.iter().any(|entry| {
            entry.provider_id == second
                && entry.reason == BlacklistReason::BenchmarkMismatch
                && entry.ttl_secs == BLACKLIST_INITIAL_TTL_SECS
        }));
    }

    #[test]
    fn in_memory_state_store_saves_and_loads_latest_checkpoint() {
        let mut store = InMemoryCoordinatorStateStore::new();
        let first = CoordinatorPersistentState::empty(10);
        let mut second = CoordinatorPersistentState::empty(20);
        second.pending_rewards.push(PendingReward {
            provider_id: [1u8; NulsHash::LENGTH],
            epoch: 2,
            amount: 300,
        });

        store.save_checkpoint(&first).unwrap();
        store.save_checkpoint(&second).unwrap();

        assert_eq!(store.checkpoint_count(), 2);
        assert_eq!(
            store.load_latest_checkpoint().unwrap(),
            Some(second.clone())
        );
        assert_eq!(store.recover_latest_state().unwrap(), Some(second));
        assert_eq!(
            store.wal_entries().last(),
            Some(&CoordinatorWalEntry::CheckpointSaved {
                last_checkpoint_height: 20
            })
        );
    }

    #[test]
    fn wal_replay_recovers_runtime_state_after_latest_checkpoint() {
        let provider_id = [7u8; NulsHash::LENGTH];
        let challenge_id = [8u8; NulsHash::LENGTH];
        let mut store = InMemoryCoordinatorStateStore::new();
        store
            .save_checkpoint(&CoordinatorPersistentState::empty(100))
            .unwrap();

        let share = Share {
            provider_id,
            task_id: challenge_id,
            epoch: 4,
            height: 120,
            difficulty: 9_000,
            accepted: true,
        };
        let challenge = ActiveChallengeState {
            challenge_id,
            pending_partitions: vec![0, 2],
            assigned_providers: vec![provider_id],
            assigned_height: 110,
            deadline_height: 160,
            timeout_ms: 45_000,
        };
        let partial = PartialComputationResult {
            challenge_id,
            partition_id: 2,
            provider_id,
            result_hash: [9u8; NulsHash::LENGTH],
            intermediate_hashes: vec![[10u8; NulsHash::LENGTH]],
            row_range_start: 128,
            row_range_end: 256,
            computation_time_ms: 88,
            received_at: 121,
        };
        let performance = ProviderPerformanceRecord {
            provider_id,
            avg_latency_ms: 120,
            p99_latency_ms: 180,
            success_rate_bps: 9_900,
            composite_score: 10_000,
            consecutive_failures: 0,
            circuit_open: false,
            total_tasks_completed: 5,
            last_updated_epoch: 4,
        };
        let blacklist = BlacklistPersistEntry {
            provider_id,
            consecutive_blacklists: 2,
            blacklisted_at_secs: 500,
            ttl_secs: 900,
            reason: BlacklistReason::BenchmarkMismatch,
        };

        store
            .append_wal(CoordinatorWalEntry::ShareRecorded(share))
            .unwrap();
        store
            .append_wal(CoordinatorWalEntry::PendingRewardRecorded(PendingReward {
                provider_id,
                epoch: 4,
                amount: 40,
            }))
            .unwrap();
        store
            .append_wal(CoordinatorWalEntry::PendingRewardRecorded(PendingReward {
                provider_id,
                epoch: 4,
                amount: 2,
            }))
            .unwrap();
        store
            .append_wal(CoordinatorWalEntry::ActiveChallengeRecorded(
                challenge.clone(),
            ))
            .unwrap();
        store
            .append_wal(CoordinatorWalEntry::PartialResultRecorded(partial.clone()))
            .unwrap();
        store
            .append_wal(CoordinatorWalEntry::ProviderPerformanceRecorded(
                performance,
            ))
            .unwrap();
        store
            .append_wal(CoordinatorWalEntry::BlacklistRecorded(blacklist))
            .unwrap();

        let recovered = store.recover_latest_state().unwrap().unwrap();

        assert_eq!(recovered.last_checkpoint_height, 100);
        assert_eq!(recovered.current_epoch_shares, vec![share]);
        assert_eq!(
            recovered.pplns_share_history,
            vec![PplnsShareRecord::from_share(share)]
        );
        assert_eq!(
            recovered.pending_rewards,
            vec![PendingReward {
                provider_id,
                epoch: 4,
                amount: 42
            }]
        );
        assert_eq!(recovered.active_challenges, vec![challenge]);
        assert_eq!(recovered.partial_computation_results, vec![partial]);
        assert_eq!(recovered.provider_performance_scores, vec![performance]);
        assert_eq!(recovered.blacklist_entries, vec![blacklist]);
    }

    #[test]
    fn wal_replay_can_clear_active_challenges() {
        let challenge_id = [11u8; NulsHash::LENGTH];
        let provider_id = [12u8; NulsHash::LENGTH];
        let mut store = InMemoryCoordinatorStateStore::new();
        store
            .append_wal(CoordinatorWalEntry::ActiveChallengeRecorded(
                ActiveChallengeState {
                    challenge_id,
                    pending_partitions: vec![0],
                    assigned_providers: vec![provider_id],
                    assigned_height: 1,
                    deadline_height: 10,
                    timeout_ms: 30_000,
                },
            ))
            .unwrap();
        store
            .append_wal(CoordinatorWalEntry::ActiveChallengeCleared { challenge_id })
            .unwrap();

        let recovered = store.recover_latest_state().unwrap().unwrap();

        assert!(recovered.active_challenges.is_empty());
    }

    #[test]
    fn pool_coordinator_checkpoint_writes_persistent_state_to_store() {
        let mut registry = ProviderRegistry::new();
        let provider_id = register(
            &mut registry,
            3,
            "edge://checkpoint",
            gpu("checkpoint-gpu", 16 * 1024, 0, 900),
        );
        let mut coordinator = PoolCoordinator::new(registry);
        coordinator.record_pending_reward(PendingReward {
            provider_id,
            epoch: 3,
            amount: 777,
        });
        let mut store = InMemoryCoordinatorStateStore::new();

        let state = coordinator.checkpoint_to_store(&mut store, 3, 77).unwrap();

        assert_eq!(state.last_checkpoint_height, 77);
        assert_eq!(state.pending_rewards.len(), 1);
        assert_eq!(store.load_latest_checkpoint().unwrap(), Some(state));
        assert_eq!(
            store.wal_entries().last(),
            Some(&CoordinatorWalEntry::CheckpointSaved {
                last_checkpoint_height: 77
            })
        );
    }

    #[test]
    fn persistent_assignment_wal_failure_leaves_coordinator_unmodified() {
        let mut registry = ProviderRegistry::new();
        let provider_id = register(
            &mut registry,
            31,
            "edge://atomic-assignment",
            gpu("atomic-assignment-gpu", 16 * 1024, 0, 900),
        );
        let mut coordinator = PoolCoordinator::new(registry);
        let compute_task = task(1_000, 131);
        let mut store = FailingCoordinatorStateStore {
            fail_writes: true,
            ..FailingCoordinatorStateStore::default()
        };

        let error = coordinator
            .assign_task_persistent(
                &mut store,
                compute_task,
                HardwareTier::Tier2MidGpu,
                10,
                20,
                0,
            )
            .unwrap_err();

        assert_eq!(
            error,
            ComputePoolError::PersistenceError("injected WAL failure".to_owned())
        );
        assert!(coordinator
            .task_assignments(&compute_task.task_id)
            .is_none());
        let provider = coordinator.registry.provider(&provider_id).unwrap();
        assert_eq!(provider.status, ProviderStatus::Idle);
        assert!(provider.assigned_tasks.is_empty());
        assert_eq!(store.wal_entry_count().unwrap(), 0);
    }

    #[test]
    fn persistent_share_wal_failure_leaves_assignment_and_share_state_unmodified() {
        let mut registry = ProviderRegistry::new();
        let provider_id = register(
            &mut registry,
            32,
            "edge://atomic-share",
            gpu("atomic-share-gpu", 16 * 1024, 0, 900),
        );
        let mut coordinator = PoolCoordinator::new(registry);
        let compute_task = task(1_000, 132);
        let mut store = FailingCoordinatorStateStore::default();
        coordinator
            .assign_task_persistent(
                &mut store,
                compute_task,
                HardwareTier::Tier2MidGpu,
                10,
                20,
                0,
            )
            .unwrap();
        let wal_count_before = store.wal_entry_count().unwrap();
        store.fail_writes = true;
        let share = Share {
            provider_id,
            task_id: compute_task.task_id,
            epoch: 5,
            height: 12,
            difficulty: 1_000,
            accepted: true,
        };

        let error = coordinator
            .submit_share_persistent(&mut store, share, Some(100))
            .unwrap_err();

        assert_eq!(
            error,
            ComputePoolError::PersistenceError("injected WAL failure".to_owned())
        );
        assert_eq!(coordinator.shares.shares(), &[]);
        assert_eq!(
            coordinator
                .task_assignments(&compute_task.task_id)
                .unwrap()
                .len(),
            1
        );
        let provider = coordinator.registry.provider(&provider_id).unwrap();
        assert_eq!(provider.status, ProviderStatus::Busy);
        assert_eq!(provider.assigned_tasks, vec![compute_task.task_id]);
        assert_eq!(store.wal_entry_count().unwrap(), wal_count_before);
    }

    #[test]
    fn persistent_coordinator_mutations_append_wal_entries() {
        let mut registry = ProviderRegistry::new();
        let provider_id = register(
            &mut registry,
            4,
            "edge://wal",
            gpu("wal-gpu", 16 * 1024, 0, 900),
        );
        let mut coordinator = PoolCoordinator::new(registry);
        let task = task(1_000, 45);
        coordinator
            .assign_task(task, HardwareTier::Tier2MidGpu, 10, 20, 0)
            .unwrap();
        let mut store = InMemoryCoordinatorStateStore::new();
        let share = Share {
            provider_id,
            task_id: task.task_id,
            epoch: 5,
            height: 12,
            difficulty: 1_000,
            accepted: true,
        };
        let partial = PartialComputationResult {
            challenge_id: task.task_id,
            partition_id: 0,
            provider_id,
            result_hash: [6u8; NulsHash::LENGTH],
            intermediate_hashes: vec![],
            row_range_start: 0,
            row_range_end: 64,
            computation_time_ms: 20,
            received_at: 13,
        };

        coordinator
            .submit_share_persistent(&mut store, share, Some(100))
            .unwrap();
        coordinator
            .record_pending_reward_persistent(
                &mut store,
                PendingReward {
                    provider_id,
                    epoch: 5,
                    amount: 321,
                },
            )
            .unwrap();
        coordinator
            .record_partial_result_persistent(&mut store, partial.clone())
            .unwrap();

        assert_eq!(coordinator.shares.shares(), &[share]);
        assert_eq!(
            coordinator.pending_rewards(),
            &[PendingReward {
                provider_id,
                epoch: 5,
                amount: 321
            }]
        );
        assert_eq!(
            coordinator.partial_results(),
            std::slice::from_ref(&partial)
        );
        assert_eq!(
            store.wal_entries(),
            &[
                CoordinatorWalEntry::ShareRecorded(share),
                CoordinatorWalEntry::ActiveChallengeCleared {
                    challenge_id: task.task_id
                },
                CoordinatorWalEntry::PendingRewardRecorded(PendingReward {
                    provider_id,
                    epoch: 5,
                    amount: 321,
                }),
                CoordinatorWalEntry::PartialResultRecorded(partial),
            ]
        );
    }

    #[test]
    fn persistent_tier_window_assignment_and_reassignment_append_active_challenge_wal() {
        let mut registry = ProviderRegistry::new();
        register(
            &mut registry,
            31,
            "edge://first-persistent",
            gpu("first-persistent", 16 * 1024, 0, 800),
        );
        register(
            &mut registry,
            32,
            "edge://second-persistent",
            gpu("second-persistent", 16 * 1024, 0, 900),
        );
        let mut coordinator = PoolCoordinator::new(registry);
        let mut store = InMemoryCoordinatorStateStore::new();
        let compute_task = task(1_000, 77);

        let assignment = coordinator
            .assign_task_with_tier_window_persistent(
                &mut store,
                compute_task,
                HardwareTier::Tier2MidGpu,
                1_000,
                0,
            )
            .unwrap();
        coordinator
            .reassign_provider_tasks_with_tier_window_persistent(
                &mut store,
                assignment.provider_id,
                1_010,
                0,
            )
            .unwrap();

        assert!(matches!(
            store.wal_entries().first(),
            Some(CoordinatorWalEntry::ActiveChallengeRecorded(_))
        ));
        assert!(matches!(
            store.wal_entries().get(1),
            Some(CoordinatorWalEntry::ActiveChallengeRecorded(_))
        ));
    }

    #[test]
    fn persistent_deadline_reassignment_with_tier_window_appends_active_challenge_wal() {
        let mut registry = ProviderRegistry::new();
        register(
            &mut registry,
            41,
            "edge://deadline-a",
            gpu("deadline-a", 24 * 1024, 0, 3_000),
        );
        register(
            &mut registry,
            42,
            "edge://deadline-b",
            gpu("deadline-b", 24 * 1024, 0, 3_000),
        );
        let mut coordinator = PoolCoordinator::new(registry);
        let mut store = InMemoryCoordinatorStateStore::new();
        let compute_task = task(1_000, 88);

        coordinator
            .assign_task_with_tier_window_persistent(
                &mut store,
                compute_task,
                HardwareTier::Tier3HighGpu,
                500,
                0,
            )
            .unwrap();
        let outcomes = coordinator
            .reassign_deadline_approaching_tasks_with_tier_window_persistent(
                &mut store, 504, 1, 505, 0,
            )
            .unwrap();

        assert_eq!(outcomes.len(), 1);
        assert!(matches!(
            outcomes[0],
            TaskReassignmentOutcome::Reassigned(_)
        ));
        assert!(matches!(
            store.wal_entries().first(),
            Some(CoordinatorWalEntry::ActiveChallengeRecorded(_))
        ));
        assert!(matches!(
            store.wal_entries().get(1),
            Some(CoordinatorWalEntry::ActiveChallengeRecorded(_))
        ));
    }

    #[test]
    fn persistent_deadline_reassignment_with_tier_window_no_candidate_clears_challenge_wal() {
        let mut registry = ProviderRegistry::new();
        register(
            &mut registry,
            43,
            "edge://deadline-only",
            gpu("deadline-only", 24 * 1024, 0, 3_000),
        );
        let mut coordinator = PoolCoordinator::new(registry);
        let mut store = InMemoryCoordinatorStateStore::new();
        let compute_task = task(1_000, 89);

        coordinator
            .assign_task_with_tier_window_persistent(
                &mut store,
                compute_task,
                HardwareTier::Tier3HighGpu,
                520,
                0,
            )
            .unwrap();
        let outcomes = coordinator
            .reassign_deadline_approaching_tasks_with_tier_window_persistent(
                &mut store, 524, 1, 525, 0,
            )
            .unwrap();

        assert_eq!(outcomes.len(), 1);
        assert!(matches!(
            outcomes[0],
            TaskReassignmentOutcome::NoCandidate { .. }
        ));
        assert!(coordinator
            .task_assignments(&compute_task.task_id)
            .is_none());
        assert!(matches!(
            store.wal_entries().last(),
            Some(CoordinatorWalEntry::ActiveChallengeCleared { challenge_id })
            if *challenge_id == compute_task.task_id
        ));
    }

    #[test]
    fn persistent_assign_task_appends_active_challenge_recorded_wal() {
        let mut registry = ProviderRegistry::new();
        register(
            &mut registry,
            51,
            "edge://assign-persistent",
            gpu("assign-persistent", 16 * 1024, 0, 900),
        );
        let mut coordinator = PoolCoordinator::new(registry);
        let mut store = InMemoryCoordinatorStateStore::new();
        let compute_task = task(1_000, 99);

        coordinator
            .assign_task_persistent(
                &mut store,
                compute_task,
                HardwareTier::Tier2MidGpu,
                700,
                730,
                0,
            )
            .unwrap();

        assert!(matches!(
            store.wal_entries().first(),
            Some(CoordinatorWalEntry::ActiveChallengeRecorded(_))
        ));
    }

    #[test]
    fn persistent_reassign_no_candidate_appends_active_challenge_cleared_wal() {
        let mut registry = ProviderRegistry::new();
        let provider_id = register(
            &mut registry,
            61,
            "edge://only-persistent",
            gpu("only-persistent", 16 * 1024, 0, 900),
        );
        let mut coordinator = PoolCoordinator::new(registry);
        let mut store = InMemoryCoordinatorStateStore::new();
        let compute_task = task(1_000, 111);

        coordinator
            .assign_task_persistent(
                &mut store,
                compute_task,
                HardwareTier::Tier2MidGpu,
                800,
                830,
                0,
            )
            .unwrap();
        let outcomes = coordinator
            .reassign_provider_tasks_persistent(&mut store, provider_id, 810, 840, 0)
            .unwrap();

        assert!(matches!(
            outcomes.first(),
            Some(TaskReassignmentOutcome::NoCandidate { .. })
        ));
        assert!(matches!(
            store.wal_entries().last(),
            Some(CoordinatorWalEntry::ActiveChallengeCleared { challenge_id })
            if *challenge_id == compute_task.task_id
        ));
    }

    #[test]
    fn persistent_submit_share_clears_active_challenge_for_speculative_assignment() {
        let mut registry = ProviderRegistry::new();
        let first = register(
            &mut registry,
            71,
            "edge://spec-a",
            gpu("spec-a", 16 * 1024, 0, 900),
        );
        let second = register(
            &mut registry,
            72,
            "edge://spec-b",
            gpu("spec-b", 16 * 1024, 0, 950),
        );
        let reliability = PipelineReliabilityConfig {
            max_speculative_replicas: 2,
            ..PipelineReliabilityConfig::default()
        };
        let mut coordinator = PoolCoordinator::with_reliability_config(registry, reliability);
        let mut store = InMemoryCoordinatorStateStore::new();
        let compute_task = task(1_000, 123);

        let assignments = coordinator
            .assign_task_speculative_persistent(
                &mut store,
                compute_task,
                HardwareTier::Tier2MidGpu,
                900,
                940,
                0,
            )
            .unwrap();
        assert_eq!(assignments.len(), 2);
        let accepted_provider = assignments[0].provider_id;
        assert!(accepted_provider == first || accepted_provider == second);

        coordinator
            .submit_share_persistent(
                &mut store,
                Share {
                    provider_id: accepted_provider,
                    task_id: compute_task.task_id,
                    epoch: 9,
                    height: 910,
                    difficulty: 1_000,
                    accepted: true,
                },
                Some(50),
            )
            .unwrap();

        assert!(coordinator
            .task_assignments(&compute_task.task_id)
            .is_none());
        assert!(matches!(
            store.wal_entries().last(),
            Some(CoordinatorWalEntry::ActiveChallengeCleared { challenge_id })
            if *challenge_id == compute_task.task_id
        ));
    }

    #[test]
    fn persistent_submit_rejected_share_keeps_active_challenge_when_other_replica_exists() {
        let mut registry = ProviderRegistry::new();
        register(
            &mut registry,
            73,
            "edge://spec-reject-a",
            gpu("spec-reject-a", 16 * 1024, 0, 900),
        );
        register(
            &mut registry,
            74,
            "edge://spec-reject-b",
            gpu("spec-reject-b", 16 * 1024, 0, 950),
        );
        let reliability = PipelineReliabilityConfig {
            max_speculative_replicas: 2,
            ..PipelineReliabilityConfig::default()
        };
        let mut coordinator = PoolCoordinator::with_reliability_config(registry, reliability);
        let mut store = InMemoryCoordinatorStateStore::new();
        let compute_task = task(1_000, 124);

        let assignments = coordinator
            .assign_task_speculative_persistent(
                &mut store,
                compute_task,
                HardwareTier::Tier2MidGpu,
                920,
                960,
                0,
            )
            .unwrap();
        assert_eq!(assignments.len(), 2);
        let rejected_provider = assignments[0].provider_id;

        coordinator
            .submit_share_persistent(
                &mut store,
                Share {
                    provider_id: rejected_provider,
                    task_id: compute_task.task_id,
                    epoch: 9,
                    height: 930,
                    difficulty: 1_000,
                    accepted: false,
                },
                Some(55),
            )
            .unwrap();

        let remaining = coordinator.task_assignments(&compute_task.task_id).unwrap();
        assert_eq!(remaining.len(), 1);
        assert_wal_tail_share_then_recorded(store.wal_entries(), compute_task.task_id, false);
    }

    #[test]
    fn recovered_state_keeps_active_challenge_after_rejected_share_with_remaining_replica() {
        let mut registry = ProviderRegistry::new();
        register(
            &mut registry,
            75,
            "edge://spec-recover-reject-a",
            gpu("spec-recover-reject-a", 16 * 1024, 0, 900),
        );
        register(
            &mut registry,
            76,
            "edge://spec-recover-reject-b",
            gpu("spec-recover-reject-b", 16 * 1024, 0, 950),
        );
        let reliability = PipelineReliabilityConfig {
            max_speculative_replicas: 2,
            ..PipelineReliabilityConfig::default()
        };
        let mut coordinator = PoolCoordinator::with_reliability_config(registry, reliability);
        let mut store = InMemoryCoordinatorStateStore::new();
        let compute_task = task(1_000, 125);

        let assignments = coordinator
            .assign_task_speculative_persistent(
                &mut store,
                compute_task,
                HardwareTier::Tier2MidGpu,
                940,
                980,
                0,
            )
            .unwrap();
        let rejected_provider = assignments[0].provider_id;
        let expected_remaining_provider = assignments[1].provider_id;

        coordinator
            .submit_share_persistent(
                &mut store,
                Share {
                    provider_id: rejected_provider,
                    task_id: compute_task.task_id,
                    epoch: 9,
                    height: 950,
                    difficulty: 1_000,
                    accepted: false,
                },
                Some(60),
            )
            .unwrap();

        let recovered = store.recover_latest_state().unwrap().unwrap();
        assert_eq!(recovered.active_challenges.len(), 1);
        assert_eq!(
            recovered.active_challenges[0].challenge_id,
            compute_task.task_id
        );
        assert_eq!(recovered.active_challenges[0].assigned_providers.len(), 1);
        assert_eq!(
            recovered.active_challenges[0].assigned_providers[0],
            expected_remaining_provider
        );
        assert_ne!(
            recovered.active_challenges[0].assigned_providers[0],
            rejected_provider
        );
        assert!(matches!(
            store.wal_entries().last(),
            Some(CoordinatorWalEntry::ActiveChallengeRecorded(_))
        ));
    }

    #[test]
    fn persistent_submit_rejected_share_without_remaining_replica_clears_challenge() {
        let mut registry = ProviderRegistry::new();
        let provider_id = register(
            &mut registry,
            77,
            "edge://reject-single",
            gpu("reject-single", 16 * 1024, 0, 900),
        );
        let mut coordinator = PoolCoordinator::new(registry);
        let mut store = InMemoryCoordinatorStateStore::new();
        let compute_task = task(1_000, 126);

        coordinator
            .assign_task_persistent(
                &mut store,
                compute_task,
                HardwareTier::Tier2MidGpu,
                970,
                1_000,
                0,
            )
            .unwrap();
        coordinator
            .submit_share_persistent(
                &mut store,
                Share {
                    provider_id,
                    task_id: compute_task.task_id,
                    epoch: 10,
                    height: 980,
                    difficulty: 1_000,
                    accepted: false,
                },
                Some(65),
            )
            .unwrap();

        assert!(coordinator
            .task_assignments(&compute_task.task_id)
            .is_none());
        assert_wal_tail_share_then_cleared(store.wal_entries(), compute_task.task_id, false);
    }

    #[test]
    fn recovered_state_clears_challenge_after_rejected_single_replica_share() {
        let mut registry = ProviderRegistry::new();
        let provider_id = register(
            &mut registry,
            78,
            "edge://reject-single-recover",
            gpu("reject-single-recover", 16 * 1024, 0, 900),
        );
        let mut coordinator = PoolCoordinator::new(registry);
        let mut store = InMemoryCoordinatorStateStore::new();
        let compute_task = task(1_000, 127);

        coordinator
            .assign_task_persistent(
                &mut store,
                compute_task,
                HardwareTier::Tier2MidGpu,
                990,
                1_020,
                0,
            )
            .unwrap();
        coordinator
            .submit_share_persistent(
                &mut store,
                Share {
                    provider_id,
                    task_id: compute_task.task_id,
                    epoch: 10,
                    height: 1_000,
                    difficulty: 1_000,
                    accepted: false,
                },
                Some(70),
            )
            .unwrap();

        let recovered = store.recover_latest_state().unwrap().unwrap();
        assert_challenge_absent(&recovered, compute_task.task_id);
    }

    #[test]
    fn recovered_state_clears_challenge_after_speculative_accepted_share() {
        let mut registry = ProviderRegistry::new();
        register(
            &mut registry,
            79,
            "edge://spec-accept-recover-a",
            gpu("spec-accept-recover-a", 16 * 1024, 0, 900),
        );
        register(
            &mut registry,
            80,
            "edge://spec-accept-recover-b",
            gpu("spec-accept-recover-b", 16 * 1024, 0, 950),
        );
        let reliability = PipelineReliabilityConfig {
            max_speculative_replicas: 2,
            ..PipelineReliabilityConfig::default()
        };
        let mut coordinator = PoolCoordinator::with_reliability_config(registry, reliability);
        let mut store = InMemoryCoordinatorStateStore::new();
        let compute_task = task(1_000, 128);

        let assignments = coordinator
            .assign_task_speculative_persistent(
                &mut store,
                compute_task,
                HardwareTier::Tier2MidGpu,
                1_010,
                1_050,
                0,
            )
            .unwrap();
        let accepted_provider = assignments[0].provider_id;

        coordinator
            .submit_share_persistent(
                &mut store,
                Share {
                    provider_id: accepted_provider,
                    task_id: compute_task.task_id,
                    epoch: 10,
                    height: 1_020,
                    difficulty: 1_000,
                    accepted: true,
                },
                Some(58),
            )
            .unwrap();

        let recovered = store.recover_latest_state().unwrap().unwrap();
        assert_challenge_absent(&recovered, compute_task.task_id);
    }

    #[test]
    fn persistent_speculative_accepted_share_wal_ends_with_active_challenge_cleared() {
        let mut registry = ProviderRegistry::new();
        register(
            &mut registry,
            91,
            "edge://spec-accept-wal-a",
            gpu("spec-accept-wal-a", 16 * 1024, 0, 900),
        );
        register(
            &mut registry,
            92,
            "edge://spec-accept-wal-b",
            gpu("spec-accept-wal-b", 16 * 1024, 0, 950),
        );
        let reliability = PipelineReliabilityConfig {
            max_speculative_replicas: 2,
            ..PipelineReliabilityConfig::default()
        };
        let mut coordinator = PoolCoordinator::with_reliability_config(registry, reliability);
        let mut store = InMemoryCoordinatorStateStore::new();
        let compute_task = task(1_000, 135);

        let assignments = coordinator
            .assign_task_speculative_persistent(
                &mut store,
                compute_task,
                HardwareTier::Tier2MidGpu,
                1_100,
                1_140,
                0,
            )
            .unwrap();

        coordinator
            .submit_share_persistent(
                &mut store,
                Share {
                    provider_id: assignments[0].provider_id,
                    task_id: compute_task.task_id,
                    epoch: 11,
                    height: 1_110,
                    difficulty: 1_000,
                    accepted: true,
                },
                Some(45),
            )
            .unwrap();

        assert_wal_tail_share_then_cleared(store.wal_entries(), compute_task.task_id, true);
    }

    #[test]
    fn persistent_tier_window_speculative_accepted_share_wal_ends_with_cleared() {
        let mut registry = ProviderRegistry::new();
        register(
            &mut registry,
            95,
            "edge://tier-spec-accept-a",
            gpu("tier-spec-accept-a", 24 * 1024, 0, 3_000),
        );
        register(
            &mut registry,
            96,
            "edge://tier-spec-accept-b",
            gpu("tier-spec-accept-b", 24 * 1024, 0, 3_100),
        );
        let reliability = PipelineReliabilityConfig {
            max_speculative_replicas: 2,
            ..PipelineReliabilityConfig::default()
        };
        let mut coordinator = PoolCoordinator::with_reliability_config(registry, reliability);
        let mut store = InMemoryCoordinatorStateStore::new();
        let compute_task = task(1_000, 137);

        let assignments = coordinator
            .assign_task_speculative_with_tier_window_persistent(
                &mut store,
                compute_task,
                HardwareTier::Tier3HighGpu,
                1_250,
                0,
            )
            .unwrap();

        coordinator
            .submit_share_persistent(
                &mut store,
                Share {
                    provider_id: assignments[0].provider_id,
                    task_id: compute_task.task_id,
                    epoch: 12,
                    height: 1_260,
                    difficulty: 1_000,
                    accepted: true,
                },
                Some(47),
            )
            .unwrap();

        assert_wal_tail_share_then_cleared(store.wal_entries(), compute_task.task_id, true);
    }

    #[test]
    fn recovered_state_restores_active_challenge_from_persistent_assignment_wal() {
        let mut registry = ProviderRegistry::new();
        register(
            &mut registry,
            81,
            "edge://recover-assignment",
            gpu("recover-assignment", 16 * 1024, 0, 900),
        );
        let mut coordinator = PoolCoordinator::new(registry);
        let mut store = InMemoryCoordinatorStateStore::new();
        let compute_task = task(1_000, 131);

        coordinator
            .assign_task_persistent(
                &mut store,
                compute_task,
                HardwareTier::Tier2MidGpu,
                1_200,
                1_230,
                0,
            )
            .unwrap();

        let recovered = store.recover_latest_state().unwrap().unwrap();
        assert_eq!(recovered.active_challenges.len(), 1);
        let challenge = &recovered.active_challenges[0];
        assert_eq!(challenge.challenge_id, compute_task.task_id);
        assert_eq!(challenge.assigned_height, 1_200);
        assert_eq!(challenge.deadline_height, 1_230);
        assert_eq!(
            challenge.pending_partitions,
            vec![compute_task.partition_index]
        );
    }

    #[test]
    fn recovered_state_clears_active_challenge_after_persistent_share_submission() {
        let mut registry = ProviderRegistry::new();
        let provider_id = register(
            &mut registry,
            82,
            "edge://recover-clear",
            gpu("recover-clear", 16 * 1024, 0, 900),
        );
        let mut coordinator = PoolCoordinator::new(registry);
        let mut store = InMemoryCoordinatorStateStore::new();
        let compute_task = task(1_000, 132);

        coordinator
            .assign_task_persistent(
                &mut store,
                compute_task,
                HardwareTier::Tier2MidGpu,
                1_300,
                1_330,
                0,
            )
            .unwrap();
        coordinator
            .submit_share_persistent(
                &mut store,
                Share {
                    provider_id,
                    task_id: compute_task.task_id,
                    epoch: 13,
                    height: 1_310,
                    difficulty: 1_000,
                    accepted: true,
                },
                Some(42),
            )
            .unwrap();

        let recovered = store.recover_latest_state().unwrap().unwrap();
        assert_challenge_absent(&recovered, compute_task.task_id);
    }

    #[test]
    fn recovered_state_keeps_latest_active_challenge_snapshot_after_reassignment() {
        let mut registry = ProviderRegistry::new();
        register(
            &mut registry,
            83,
            "edge://recover-reassign-a",
            gpu("recover-reassign-a", 16 * 1024, 0, 900),
        );
        register(
            &mut registry,
            84,
            "edge://recover-reassign-b",
            gpu("recover-reassign-b", 16 * 1024, 0, 950),
        );
        let mut coordinator = PoolCoordinator::new(registry);
        let mut store = InMemoryCoordinatorStateStore::new();
        let compute_task = task(1_000, 133);

        let assignment = coordinator
            .assign_task_persistent(
                &mut store,
                compute_task,
                HardwareTier::Tier2MidGpu,
                1_400,
                1_430,
                0,
            )
            .unwrap();
        let outcomes = coordinator
            .reassign_provider_tasks_persistent(&mut store, assignment.provider_id, 1_410, 1_450, 0)
            .unwrap();
        assert!(matches!(
            outcomes.first(),
            Some(TaskReassignmentOutcome::Reassigned(_))
        ));

        let recovered = store.recover_latest_state().unwrap().unwrap();
        assert_eq!(recovered.active_challenges.len(), 1);
        let challenge = &recovered.active_challenges[0];
        assert_eq!(challenge.challenge_id, compute_task.task_id);
        assert_eq!(challenge.assigned_height, 1_410);
        assert_eq!(challenge.deadline_height, 1_450);
        assert_eq!(
            challenge.pending_partitions,
            vec![compute_task.partition_index]
        );
        assert_eq!(challenge.assigned_providers.len(), 1);
        assert_ne!(challenge.assigned_providers[0], assignment.provider_id);
    }

    #[test]
    fn recovered_state_keeps_latest_tier_window_snapshot_after_reassignment() {
        let mut registry = ProviderRegistry::new();
        register(
            &mut registry,
            85,
            "edge://recover-tier-a",
            gpu("recover-tier-a", 24 * 1024, 0, 3_000),
        );
        register(
            &mut registry,
            86,
            "edge://recover-tier-b",
            gpu("recover-tier-b", 24 * 1024, 0, 3_100),
        );
        let mut coordinator = PoolCoordinator::new(registry);
        let mut store = InMemoryCoordinatorStateStore::new();
        let compute_task = task(1_000, 134);

        let assignment = coordinator
            .assign_task_with_tier_window_persistent(
                &mut store,
                compute_task,
                HardwareTier::Tier3HighGpu,
                1_500,
                0,
            )
            .unwrap();
        let outcomes = coordinator
            .reassign_provider_tasks_with_tier_window_persistent(
                &mut store,
                assignment.provider_id,
                1_510,
                0,
            )
            .unwrap();
        assert!(matches!(
            outcomes.first(),
            Some(TaskReassignmentOutcome::Reassigned(_))
        ));

        let recovered = store.recover_latest_state().unwrap().unwrap();
        assert_eq!(recovered.active_challenges.len(), 1);
        let challenge = &recovered.active_challenges[0];
        assert_eq!(challenge.challenge_id, compute_task.task_id);
        assert_eq!(challenge.assigned_height, 1_510);
        assert_eq!(
            challenge.deadline_height,
            1_510 + DEFAULT_TIER34_RESPONSE_WINDOW_BLOCKS
        );
        assert_eq!(
            challenge.pending_partitions,
            vec![compute_task.partition_index]
        );
        assert_eq!(challenge.assigned_providers.len(), 1);
        assert_ne!(challenge.assigned_providers[0], assignment.provider_id);
    }

    #[test]
    fn recovered_state_keeps_tier_window_deadline_after_rejected_share_with_remaining_replica() {
        let mut registry = ProviderRegistry::new();
        register(
            &mut registry,
            93,
            "edge://tier-reject-a",
            gpu("tier-reject-a", 24 * 1024, 0, 3_000),
        );
        register(
            &mut registry,
            94,
            "edge://tier-reject-b",
            gpu("tier-reject-b", 24 * 1024, 0, 3_100),
        );
        let reliability = PipelineReliabilityConfig {
            max_speculative_replicas: 2,
            ..PipelineReliabilityConfig::default()
        };
        let mut coordinator = PoolCoordinator::with_reliability_config(registry, reliability);
        let mut store = InMemoryCoordinatorStateStore::new();
        let compute_task = task(1_000, 136);

        let assignments = coordinator
            .assign_task_speculative_with_tier_window_persistent(
                &mut store,
                compute_task,
                HardwareTier::Tier3HighGpu,
                1_200,
                0,
            )
            .unwrap();
        let rejected_provider = assignments[0].provider_id;

        coordinator
            .submit_share_persistent(
                &mut store,
                Share {
                    provider_id: rejected_provider,
                    task_id: compute_task.task_id,
                    epoch: 12,
                    height: 1_205,
                    difficulty: 1_000,
                    accepted: false,
                },
                Some(52),
            )
            .unwrap();

        let recovered = store.recover_latest_state().unwrap().unwrap();
        assert_eq!(recovered.active_challenges.len(), 1);
        let challenge = &recovered.active_challenges[0];
        assert_eq!(challenge.challenge_id, compute_task.task_id);
        assert_eq!(
            challenge.deadline_height,
            1_200 + DEFAULT_TIER34_RESPONSE_WINDOW_BLOCKS
        );
        assert_eq!(challenge.assigned_providers.len(), 1);
        assert_ne!(challenge.assigned_providers[0], rejected_provider);
        assert!(matches!(
            store.wal_entries().last(),
            Some(CoordinatorWalEntry::ActiveChallengeRecorded(_))
        ));
    }

    #[test]
    fn recovered_state_keeps_explicit_deadline_after_rejected_share_with_remaining_replica() {
        let mut registry = ProviderRegistry::new();
        register(
            &mut registry,
            101,
            "edge://explicit-reject-a",
            gpu("explicit-reject-a", 16 * 1024, 0, 900),
        );
        register(
            &mut registry,
            102,
            "edge://explicit-reject-b",
            gpu("explicit-reject-b", 16 * 1024, 0, 950),
        );
        let reliability = PipelineReliabilityConfig {
            max_speculative_replicas: 2,
            ..PipelineReliabilityConfig::default()
        };
        let mut coordinator = PoolCoordinator::with_reliability_config(registry, reliability);
        let mut store = InMemoryCoordinatorStateStore::new();
        let compute_task = task(1_000, 141);
        let explicit_deadline = 1_460;

        let assignments = coordinator
            .assign_task_speculative_persistent(
                &mut store,
                compute_task,
                HardwareTier::Tier2MidGpu,
                1_420,
                explicit_deadline,
                0,
            )
            .unwrap();
        let rejected_provider = assignments[0].provider_id;

        coordinator
            .submit_share_persistent(
                &mut store,
                Share {
                    provider_id: rejected_provider,
                    task_id: compute_task.task_id,
                    epoch: 14,
                    height: 1_430,
                    difficulty: 1_000,
                    accepted: false,
                },
                Some(53),
            )
            .unwrap();

        let recovered = store.recover_latest_state().unwrap().unwrap();
        assert_eq!(recovered.active_challenges.len(), 1);
        let challenge = &recovered.active_challenges[0];
        assert_eq!(challenge.challenge_id, compute_task.task_id);
        assert_eq!(challenge.deadline_height, explicit_deadline);
        assert_eq!(challenge.assigned_providers.len(), 1);
        assert_ne!(challenge.assigned_providers[0], rejected_provider);
        assert_wal_tail_share_then_recorded(store.wal_entries(), compute_task.task_id, false);
    }

    #[test]
    fn persistent_tier_window_rejected_share_with_remaining_replica_wal_ends_with_recorded() {
        let mut registry = ProviderRegistry::new();
        register(
            &mut registry,
            97,
            "edge://tier-spec-reject-a",
            gpu("tier-spec-reject-a", 24 * 1024, 0, 3_000),
        );
        register(
            &mut registry,
            98,
            "edge://tier-spec-reject-b",
            gpu("tier-spec-reject-b", 24 * 1024, 0, 3_100),
        );
        let reliability = PipelineReliabilityConfig {
            max_speculative_replicas: 2,
            ..PipelineReliabilityConfig::default()
        };
        let mut coordinator = PoolCoordinator::with_reliability_config(registry, reliability);
        let mut store = InMemoryCoordinatorStateStore::new();
        let compute_task = task(1_000, 138);

        let assignments = coordinator
            .assign_task_speculative_with_tier_window_persistent(
                &mut store,
                compute_task,
                HardwareTier::Tier3HighGpu,
                1_300,
                0,
            )
            .unwrap();

        coordinator
            .submit_share_persistent(
                &mut store,
                Share {
                    provider_id: assignments[0].provider_id,
                    task_id: compute_task.task_id,
                    epoch: 12,
                    height: 1_310,
                    difficulty: 1_000,
                    accepted: false,
                },
                Some(49),
            )
            .unwrap();

        assert_wal_tail_share_then_recorded(store.wal_entries(), compute_task.task_id, false);
    }

    #[test]
    fn persistent_tier_window_rejected_single_replica_share_clears_and_recovers_empty() {
        let mut registry = ProviderRegistry::new();
        let provider_id = register(
            &mut registry,
            99,
            "edge://tier-reject-single",
            gpu("tier-reject-single", 24 * 1024, 0, 3_000),
        );
        let mut coordinator = PoolCoordinator::new(registry);
        let mut store = InMemoryCoordinatorStateStore::new();
        let compute_task = task(1_000, 139);

        coordinator
            .assign_task_with_tier_window_persistent(
                &mut store,
                compute_task,
                HardwareTier::Tier3HighGpu,
                1_350,
                0,
            )
            .unwrap();
        coordinator
            .submit_share_persistent(
                &mut store,
                Share {
                    provider_id,
                    task_id: compute_task.task_id,
                    epoch: 12,
                    height: 1_360,
                    difficulty: 1_000,
                    accepted: false,
                },
                Some(51),
            )
            .unwrap();

        assert_wal_tail_share_then_cleared(store.wal_entries(), compute_task.task_id, false);

        let recovered = store.recover_latest_state().unwrap().unwrap();
        assert_challenge_absent(&recovered, compute_task.task_id);
    }

    #[test]
    fn persistent_tier_window_accepted_single_replica_share_clears_and_recovers_empty() {
        let mut registry = ProviderRegistry::new();
        let provider_id = register(
            &mut registry,
            100,
            "edge://tier-accept-single",
            gpu("tier-accept-single", 24 * 1024, 0, 3_000),
        );
        let mut coordinator = PoolCoordinator::new(registry);
        let mut store = InMemoryCoordinatorStateStore::new();
        let compute_task = task(1_000, 140);

        coordinator
            .assign_task_with_tier_window_persistent(
                &mut store,
                compute_task,
                HardwareTier::Tier3HighGpu,
                1_380,
                0,
            )
            .unwrap();
        coordinator
            .submit_share_persistent(
                &mut store,
                Share {
                    provider_id,
                    task_id: compute_task.task_id,
                    epoch: 13,
                    height: 1_390,
                    difficulty: 1_000,
                    accepted: true,
                },
                Some(44),
            )
            .unwrap();

        assert!(matches!(
            store.wal_entries().get(store.wal_entries().len().saturating_sub(2)),
            Some(CoordinatorWalEntry::ShareRecorded(Share {
                task_id,
                accepted: true,
                ..
            })) if *task_id == compute_task.task_id
        ));
        assert!(matches!(
            store.wal_entries().last(),
            Some(CoordinatorWalEntry::ActiveChallengeCleared { challenge_id })
            if *challenge_id == compute_task.task_id
        ));

        let recovered = store.recover_latest_state().unwrap().unwrap();
        assert_challenge_absent(&recovered, compute_task.task_id);
    }

    #[test]
    fn replication_streams_wal_entries_incrementally() {
        let provider_id = [21u8; NulsHash::LENGTH];
        let source = coordinator_replication_test_source(21, 1, 1);
        let mut primary = InMemoryCoordinatorStateStore::new();
        primary
            .append_wal(CoordinatorWalEntry::PendingRewardRecorded(PendingReward {
                provider_id,
                epoch: 8,
                amount: 10,
            }))
            .unwrap();
        primary
            .append_wal(CoordinatorWalEntry::PendingRewardRecorded(PendingReward {
                provider_id,
                epoch: 8,
                amount: 5,
            }))
            .unwrap();

        let mut standby = InMemoryCoordinatorStateStore::new();
        let first = build_coordinator_replication_batch(
            &primary,
            source,
            CoordinatorReplicationCursor::default(),
            1,
        )
        .unwrap();

        assert!(first.checkpoint.is_none());
        assert_eq!(first.wal_start_offset, 0);
        assert_eq!(first.next_wal_offset, 1);
        assert_eq!(first.wal_entries.len(), 1);

        let cursor = apply_coordinator_replication_batch(&mut standby, &first).unwrap();
        let second = build_coordinator_replication_batch(&primary, source, cursor, 1).unwrap();

        assert_eq!(second.wal_start_offset, 1);
        assert_eq!(second.next_wal_offset, 2);
        assert_eq!(second.wal_entries.len(), 1);

        let cursor = apply_coordinator_replication_batch(&mut standby, &second).unwrap();
        let empty = build_coordinator_replication_batch(&primary, source, cursor, 1).unwrap();
        let recovered = standby.recover_latest_state().unwrap().unwrap();

        assert!(empty.is_empty());
        assert_eq!(
            recovered.pending_rewards,
            vec![PendingReward {
                provider_id,
                epoch: 8,
                amount: 15
            }]
        );
    }

    #[test]
    fn standby_rejects_replayed_pending_reward_batch_without_double_credit() {
        let provider_id = [31u8; NulsHash::LENGTH];
        let batch = CoordinatorReplicationBatch {
            source: coordinator_replication_test_source(31, 1, 1),
            checkpoint: None,
            wal_start_offset: 0,
            wal_entries: vec![CoordinatorWalEntry::PendingRewardRecorded(PendingReward {
                provider_id,
                epoch: 11,
                amount: 10,
            })],
            next_wal_offset: 1,
        };
        let mut standby = InMemoryCoordinatorStateStore::new();

        apply_coordinator_replication_batch(&mut standby, &batch).unwrap();
        assert!(apply_coordinator_replication_batch(&mut standby, &batch).is_err());

        let recovered = standby.recover_latest_state().unwrap().unwrap();
        assert_eq!(
            recovered.pending_rewards,
            vec![PendingReward {
                provider_id,
                epoch: 11,
                amount: 10,
            }]
        );
    }

    #[test]
    fn standby_rejects_forged_next_offset_without_mutating_state() {
        let batch = CoordinatorReplicationBatch {
            source: coordinator_replication_test_source(32, 1, 1),
            checkpoint: None,
            wal_start_offset: 0,
            wal_entries: vec![CoordinatorWalEntry::PendingRewardRecorded(PendingReward {
                provider_id: [32u8; NulsHash::LENGTH],
                epoch: 12,
                amount: 10,
            })],
            next_wal_offset: 99,
        };
        let mut standby = InMemoryCoordinatorStateStore::new();

        assert!(apply_coordinator_replication_batch(&mut standby, &batch).is_err());
        assert_eq!(standby.wal_entry_count().unwrap(), 0);
        assert_eq!(standby.recover_latest_state().unwrap(), None);
    }

    #[test]
    fn standby_rejects_empty_batch_without_binding_source() {
        let batch = CoordinatorReplicationBatch {
            source: coordinator_replication_test_source(43, 1, 1),
            checkpoint: None,
            wal_start_offset: 0,
            wal_entries: Vec::new(),
            next_wal_offset: 0,
        };
        let mut standby = InMemoryCoordinatorStateStore::new();

        assert!(apply_coordinator_replication_batch(&mut standby, &batch).is_err());
        assert_eq!(standby.replication_progress().unwrap(), None);
    }

    #[test]
    fn standby_rejects_gap_and_overlap_without_mutating_state_or_cursor() {
        let provider_id = [33u8; NulsHash::LENGTH];
        let source = coordinator_replication_test_source(33, 1, 1);
        let mut standby = InMemoryCoordinatorStateStore::new();
        let first = CoordinatorReplicationBatch {
            source,
            checkpoint: None,
            wal_start_offset: 0,
            wal_entries: vec![CoordinatorWalEntry::PendingRewardRecorded(PendingReward {
                provider_id,
                epoch: 13,
                amount: 10,
            })],
            next_wal_offset: 1,
        };
        apply_coordinator_replication_batch(&mut standby, &first).unwrap();
        let expected_state = standby.recover_latest_state().unwrap();
        let expected_progress = standby.replication_progress().unwrap();
        let expected_wal_count = standby.wal_entry_count().unwrap();

        let gap = CoordinatorReplicationBatch {
            source,
            checkpoint: None,
            wal_start_offset: 2,
            wal_entries: vec![CoordinatorWalEntry::PendingRewardRecorded(PendingReward {
                provider_id,
                epoch: 13,
                amount: 20,
            })],
            next_wal_offset: 3,
        };
        assert!(apply_coordinator_replication_batch(&mut standby, &gap).is_err());

        let overlap = CoordinatorReplicationBatch {
            source,
            checkpoint: None,
            wal_start_offset: 0,
            wal_entries: vec![CoordinatorWalEntry::PendingRewardRecorded(PendingReward {
                provider_id,
                epoch: 13,
                amount: 30,
            })],
            next_wal_offset: 1,
        };
        assert!(apply_coordinator_replication_batch(&mut standby, &overlap).is_err());

        assert_eq!(standby.wal_entry_count().unwrap(), expected_wal_count);
        assert_eq!(standby.replication_progress().unwrap(), expected_progress);
        assert_eq!(standby.recover_latest_state().unwrap(), expected_state);
    }

    #[test]
    fn replication_bound_standby_rejects_ordinary_local_writes() {
        let source = coordinator_replication_test_source(40, 1, 1);
        let mut standby = InMemoryCoordinatorStateStore::new();
        apply_coordinator_replication_batch(
            &mut standby,
            &CoordinatorReplicationBatch {
                source,
                checkpoint: None,
                wal_start_offset: 0,
                wal_entries: vec![CoordinatorWalEntry::PendingRewardRecorded(PendingReward {
                    provider_id: [40u8; NulsHash::LENGTH],
                    epoch: 19,
                    amount: 10,
                })],
                next_wal_offset: 1,
            },
        )
        .unwrap();
        let expected = standby.recover_latest_state().unwrap();

        assert!(standby
            .append_wal(CoordinatorWalEntry::PendingRewardRecorded(PendingReward {
                provider_id: [40u8; NulsHash::LENGTH],
                epoch: 19,
                amount: 90,
            }))
            .is_err());
        assert!(standby
            .save_checkpoint(&CoordinatorPersistentState::empty(1_000))
            .is_err());
        assert_eq!(standby.recover_latest_state().unwrap(), expected);
    }

    #[test]
    fn nonempty_unbound_standby_requires_checkpoint_jump_before_source_binding() {
        let mut standby = InMemoryCoordinatorStateStore::new();
        standby
            .append_wal(CoordinatorWalEntry::PendingRewardRecorded(PendingReward {
                provider_id: [41u8; NulsHash::LENGTH],
                epoch: 20,
                amount: 10,
            }))
            .unwrap();
        let expected = standby.recover_latest_state().unwrap();
        let batch = CoordinatorReplicationBatch {
            source: coordinator_replication_test_source(41, 1, 1),
            checkpoint: None,
            wal_start_offset: 0,
            wal_entries: vec![CoordinatorWalEntry::PendingRewardRecorded(PendingReward {
                provider_id: [41u8; NulsHash::LENGTH],
                epoch: 20,
                amount: 20,
            })],
            next_wal_offset: 1,
        };

        assert!(apply_coordinator_replication_batch(&mut standby, &batch).is_err());
        assert_eq!(standby.replication_progress().unwrap(), None);
        assert_eq!(standby.recover_latest_state().unwrap(), expected);
    }

    #[test]
    fn replication_commit_failure_leaves_wal_checkpoint_and_cursor_unmodified() {
        let checkpoint = CoordinatorPersistentState::empty(600);
        let batch = CoordinatorReplicationBatch {
            source: coordinator_replication_test_source(42, 1, 1),
            checkpoint: Some(checkpoint),
            wal_start_offset: 6,
            wal_entries: vec![CoordinatorWalEntry::PendingRewardRecorded(PendingReward {
                provider_id: [42u8; NulsHash::LENGTH],
                epoch: 21,
                amount: 10,
            })],
            next_wal_offset: 7,
        };
        let mut standby = FailingCoordinatorStateStore {
            fail_writes: true,
            ..FailingCoordinatorStateStore::default()
        };

        assert!(apply_coordinator_replication_batch(&mut standby, &batch).is_err());
        assert_eq!(standby.wal_entry_count().unwrap(), 0);
        assert_eq!(standby.load_latest_checkpoint().unwrap(), None);
        assert_eq!(standby.replication_progress().unwrap(), None);
        assert_eq!(standby.recover_latest_state().unwrap(), None);
    }

    #[test]
    fn standby_rejects_source_identity_or_epoch_mismatch_without_mutation() {
        let provider_id = [34u8; NulsHash::LENGTH];
        let source = coordinator_replication_test_source(34, 1, 1);
        let mut standby = InMemoryCoordinatorStateStore::new();
        apply_coordinator_replication_batch(
            &mut standby,
            &CoordinatorReplicationBatch {
                source,
                checkpoint: None,
                wal_start_offset: 0,
                wal_entries: vec![CoordinatorWalEntry::PendingRewardRecorded(PendingReward {
                    provider_id,
                    epoch: 14,
                    amount: 10,
                })],
                next_wal_offset: 1,
            },
        )
        .unwrap();
        let expected_state = standby.recover_latest_state().unwrap();
        let expected_progress = standby.replication_progress().unwrap();

        for mismatched_source in [
            coordinator_replication_test_source(34, 2, 1),
            coordinator_replication_test_source(34, 1, 2),
        ] {
            let result = apply_coordinator_replication_batch(
                &mut standby,
                &CoordinatorReplicationBatch {
                    source: mismatched_source,
                    checkpoint: None,
                    wal_start_offset: 1,
                    wal_entries: vec![CoordinatorWalEntry::PendingRewardRecorded(PendingReward {
                        provider_id,
                        epoch: 14,
                        amount: 20,
                    })],
                    next_wal_offset: 2,
                },
            );
            assert!(result.is_err());
        }

        assert_eq!(standby.replication_progress().unwrap(), expected_progress);
        assert_eq!(standby.recover_latest_state().unwrap(), expected_state);
    }

    #[test]
    fn checkpoint_catchup_persists_primary_cursor_and_accepts_incremental_batch() {
        let provider_id = [35u8; NulsHash::LENGTH];
        let source = coordinator_replication_test_source(35, 1, 1);
        let mut primary = InMemoryCoordinatorStateStore::new();
        for amount in 1..=5 {
            primary
                .append_wal(CoordinatorWalEntry::PendingRewardRecorded(PendingReward {
                    provider_id,
                    epoch: 15,
                    amount,
                }))
                .unwrap();
        }
        let mut checkpoint = primary.recover_latest_state().unwrap().unwrap();
        checkpoint.last_checkpoint_height = 500;
        primary.save_checkpoint(&checkpoint).unwrap();
        primary
            .append_wal(CoordinatorWalEntry::PendingRewardRecorded(PendingReward {
                provider_id,
                epoch: 15,
                amount: 6,
            }))
            .unwrap();

        let mut standby = InMemoryCoordinatorStateStore::new();
        let catchup = build_coordinator_replication_batch(
            &primary,
            source,
            CoordinatorReplicationCursor::default(),
            DEFAULT_WAL_REPLICATION_BATCH_ENTRIES,
        )
        .unwrap();
        assert_eq!(catchup.wal_start_offset, 6);
        let cursor = apply_coordinator_replication_batch(&mut standby, &catchup).unwrap();
        assert_eq!(cursor.next_wal_offset, 7);
        assert_eq!(standby.wal_entry_count().unwrap(), 2);
        assert_eq!(
            standby
                .replication_progress()
                .unwrap()
                .unwrap()
                .next_source_wal_offset(),
            7
        );

        primary
            .append_wal(CoordinatorWalEntry::PendingRewardRecorded(PendingReward {
                provider_id,
                epoch: 15,
                amount: 7,
            }))
            .unwrap();
        let incremental = build_coordinator_replication_batch(&primary, source, cursor, 1).unwrap();
        assert_eq!(incremental.wal_start_offset, 7);
        let cursor = apply_coordinator_replication_batch(&mut standby, &incremental).unwrap();

        assert_eq!(cursor.next_wal_offset, 8);
        assert_eq!(standby.wal_entry_count().unwrap(), 3);
        assert_eq!(
            standby.recover_latest_state().unwrap(),
            primary.recover_latest_state().unwrap()
        );
    }

    #[test]
    fn standby_rejects_checkpoint_height_regression_without_mutation() {
        let source = coordinator_replication_test_source(36, 1, 1);
        let mut standby = InMemoryCoordinatorStateStore::new();
        let mut checkpoint = CoordinatorPersistentState::empty(500);
        checkpoint.pending_rewards.push(PendingReward {
            provider_id: [36u8; NulsHash::LENGTH],
            epoch: 16,
            amount: 10,
        });
        apply_coordinator_replication_batch(
            &mut standby,
            &CoordinatorReplicationBatch {
                source,
                checkpoint: Some(checkpoint),
                wal_start_offset: 5,
                wal_entries: Vec::new(),
                next_wal_offset: 5,
            },
        )
        .unwrap();
        let expected_state = standby.recover_latest_state().unwrap();
        let expected_progress = standby.replication_progress().unwrap();

        let regressing = CoordinatorReplicationBatch {
            source,
            checkpoint: Some(CoordinatorPersistentState::empty(499)),
            wal_start_offset: 6,
            wal_entries: Vec::new(),
            next_wal_offset: 6,
        };
        assert!(apply_coordinator_replication_batch(&mut standby, &regressing).is_err());
        assert_eq!(standby.replication_progress().unwrap(), expected_progress);
        assert_eq!(standby.recover_latest_state().unwrap(), expected_state);
    }

    #[test]
    fn redb_replication_progress_survives_reopen_and_rejects_replay() {
        let path = coordinator_store_test_path("replication-progress");
        let domain = coordinator_store_test_domain(37);
        let source = CoordinatorReplicationSource::new(domain, [1u8; NulsHash::LENGTH], 1).unwrap();
        let provider_id = [37u8; NulsHash::LENGTH];
        let batch = CoordinatorReplicationBatch {
            source,
            checkpoint: None,
            wal_start_offset: 0,
            wal_entries: vec![CoordinatorWalEntry::PendingRewardRecorded(PendingReward {
                provider_id,
                epoch: 17,
                amount: 10,
            })],
            next_wal_offset: 1,
        };

        {
            let mut standby = RedbCoordinatorStateStore::open(&path, domain).unwrap();
            apply_coordinator_replication_batch(&mut standby, &batch).unwrap();
            assert_eq!(
                standby.replication_availability(),
                CoordinatorReplicationAvailability::Experimental
            );
            assert!(standby.validate_replication_for_production().is_err());
        }

        let mut reopened = RedbCoordinatorStateStore::open(&path, domain).unwrap();
        let progress = reopened.replication_progress().unwrap().unwrap();
        assert_eq!(progress.version(), COORDINATOR_REPLICATION_PROGRESS_VERSION);
        assert_eq!(progress.source(), source);
        assert_eq!(progress.next_source_wal_offset(), 1);
        assert!(reopened.validate_for_production().is_err());
        assert!(apply_coordinator_replication_batch(&mut reopened, &batch).is_err());
        assert_eq!(
            reopened
                .recover_latest_state()
                .unwrap()
                .unwrap()
                .pending_rewards,
            vec![PendingReward {
                provider_id,
                epoch: 17,
                amount: 10,
            }]
        );
        drop(reopened);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn redb_standby_rejects_replication_source_domain_mismatch_without_writes() {
        let path = coordinator_store_test_path("replication-domain");
        let standby_domain = coordinator_store_test_domain(38);
        let foreign_source = coordinator_replication_test_source(39, 1, 1);
        let mut standby = RedbCoordinatorStateStore::open(&path, standby_domain).unwrap();
        let result = apply_coordinator_replication_batch(
            &mut standby,
            &CoordinatorReplicationBatch {
                source: foreign_source,
                checkpoint: None,
                wal_start_offset: 0,
                wal_entries: vec![CoordinatorWalEntry::PendingRewardRecorded(PendingReward {
                    provider_id: [38u8; NulsHash::LENGTH],
                    epoch: 18,
                    amount: 10,
                })],
                next_wal_offset: 1,
            },
        );

        assert!(result.is_err());
        assert_eq!(standby.wal_entry_count().unwrap(), 0);
        assert_eq!(standby.replication_progress().unwrap(), None);
        drop(standby);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn replication_sends_latest_checkpoint_when_standby_lags() {
        let provider_id = [22u8; NulsHash::LENGTH];
        let source = coordinator_replication_test_source(22, 1, 1);
        let mut primary = InMemoryCoordinatorStateStore::new();
        let mut checkpoint = CoordinatorPersistentState::empty(200);
        checkpoint.pending_rewards.push(PendingReward {
            provider_id,
            epoch: 9,
            amount: 100,
        });
        primary.save_checkpoint(&checkpoint).unwrap();
        primary
            .append_wal(CoordinatorWalEntry::PendingRewardRecorded(PendingReward {
                provider_id,
                epoch: 9,
                amount: 25,
            }))
            .unwrap();

        let mut standby = InMemoryCoordinatorStateStore::new();
        let batch = build_coordinator_replication_batch(
            &primary,
            source,
            CoordinatorReplicationCursor::default(),
            DEFAULT_WAL_REPLICATION_BATCH_ENTRIES,
        )
        .unwrap();

        assert_eq!(batch.checkpoint, Some(checkpoint));
        assert_eq!(
            batch.wal_start_offset,
            primary.latest_checkpoint_wal_offset().unwrap()
        );
        assert_eq!(batch.wal_entries.len(), 1);

        apply_coordinator_replication_batch(&mut standby, &batch).unwrap();

        assert_eq!(
            standby.recover_latest_state().unwrap(),
            primary.recover_latest_state().unwrap()
        );
    }

    #[test]
    fn replication_rejects_cursor_beyond_primary_wal() {
        let primary = InMemoryCoordinatorStateStore::new();
        let source = coordinator_replication_test_source(23, 1, 1);

        let result = build_coordinator_replication_batch(
            &primary,
            source,
            CoordinatorReplicationCursor { next_wal_offset: 1 },
            1,
        );

        assert!(matches!(result, Err(ComputePoolError::PersistenceError(_))));
    }

    #[test]
    fn failover_policy_waits_configured_delay_before_standby_switch() {
        let policy = CoordinatorFailoverPolicy::default();

        assert_eq!(
            policy.provider_failover_delay_secs,
            DEFAULT_PROVIDER_FAILOVER_DELAY_SECS
        );
        assert!(!policy.should_switch_to_standby(100, 109));
        assert!(policy.should_switch_to_standby(100, 110));
        assert!(!policy.should_switch_to_standby(110, 100));
    }

    #[test]
    fn distributed_inference_partitions_model_by_compute_and_vram() {
        let mut registry = ProviderRegistry::new();
        register(
            &mut registry,
            1,
            "edge://fast",
            gpu("fast", 32 * 1024, 0, 1_200),
        );
        register(
            &mut registry,
            2,
            "edge://mid",
            gpu("mid", 16 * 1024, 0, 600),
        );
        let mut engine = DistributedInferenceEngine::default();
        let security = ModelSecurityConfig::new(
            ModelDistributionPolicy::OpenSource,
            ModelLicenseType::FullyOpen,
            model_weight_hash(b"partitioned-model"),
        );

        let partition = engine
            .partition_model(
                &registry,
                [55u8; NulsHash::LENGTH],
                6,
                &[500, 500, 500, 500, 500, 500],
                &security,
                0,
            )
            .unwrap();

        assert_eq!(partition.total_layers, 6);
        assert_eq!(partition.total_size_mb, 3_000);
        assert_eq!(partition.shards.len(), 2);
        assert_eq!(partition.shards[0].layer_range.0, 0);
        assert_eq!(partition.shards.last().unwrap().layer_range.1, 6);
        assert_eq!(
            partition
                .shards
                .iter()
                .map(|shard| shard.estimated_memory_mb)
                .sum::<u32>(),
            3_000
        );
        assert!(engine.partition(&[55u8; NulsHash::LENGTH]).is_some());
    }

    #[test]
    fn distributed_inference_rejects_partition_when_vram_cannot_cover_layers() {
        let mut registry = ProviderRegistry::new();
        register(
            &mut registry,
            1,
            "edge://tiny",
            gpu("tiny", 8 * 1024, 7 * 1024, 300),
        );
        let mut engine = DistributedInferenceEngine::default();
        let security = ModelSecurityConfig::new(
            ModelDistributionPolicy::OpenSource,
            ModelLicenseType::FullyOpen,
            model_weight_hash(b"too-large"),
        );

        let result = engine.partition_model(
            &registry,
            [56u8; NulsHash::LENGTH],
            2,
            &[2_000, 2_000],
            &security,
            0,
        );

        assert!(matches!(
            result,
            Err(ComputePoolError::InsufficientVram { .. })
        ));
    }

    #[test]
    fn distributed_inference_plans_primary_and_speculative_replicas() {
        let mut registry = ProviderRegistry::new();
        let first = register(
            &mut registry,
            1,
            "edge://first",
            gpu("first", 32 * 1024, 0, 1_200),
        );
        let second = register(
            &mut registry,
            2,
            "edge://second",
            gpu("second", 32 * 1024, 0, 900),
        );
        let third = register(
            &mut registry,
            3,
            "edge://third",
            gpu("third", 32 * 1024, 0, 600),
        );
        registry
            .performance_score_mut(&first)
            .unwrap()
            .record_success(Some(40_000));

        let mut engine = DistributedInferenceEngine::default();
        let security = ModelSecurityConfig::new(
            ModelDistributionPolicy::OpenSource,
            ModelLicenseType::FullyOpen,
            model_weight_hash(b"planned-model"),
        );
        engine
            .partition_model(
                &registry,
                [57u8; NulsHash::LENGTH],
                3,
                &[256, 256, 256],
                &security,
                0,
            )
            .unwrap();

        let plans = engine
            .plan_request(
                &registry,
                [99u8; NulsHash::LENGTH],
                [57u8; NulsHash::LENGTH],
                1_000,
                0,
            )
            .unwrap();

        assert_eq!(
            plans.len(),
            engine
                .partition(&[57u8; NulsHash::LENGTH])
                .unwrap()
                .shards
                .len()
        );
        assert!(plans
            .iter()
            .all(|plan| plan.request_id == [99u8; NulsHash::LENGTH]));
        assert!(plans
            .iter()
            .any(|plan| plan.primary_provider_id == first && plan.timeout_ms == 80_000));
        assert!(plans.iter().all(|plan| {
            !plan
                .replica_provider_ids
                .contains(&plan.primary_provider_id)
                && plan.replica_provider_ids.len() <= 1
        }));
        assert!(plans.iter().any(|plan| {
            plan.replica_provider_ids.contains(&second)
                || plan.replica_provider_ids.contains(&third)
        }));
        let request = engine.active_request(&[99u8; NulsHash::LENGTH]).unwrap();
        assert_eq!(request.total_shards, plans.len() as u32);
    }

    #[test]
    fn distributed_inference_completes_shards_and_aggregates_hashes() {
        let mut registry = ProviderRegistry::new();
        register(
            &mut registry,
            1,
            "edge://first",
            gpu("first", 32 * 1024, 0, 1_200),
        );
        register(
            &mut registry,
            2,
            "edge://second",
            gpu("second", 32 * 1024, 0, 900),
        );
        let mut engine = DistributedInferenceEngine::default();
        let security = ModelSecurityConfig::new(
            ModelDistributionPolicy::OpenSource,
            ModelLicenseType::FullyOpen,
            model_weight_hash(b"aggregate-model"),
        );
        engine
            .partition_model(
                &registry,
                [58u8; NulsHash::LENGTH],
                2,
                &[256, 256],
                &security,
                0,
            )
            .unwrap();
        let plans = engine
            .plan_request(
                &registry,
                [100u8; NulsHash::LENGTH],
                [58u8; NulsHash::LENGTH],
                1_000,
                0,
            )
            .unwrap();

        let first_tensor = [1.0f32, 2.0, 3.0];
        let first_checkpoint = ActivationCheckpoint::from_tensor(plans[0].shard_id, &first_tensor);
        assert!(engine
            .complete_shard(
                &[100u8; NulsHash::LENGTH],
                plans[0].shard_id,
                &first_tensor,
                first_checkpoint,
                25
            )
            .unwrap()
            .is_none());

        let second_tensor = [4.0f32, 5.0, 6.0];
        let second_checkpoint =
            ActivationCheckpoint::from_tensor(plans[1].shard_id, &second_tensor);
        let aggregation = engine
            .complete_shard(
                &[100u8; NulsHash::LENGTH],
                plans[1].shard_id,
                &second_tensor,
                second_checkpoint,
                30,
            )
            .unwrap()
            .unwrap();

        assert_eq!(aggregation.request_id, [100u8; NulsHash::LENGTH]);
        assert_eq!(aggregation.model_id, [58u8; NulsHash::LENGTH]);
        assert_eq!(aggregation.completed_shards, 2);
        assert!(engine.active_request(&[100u8; NulsHash::LENGTH]).is_none());
    }

    #[test]
    fn distributed_inference_rejects_bad_activation_checkpoint() {
        let mut registry = ProviderRegistry::new();
        register(
            &mut registry,
            1,
            "edge://first",
            gpu("first", 32 * 1024, 0, 1_200),
        );
        let mut engine = DistributedInferenceEngine::default();
        let security = ModelSecurityConfig::new(
            ModelDistributionPolicy::OpenSource,
            ModelLicenseType::FullyOpen,
            model_weight_hash(b"bad-checkpoint-model"),
        );
        engine
            .partition_model(&registry, [59u8; NulsHash::LENGTH], 1, &[256], &security, 0)
            .unwrap();
        let plan = engine
            .plan_request(
                &registry,
                [101u8; NulsHash::LENGTH],
                [59u8; NulsHash::LENGTH],
                1_000,
                0,
            )
            .unwrap()
            .remove(0);

        let checkpoint = ActivationCheckpoint::from_tensor(plan.shard_id, &[1.0, 2.0, 3.0]);
        let result = engine.complete_shard(
            &[101u8; NulsHash::LENGTH],
            plan.shard_id,
            &[1.0, 2.0, 4.0],
            checkpoint,
            25,
        );

        assert!(matches!(
            result,
            Err(ComputePoolError::ActivationHashMismatch)
        ));
    }
}
