//! Concrete AIPOW consensus engine core.
//!
//! This crate implements deterministic AIPOW miner selection and lifecycle
//! state without GPU execution or network side effects. Compute challenge
//! verification and coinbase construction can build on these rules.

use std::collections::{HashMap, HashSet, VecDeque};

use nuls_ai_service::{AiServiceProvider, AiServiceProviderHandle, ProviderStatus};
use nuls_block::{Block, BlockHeader, BlockSigningContext};
use nuls_consensus::{
    calculate_block_reward_na, AipowConsensusConfig, AipowGenesisMinerConfig,
    AipowProposerSelection, AipowVrfMode, ConsensusBlockData, ConsensusConfig, ConsensusEngine,
    ConsensusEngineBox, ConsensusEngineRegistry, ConsensusError, ConsensusForkChoiceWeight,
    ConsensusSafetyMode, ConsensusState, ConsensusStatus, ConsensusType, PackerInfo, PackingInfo,
    PenaltyReason, RoundInfo, AIPOW_CONSENSUS_TX_TYPES, AIPOW_RESERVED_SERVICE_MULTIPLIER_PPM,
};
use nuls_core::serialize::{write_var_bytes, write_var_u64, NulsDecode, NulsEncode, NulsReader};
use nuls_core::{Address, AddressType, Amount, ChainId, CoreError, CryptoSuite, NulsHash};
use nuls_crypto::{CryptoRegistry, KeyPair, SignatureBundle};
use nuls_module::{Module, ModuleContext, ModuleError, ModuleId};
use nuls_transaction::{CoinData, CoinFrom, CoinTo, Transaction, TxType};
use thiserror::Error;

pub type AipowResult<T> = std::result::Result<T, AipowError>;

pub const DEFAULT_MINER_DEPOSIT_MAX: u128 = 500_000_000_000_000_000;
pub const MAX_GPU_MODEL_LEN: usize = 128;
pub const MAX_RPC_ENDPOINT_LEN: usize = 2_048;
pub const MAX_EPOCH_MINER_SCORES: usize = nuls_core::protocol::MAX_AIPOW_EPOCH_SCORE_ROWS;
pub const MAX_MINER_RECORDS: usize = u16::MAX as usize;
pub const MAX_PENDING_SLASH_EVENTS: usize = 1_024;
pub const DEFAULT_COMPUTE_PROOF_CHECKPOINTS: u16 = 4;
pub const MIN_COMPUTE_PROOF_CHECKPOINTS: usize = 2;
pub const MAX_COMPUTE_PROOF_CHECKPOINTS: usize = 64;
/// RFC 9381 `ECVRF-EDWARDS25519-SHA512-ELL2` pi_string length.
pub const RFC9381_ED25519_ELL2_PROOF_LEN: usize = 80;
/// RFC 9381 `ECVRF_proof_to_hash` output length for SHA-512.
pub const RFC9381_ED25519_ELL2_OUTPUT_LEN: usize = 64;
const AIPOW_EVIDENCE_MAGIC: [u8; 4] = *b"AEV1";
const AIPOW_EVIDENCE_KIND_FRAUDULENT_COMPUTE_PROOF: u8 = 1;
const AIPOW_EVIDENCE_KIND_VRF_ABSENCE: u8 = 2;

/// Immutable identity for a consensus primitive that has passed production
/// admission. The fields are intentionally private: production approval is a
/// source-level allow-list decision, not a value supplied by node config.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProductionApprovalIdentity {
    implementation_id: &'static str,
    specification_sha256: [u8; 32],
    audit_report_sha256: [u8; 32],
    source_revision: &'static str,
}

impl ProductionApprovalIdentity {
    pub const fn implementation_id(&self) -> &'static str {
        self.implementation_id
    }

    pub const fn specification_sha256(&self) -> &[u8; 32] {
        &self.specification_sha256
    }

    pub const fn audit_report_sha256(&self) -> &[u8; 32] {
        &self.audit_report_sha256
    }

    pub const fn source_revision(&self) -> &'static str {
        self.source_revision
    }
}

/// Production admission state for a consensus-critical implementation.
///
/// `Approved` can only be introduced by changing this crate and must bind the
/// exact implementation, specification, audit report, and source revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsensusPrimitiveAvailability {
    Unavailable,
    Experimental {
        implementation_id: &'static str,
    },
    Approved {
        identity: ProductionApprovalIdentity,
    },
}

impl ConsensusPrimitiveAvailability {
    pub const fn is_production_approved(self) -> bool {
        matches!(self, Self::Approved { .. })
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AipowError {
    #[error("AIPOW engine requires consensus_type=aipow, got {0}")]
    InvalidConsensusType(ConsensusType),
    #[error("invalid miner deposit {actual}, expected {min}..={max}")]
    InvalidDeposit { actual: u128, min: u128, max: u128 },
    #[error("miner is already registered")]
    MinerAlreadyRegistered,
    #[error("packing address is already used by another miner")]
    PackingAddressInUse,
    #[error("VRF public key is already registered by another miner")]
    VrfPublicKeyInUse,
    #[error("miner was not found")]
    MinerNotFound,
    #[error("invalid miner status transition from {from:?} to {to:?}")]
    InvalidStatusTransition { from: MinerStatus, to: MinerStatus },
    #[error("no active AIPOW miners")]
    NoActiveMiners,
    #[error("local packing address is not an active AIPOW packer")]
    NotLocalPacker,
    #[error("network genesis blocks are not accepted by AIPOW")]
    NetworkGenesisBlockNotAllowed,
    #[error("block proposer verification failed: {0}")]
    BlockProposerVerification(String),
    #[error("AIPOW transaction type mismatch: expected {expected:?}, got {actual:?}")]
    TransactionTypeMismatch { expected: TxType, actual: TxType },
    #[error("invalid AIPOW transaction payload: {0}")]
    InvalidTransactionPayload(String),
    #[error("AIPOW transaction signer does not match payload miner")]
    TransactionSignerMismatch,
    #[error("invalid compute proof score: {0}")]
    InvalidComputeScore(u64),
    #[error("compute proof result hash does not match canonical deep proof verification")]
    ComputeProofResultMismatch,
    #[error("compute proof is missing VRF selection attestation")]
    MissingVrfSelectionAttestation,
    #[error("compute proof is missing an RFC 9381 VRF selection proof")]
    MissingRfc9381VrfSelectionProof,
    #[error("compute proof is missing a challenge-bound AIPOW work proof")]
    MissingAipowWorkProof,
    #[error("compute proof VRF selection attestation does not match the active validator set")]
    VrfSelectionValidatorMismatch,
    #[error("compute proof VRF selection attestation signature failed")]
    VrfSelectionSignatureInvalid,
    #[error("RFC 9381 Ed25519-ELL2 VRF verification is not linked into this build")]
    Rfc9381VrfVerifierUnavailable,
    #[error("RFC 9381 Ed25519-ELL2 VRF proof verification failed")]
    Rfc9381VrfProofInvalid,
    #[error("{primitive} is not production approved: {availability:?}")]
    ProductionPrimitiveNotApproved {
        primitive: &'static str,
        availability: ConsensusPrimitiveAvailability,
    },
    #[error("AIPOW work proof hash does not match the canonical work input")]
    AipowWorkProofHashMismatch,
    #[error("AIPOW work proof does not meet the configured difficulty target")]
    AipowWorkProofTargetNotMet,
    #[error("compute proof is already applied")]
    DuplicateComputeProof,
    #[error("compute proof was not found")]
    ComputeProofNotFound,
    #[error("consensus error: {0}")]
    Consensus(#[from] ConsensusError),
}

impl From<AipowError> for ConsensusError {
    fn from(error: AipowError) -> Self {
        match error {
            AipowError::Consensus(err) => err,
            other => ConsensusError::InvalidConfig(other.to_string()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MinerStatus {
    Registering,
    Active,
    Suspended,
    Stopped,
}

impl MinerStatus {
    pub const fn can_transition_to(self, target: Self) -> bool {
        matches!(
            (self, target),
            (Self::Registering, Self::Active)
                | (Self::Registering, Self::Stopped)
                | (Self::Active, Self::Suspended)
                | (Self::Active, Self::Stopped)
                | (Self::Suspended, Self::Active)
                | (Self::Suspended, Self::Stopped)
        ) || matches!((self, target), (from, to) if from as u8 == to as u8)
    }
}

impl NulsEncode for MinerStatus {
    fn encode(&self, out: &mut Vec<u8>) {
        (*self as u8).encode(out);
    }
}

impl NulsDecode for MinerStatus {
    fn decode(reader: &mut NulsReader<'_>) -> nuls_core::Result<Self> {
        match u8::decode(reader)? {
            0 => Ok(Self::Registering),
            1 => Ok(Self::Active),
            2 => Ok(Self::Suspended),
            3 => Ok(Self::Stopped),
            other => Err(CoreError::InvalidUtf8(format!(
                "unknown AIPOW miner status code {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum GpuTier {
    Entry,
    Mid,
    High,
    Ultra,
}

impl GpuTier {
    pub const fn from_fp16_tflops_x100(tflops_x100: u64) -> Self {
        match tflops_x100 {
            0..=4_999 => Self::Entry,
            5_000..=14_999 => Self::Mid,
            15_000..=39_999 => Self::High,
            _ => Self::Ultra,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GpuDeclaration {
    pub gpu_model: String,
    pub gpu_count: u8,
    pub vram_gb: u16,
    pub declared_tflops_fp16_x100: u64,
    pub declared_tflops_fp32_x100: u64,
    pub gpu_tier: GpuTier,
}

impl GpuDeclaration {
    pub fn new(
        gpu_model: impl Into<String>,
        gpu_count: u8,
        vram_gb: u16,
        declared_tflops_fp16_x100: u64,
        declared_tflops_fp32_x100: u64,
    ) -> Self {
        Self {
            gpu_model: gpu_model.into(),
            gpu_count,
            vram_gb,
            declared_tflops_fp16_x100,
            declared_tflops_fp32_x100,
            gpu_tier: GpuTier::from_fp16_tflops_x100(declared_tflops_fp16_x100),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiMiner {
    pub miner_address: Address,
    pub packing_address: Address,
    pub reward_address: Address,
    pub deposit: u128,
    pub tx_hash: NulsHash,
    pub register_height: u64,
    pub stop_height: Option<u64>,
    pub status: MinerStatus,
    pub declared_gpu: GpuDeclaration,
    pub rpc_endpoint: String,
    /// Dedicated public VRF identity. This is only required when the chain
    /// selects `rfc9381-ed25519-ell2`; it never stores signing material.
    pub vrf_public_key: Option<[u8; 32]>,
    pub compute_score: u64,
}

impl AiMiner {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        miner_address: Address,
        packing_address: Address,
        reward_address: Address,
        deposit: u128,
        tx_hash: NulsHash,
        register_height: u64,
        declared_gpu: GpuDeclaration,
        rpc_endpoint: impl Into<String>,
    ) -> Self {
        Self {
            miner_address,
            packing_address,
            reward_address,
            deposit,
            tx_hash,
            register_height,
            stop_height: None,
            status: MinerStatus::Registering,
            declared_gpu,
            rpc_endpoint: rpc_endpoint.into(),
            vrf_public_key: None,
            compute_score: 0,
        }
    }

    pub fn effective_weight(&self) -> u128 {
        if self.status != MinerStatus::Active || self.compute_score == 0 {
            return 0;
        }
        isqrt(self.compute_score as u128)
    }
}

#[derive(Debug, Clone)]
pub struct MinerManager {
    miners: HashMap<Address, AiMiner>,
    packing_to_miner: HashMap<Address, Address>,
    vrf_key_to_miner: HashMap<[u8; 32], Address>,
    miner_deposit_min: u128,
    miner_deposit_max: u128,
}

impl MinerManager {
    pub fn new(config: &AipowConsensusConfig) -> Self {
        Self {
            miners: HashMap::new(),
            packing_to_miner: HashMap::new(),
            vrf_key_to_miner: HashMap::new(),
            miner_deposit_min: config.miner_deposit_min,
            miner_deposit_max: DEFAULT_MINER_DEPOSIT_MAX,
        }
    }

    pub fn register_miner(&mut self, miner: AiMiner) -> AipowResult<()> {
        if self.miners.len() >= MAX_MINER_RECORDS
            || (miner.compute_score > 0
                && self
                    .miners
                    .values()
                    .filter(|entry| entry.compute_score > 0)
                    .count()
                    >= MAX_EPOCH_MINER_SCORES)
        {
            return Err(AipowError::InvalidTransactionPayload(
                "AIPOW miner/epoch capacity reached".to_owned(),
            ));
        }
        if miner.deposit < self.miner_deposit_min || miner.deposit > self.miner_deposit_max {
            return Err(AipowError::InvalidDeposit {
                actual: miner.deposit,
                min: self.miner_deposit_min,
                max: self.miner_deposit_max,
            });
        }
        if self.miners.contains_key(&miner.miner_address) {
            return Err(AipowError::MinerAlreadyRegistered);
        }
        if self.packing_to_miner.contains_key(&miner.packing_address) {
            return Err(AipowError::PackingAddressInUse);
        }
        if let Some(public_key) = miner.vrf_public_key {
            if self.vrf_key_to_miner.contains_key(&public_key) {
                return Err(AipowError::VrfPublicKeyInUse);
            }
            self.vrf_key_to_miner
                .insert(public_key, miner.miner_address);
        }

        self.packing_to_miner
            .insert(miner.packing_address, miner.miner_address);
        self.miners.insert(miner.miner_address, miner);
        Ok(())
    }

    pub fn stop_miner(&mut self, miner_address: &Address, stop_height: u64) -> AipowResult<u128> {
        let miner = self
            .miners
            .get_mut(miner_address)
            .ok_or(AipowError::MinerNotFound)?;
        if !miner.status.can_transition_to(MinerStatus::Stopped) {
            return Err(AipowError::InvalidStatusTransition {
                from: miner.status,
                to: MinerStatus::Stopped,
            });
        }
        miner.status = MinerStatus::Stopped;
        miner.stop_height = Some(stop_height);
        self.packing_to_miner.remove(&miner.packing_address);
        Ok(miner.deposit)
    }

    pub fn remove_registered_miner(&mut self, miner_address: &Address) -> AipowResult<AiMiner> {
        let miner = self
            .miners
            .remove(miner_address)
            .ok_or(AipowError::MinerNotFound)?;
        if self.packing_to_miner.get(&miner.packing_address) == Some(miner_address) {
            self.packing_to_miner.remove(&miner.packing_address);
        }
        if let Some(public_key) = miner.vrf_public_key {
            if self.vrf_key_to_miner.get(&public_key) == Some(miner_address) {
                self.vrf_key_to_miner.remove(&public_key);
            }
        }
        Ok(miner)
    }

    pub fn set_miner_status(
        &mut self,
        miner_address: &Address,
        status: MinerStatus,
    ) -> AipowResult<()> {
        let miner = self
            .miners
            .get_mut(miner_address)
            .ok_or(AipowError::MinerNotFound)?;
        if !miner.status.can_transition_to(status) {
            return Err(AipowError::InvalidStatusTransition {
                from: miner.status,
                to: status,
            });
        }
        miner.status = status;
        Ok(())
    }

    pub fn add_compute_score(&mut self, miner_address: &Address, score: u64) -> AipowResult<()> {
        let current = self
            .miners
            .get(miner_address)
            .ok_or(AipowError::MinerNotFound)?
            .compute_score;
        if score > 0
            && current == 0
            && self
                .miners
                .values()
                .filter(|miner| miner.compute_score > 0)
                .count()
                >= MAX_EPOCH_MINER_SCORES
        {
            return Err(AipowError::InvalidTransactionPayload(
                "epoch score capacity reached; retry after the next epoch".to_owned(),
            ));
        }
        let miner = self
            .miners
            .get_mut(miner_address)
            .ok_or(AipowError::MinerNotFound)?;
        miner.compute_score = miner.compute_score.checked_add(score).ok_or_else(|| {
            AipowError::InvalidTransactionPayload("compute score overflow".to_owned())
        })?;
        Ok(())
    }

    pub fn subtract_compute_score(
        &mut self,
        miner_address: &Address,
        score: u64,
    ) -> AipowResult<()> {
        let miner = self
            .miners
            .get_mut(miner_address)
            .ok_or(AipowError::MinerNotFound)?;
        miner.compute_score = miner.compute_score.checked_sub(score).ok_or_else(|| {
            AipowError::InvalidTransactionPayload("compute score rollback underflow".to_owned())
        })?;
        Ok(())
    }

    pub fn reset_compute_scores(&mut self) {
        for miner in self.miners.values_mut() {
            miner.compute_score = 0;
        }
    }

    pub fn restore_compute_scores(&mut self, scores: &[EpochMinerScore]) -> AipowResult<()> {
        if scores.len() > MAX_EPOCH_MINER_SCORES {
            return Err(AipowError::InvalidTransactionPayload(
                "epoch score snapshot exceeds capacity".to_owned(),
            ));
        }
        let mut seen = HashSet::new();
        for score in scores {
            if !seen.insert(score.miner_address) || !self.miners.contains_key(&score.miner_address)
            {
                return Err(AipowError::InvalidTransactionPayload(
                    "invalid epoch score identity".to_owned(),
                ));
            }
        }
        for miner in self.miners.values_mut() {
            miner.compute_score = 0;
        }
        for score in scores {
            let miner = self
                .miners
                .get_mut(&score.miner_address)
                .ok_or(AipowError::MinerNotFound)?;
            miner.compute_score = score.compute_score;
        }
        Ok(())
    }

    pub fn slash_deposit(
        &mut self,
        miner_address: &Address,
        ratio_percent: u8,
    ) -> AipowResult<u128> {
        if ratio_percent > 100 {
            return Err(AipowError::InvalidTransactionPayload(
                "slash ratio must be in 0..=100".to_owned(),
            ));
        }
        let miner = self
            .miners
            .get_mut(miner_address)
            .ok_or(AipowError::MinerNotFound)?;
        let slashed = ratio_amount(miner.deposit, ratio_percent);
        miner.deposit -= slashed;
        if ratio_percent >= 100 {
            miner.status = MinerStatus::Stopped;
            miner.stop_height.get_or_insert(miner.register_height);
            self.packing_to_miner.remove(&miner.packing_address);
        }
        Ok(slashed)
    }

    pub fn restore_slashed_deposit(
        &mut self,
        miner_address: &Address,
        previous_deposit: u128,
        previous_status: MinerStatus,
    ) -> AipowResult<()> {
        let miner = self
            .miners
            .get_mut(miner_address)
            .ok_or(AipowError::MinerNotFound)?;
        miner.deposit = previous_deposit;
        miner.status = previous_status;
        if previous_status == MinerStatus::Stopped {
            self.packing_to_miner.remove(&miner.packing_address);
        } else {
            miner.stop_height = None;
            self.packing_to_miner
                .insert(miner.packing_address, miner.miner_address);
        }
        Ok(())
    }

    pub fn get_miner(&self, miner_address: &Address) -> Option<&AiMiner> {
        self.miners.get(miner_address)
    }

    pub fn get_miner_by_packing_addr(&self, packing_address: &Address) -> Option<&AiMiner> {
        self.packing_to_miner
            .get(packing_address)
            .and_then(|miner_address| self.miners.get(miner_address))
    }

    pub fn active_miner_count(&self) -> u16 {
        self.miners
            .values()
            .filter(|miner| miner.status == MinerStatus::Active)
            .count()
            .min(u16::MAX as usize) as u16
    }

    pub fn active_miners(&self) -> Vec<AiMiner> {
        let mut miners = self
            .miners
            .values()
            .filter(|miner| miner.status == MinerStatus::Active)
            .cloned()
            .collect::<Vec<_>>();
        miners.sort_by(|a, b| a.miner_address.as_bytes().cmp(b.miner_address.as_bytes()));
        miners
    }

    pub fn weighted_active_miners(&self) -> Vec<AiMiner> {
        let mut miners = self
            .active_miners()
            .into_iter()
            .filter(|miner| miner.effective_weight() > 0)
            .collect::<Vec<_>>();
        miners.sort_by(|a, b| {
            b.effective_weight()
                .cmp(&a.effective_weight())
                .then_with(|| a.miner_address.as_bytes().cmp(b.miner_address.as_bytes()))
        });
        miners
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterAiMinerData {
    pub miner_address: Address,
    pub packing_address: Address,
    pub reward_address: Address,
    pub deposit: u128,
    pub declared_gpu: GpuDeclaration,
    pub rpc_endpoint: String,
    /// Optional trailing field for backwards-compatible decoding of the
    /// original registration transaction wire format.
    pub vrf_public_key: Option<[u8; 32]>,
}

impl RegisterAiMinerData {
    pub fn validate(&self) -> AipowResult<()> {
        if self.declared_gpu.gpu_count == 0 {
            return Err(AipowError::InvalidTransactionPayload(
                "gpu_count must be greater than zero".to_owned(),
            ));
        }
        if self.declared_gpu.gpu_model.trim().is_empty() {
            return Err(AipowError::InvalidTransactionPayload(
                "gpu_model must not be empty".to_owned(),
            ));
        }
        if self.rpc_endpoint.trim().is_empty() {
            return Err(AipowError::InvalidTransactionPayload(
                "rpc_endpoint must not be empty".to_owned(),
            ));
        }
        Ok(())
    }

    fn validate_for_vrf_mode(&self, vrf_mode: AipowVrfMode) -> AipowResult<()> {
        self.validate()?;
        if !vrf_mode.requires_registered_public_key() {
            return Ok(());
        }
        let public_key = self.vrf_public_key.ok_or_else(|| {
            AipowError::InvalidTransactionPayload(
                "register miner requires vrf_public_key when vrf_mode=rfc9381-ed25519-ell2"
                    .to_owned(),
            )
        })?;
        if public_key == [0; 32] {
            return Err(AipowError::InvalidTransactionPayload(
                "register miner vrf_public_key must not be all zero".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn decode_tx_data(bytes: &[u8]) -> AipowResult<Self> {
        decode_exact(bytes, Self::decode)
    }

    fn to_miner(&self, tx_hash: NulsHash, register_height: u64) -> AiMiner {
        let mut miner = AiMiner::new(
            self.miner_address,
            self.packing_address,
            self.reward_address,
            self.deposit,
            tx_hash,
            register_height,
            self.declared_gpu.clone(),
            self.rpc_endpoint.clone(),
        );
        miner.vrf_public_key = self.vrf_public_key;
        miner
    }
}

impl NulsEncode for RegisterAiMinerData {
    fn encode(&self, out: &mut Vec<u8>) {
        self.miner_address.encode(out);
        self.packing_address.encode(out);
        self.reward_address.encode(out);
        self.deposit.encode(out);
        self.declared_gpu.encode(out);
        write_string(out, &self.rpc_endpoint);
        match self.vrf_public_key {
            Some(public_key) => {
                1u8.encode(out);
                out.extend_from_slice(&public_key);
            }
            None => 0u8.encode(out),
        }
    }
}

impl NulsDecode for RegisterAiMinerData {
    fn decode(reader: &mut NulsReader<'_>) -> nuls_core::Result<Self> {
        let miner_address = Address::decode(reader)?;
        let packing_address = Address::decode(reader)?;
        let reward_address = Address::decode(reader)?;
        let deposit = u128::decode(reader)?;
        let declared_gpu = GpuDeclaration::decode(reader)?;
        let rpc_endpoint = read_string(reader, MAX_RPC_ENDPOINT_LEN)?;
        let vrf_public_key = if reader.is_finished() {
            None
        } else {
            match u8::decode(reader)? {
                0 => None,
                1 => Some(reader.read_array::<32>()?),
                other => {
                    return Err(CoreError::InvalidUtf8(format!(
                        "unknown VRF public key presence flag {other}"
                    )));
                }
            }
        };
        Ok(Self {
            miner_address,
            packing_address,
            reward_address,
            deposit,
            declared_gpu,
            rpc_endpoint,
            vrf_public_key,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StopAiMinerData {
    pub miner_address: Address,
    pub deposit: u128,
}

impl StopAiMinerData {
    pub fn decode_tx_data(bytes: &[u8]) -> AipowResult<Self> {
        decode_exact(bytes, Self::decode)
    }
}

impl NulsEncode for StopAiMinerData {
    fn encode(&self, out: &mut Vec<u8>) {
        self.miner_address.encode(out);
        self.deposit.encode(out);
    }
}

impl NulsDecode for StopAiMinerData {
    fn decode(reader: &mut NulsReader<'_>) -> nuls_core::Result<Self> {
        Ok(Self {
            miner_address: Address::decode(reader)?,
            deposit: u128::decode(reader)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComputeProofCheckpoint {
    pub index: u16,
    pub state_hash: NulsHash,
}

impl NulsEncode for ComputeProofCheckpoint {
    fn encode(&self, out: &mut Vec<u8>) {
        self.index.encode(out);
        self.state_hash.encode(out);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VrfSelectionAttestation {
    pub validator_address: Address,
    pub eligible_miners_root: NulsHash,
    pub selection_seed: NulsHash,
    pub selected_index: u16,
    pub signature: SignatureBundle,
}

impl VrfSelectionAttestation {
    pub fn new(
        validator_keypair: &KeyPair,
        proof: &SubmitComputeProofData,
        eligible_miners_root: NulsHash,
        selected_index: u16,
        selected_index_seed: NulsHash,
    ) -> Self {
        Self {
            validator_address: validator_keypair.address(proof.miner_address.chain_id()),
            eligible_miners_root,
            selection_seed: selected_index_seed,
            selected_index,
            signature: CryptoRegistry::new()
                .sign(validator_keypair, selected_index_seed.as_bytes())
                .expect("failed to sign AIPOW VRF selection seed"),
        }
    }

    pub fn validate(
        &self,
        proof: &SubmitComputeProofData,
        eligible_miners: &[AiMiner],
    ) -> AipowResult<()> {
        if eligible_miners.is_empty() {
            return Err(AipowError::NoActiveMiners);
        }
        let expected_root = vrf_eligible_miners_root(eligible_miners);
        if self.eligible_miners_root != expected_root {
            return Err(AipowError::VrfSelectionValidatorMismatch);
        }
        let expected_seed = canonical_vrf_selection_seed(proof, &expected_root);
        if self.selection_seed != expected_seed {
            return Err(AipowError::VrfSelectionValidatorMismatch);
        }
        let selected_index = vrf_selection_index(&expected_seed, eligible_miners.len()) as u16;
        if self.selected_index != selected_index {
            return Err(AipowError::VrfSelectionValidatorMismatch);
        }
        let selected_miner = &eligible_miners[usize::from(selected_index)];
        if self.validator_address != selected_miner.packing_address {
            return Err(AipowError::VrfSelectionValidatorMismatch);
        }

        let registry = CryptoRegistry::new();
        registry
            .verify(expected_seed.as_bytes(), &self.signature)
            .map_err(|_| AipowError::VrfSelectionSignatureInvalid)?;

        let derived_address = Address::from_public_key(
            self.validator_address.chain_id(),
            AddressType::External,
            self.signature.suite,
            self.signature.public_key.clone(),
        );
        if derived_address != self.validator_address {
            return Err(AipowError::VrfSelectionValidatorMismatch);
        }
        Ok(())
    }
}

impl NulsEncode for VrfSelectionAttestation {
    fn encode(&self, out: &mut Vec<u8>) {
        self.validator_address.encode(out);
        self.eligible_miners_root.encode(out);
        self.selection_seed.encode(out);
        self.selected_index.encode(out);
        self.signature.encode(out);
    }
}

impl NulsDecode for VrfSelectionAttestation {
    fn decode(reader: &mut NulsReader<'_>) -> nuls_core::Result<Self> {
        Ok(Self {
            validator_address: Address::decode(reader)?,
            eligible_miners_root: NulsHash::decode(reader)?,
            selection_seed: NulsHash::decode(reader)?,
            selected_index: u16::decode(reader)?,
            signature: SignatureBundle::decode(reader)
                .map_err(|err| CoreError::InvalidUtf8(err.to_string()))?,
        })
    }
}

/// The chain-carried, two-stage proof used by the RFC 9381 AIPOW path.
///
/// A deterministic beacon is selected from the active miner set using the
/// canonical alpha input. The beacon's registered ECVRF key proves alpha;
/// the resulting output picks an observer, whose normal packing key signs the
/// complete selection subject. The final object travels with
/// `SubmitComputeProof`, so existing `txinv/gettx` propagation distributes the
/// exact proof that consensus verifies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rfc9381VrfSelectionProof {
    pub beacon_miner_address: Address,
    pub eligible_miners_root: NulsHash,
    pub alpha: NulsHash,
    pub beacon_index: u16,
    pub vrf_proof: [u8; RFC9381_ED25519_ELL2_PROOF_LEN],
    pub vrf_output: [u8; RFC9381_ED25519_ELL2_OUTPUT_LEN],
    pub observer_index: u16,
    pub observer_address: Address,
    pub observer_signature: SignatureBundle,
}

impl Rfc9381VrfSelectionProof {
    pub fn observer_attestation_subject(&self, proof: &SubmitComputeProofData) -> NulsHash {
        rfc9381_observer_attestation_subject(proof, self)
    }

    pub fn validate(
        &self,
        proof: &SubmitComputeProofData,
        eligible_miners: &[AiMiner],
    ) -> AipowResult<()> {
        if eligible_miners.is_empty() {
            return Err(AipowError::NoActiveMiners);
        }
        let expected_root = rfc9381_eligible_miners_root(eligible_miners)?;
        if self.eligible_miners_root != expected_root {
            return Err(AipowError::VrfSelectionValidatorMismatch);
        }
        let expected_alpha = canonical_rfc9381_vrf_alpha(&proof.challenge_id, &expected_root);
        if self.alpha != expected_alpha {
            return Err(AipowError::VrfSelectionValidatorMismatch);
        }
        let expected_beacon_index =
            u16::try_from(vrf_selection_index(&expected_alpha, eligible_miners.len())).map_err(
                |_| {
                    AipowError::InvalidTransactionPayload(
                        "RFC 9381 eligible miner set exceeds u16 selection range".to_owned(),
                    )
                },
            )?;
        if self.beacon_index != expected_beacon_index {
            return Err(AipowError::VrfSelectionValidatorMismatch);
        }
        let beacon = &eligible_miners[usize::from(expected_beacon_index)];
        if self.beacon_miner_address != beacon.miner_address {
            return Err(AipowError::VrfSelectionValidatorMismatch);
        }
        let public_key = beacon.vrf_public_key.ok_or_else(|| {
            AipowError::InvalidTransactionPayload(
                "RFC 9381 beacon is missing a registered vrf_public_key".to_owned(),
            )
        })?;
        let verified_output =
            verify_rfc9381_ed25519_ell2(&public_key, &expected_alpha, &self.vrf_proof)?;
        if self.vrf_output != verified_output {
            return Err(AipowError::Rfc9381VrfProofInvalid);
        }
        let expected_observer_index = u16::try_from(rfc9381_output_selection_index(
            &verified_output,
            eligible_miners.len(),
        ))
        .map_err(|_| {
            AipowError::InvalidTransactionPayload(
                "RFC 9381 eligible miner set exceeds u16 selection range".to_owned(),
            )
        })?;
        if self.observer_index != expected_observer_index {
            return Err(AipowError::VrfSelectionValidatorMismatch);
        }
        let observer = &eligible_miners[usize::from(expected_observer_index)];
        if self.observer_address != observer.packing_address {
            return Err(AipowError::VrfSelectionValidatorMismatch);
        }

        let subject = self.observer_attestation_subject(proof);
        let registry = CryptoRegistry::new();
        registry
            .verify(subject.as_bytes(), &self.observer_signature)
            .map_err(|_| AipowError::VrfSelectionSignatureInvalid)?;
        let derived_address = Address::from_public_key(
            self.observer_address.chain_id(),
            AddressType::External,
            self.observer_signature.suite,
            self.observer_signature.public_key.clone(),
        );
        if derived_address != self.observer_address {
            return Err(AipowError::VrfSelectionValidatorMismatch);
        }
        Ok(())
    }
}

impl NulsEncode for Rfc9381VrfSelectionProof {
    fn encode(&self, out: &mut Vec<u8>) {
        self.beacon_miner_address.encode(out);
        self.eligible_miners_root.encode(out);
        self.alpha.encode(out);
        self.beacon_index.encode(out);
        out.extend_from_slice(&self.vrf_proof);
        out.extend_from_slice(&self.vrf_output);
        self.observer_index.encode(out);
        self.observer_address.encode(out);
        self.observer_signature.encode(out);
    }
}

impl NulsDecode for Rfc9381VrfSelectionProof {
    fn decode(reader: &mut NulsReader<'_>) -> nuls_core::Result<Self> {
        Ok(Self {
            beacon_miner_address: Address::decode(reader)?,
            eligible_miners_root: NulsHash::decode(reader)?,
            alpha: NulsHash::decode(reader)?,
            beacon_index: u16::decode(reader)?,
            vrf_proof: reader.read_array::<RFC9381_ED25519_ELL2_PROOF_LEN>()?,
            vrf_output: reader.read_array::<RFC9381_ED25519_ELL2_OUTPUT_LEN>()?,
            observer_index: u16::decode(reader)?,
            observer_address: Address::decode(reader)?,
            observer_signature: SignatureBundle::decode(reader)
                .map_err(|err| CoreError::InvalidUtf8(err.to_string()))?,
        })
    }
}

/// Returns the production admission state of the linked RFC 9381 verifier.
pub const fn rfc9381_verifier_availability() -> ConsensusPrimitiveAvailability {
    if cfg!(feature = "rfc9381-experimental") {
        ConsensusPrimitiveAvailability::Experimental {
            implementation_id: "vrf-rfc9381-0.0.7-ed25519-ell2",
        }
    } else {
        ConsensusPrimitiveAvailability::Unavailable
    }
}

/// Fails closed unless the linked RFC 9381 verifier is source-allow-listed
/// with immutable specification and audit identities.
pub fn ensure_rfc9381_verifier_production_approved() -> AipowResult<()> {
    let availability = rfc9381_verifier_availability();
    if availability.is_production_approved() {
        Ok(())
    } else {
        Err(AipowError::ProductionPrimitiveNotApproved {
            primitive: "rfc9381-ed25519-ell2-verifier",
            availability,
        })
    }
}

/// Compatibility helper for callers that only need to distinguish the
/// intentionally non-production feature build.
pub const fn rfc9381_verifier_is_experimental() -> bool {
    matches!(
        rfc9381_verifier_availability(),
        ConsensusPrimitiveAvailability::Experimental { .. }
    )
}

#[cfg(feature = "rfc9381-experimental")]
pub fn rfc9381_elligator2_prove(
    secret_seed: [u8; 32],
    alpha: &NulsHash,
) -> AipowResult<(
    [u8; 32],
    [u8; RFC9381_ED25519_ELL2_PROOF_LEN],
    [u8; RFC9381_ED25519_ELL2_OUTPUT_LEN],
)> {
    use vrf_rfc9381::ec::edwards25519::elligator2::{
        EdVrfEdwards25519Ell2, EdVrfEdwards25519Ell2SecretKey,
    };
    use vrf_rfc9381::{Prover, VRF};

    let prover = EdVrfEdwards25519Ell2SecretKey::from_slice(&secret_seed)
        .map_err(|_| AipowError::Rfc9381VrfProofInvalid)?;
    let suite = EdVrfEdwards25519Ell2;
    let proof = suite
        .prove(&prover, alpha.as_bytes())
        .map_err(|_| AipowError::Rfc9381VrfProofInvalid)?;
    let proof: [u8; RFC9381_ED25519_ELL2_PROOF_LEN] = proof
        .try_into()
        .map_err(|_| AipowError::Rfc9381VrfProofInvalid)?;
    let public_key: [u8; 32] = KeyPair::from_ed25519_seed(secret_seed)
        .public_key()
        .try_into()
        .map_err(|_| AipowError::Rfc9381VrfProofInvalid)?;
    let output = verify_rfc9381_ed25519_ell2(&public_key, alpha, &proof)?;
    Ok((public_key, proof, output))
}

#[cfg(feature = "rfc9381-experimental")]
fn verify_rfc9381_ed25519_ell2(
    public_key: &[u8; 32],
    alpha: &NulsHash,
    vrf_proof: &[u8; RFC9381_ED25519_ELL2_PROOF_LEN],
) -> AipowResult<[u8; RFC9381_ED25519_ELL2_OUTPUT_LEN]> {
    verify_rfc9381_ed25519_ell2_bytes(public_key, alpha.as_bytes(), vrf_proof)
}

#[cfg(feature = "rfc9381-experimental")]
fn verify_rfc9381_ed25519_ell2_bytes(
    public_key: &[u8; 32],
    alpha: &[u8],
    vrf_proof: &[u8; RFC9381_ED25519_ELL2_PROOF_LEN],
) -> AipowResult<[u8; RFC9381_ED25519_ELL2_OUTPUT_LEN]> {
    use vrf_rfc9381::ec::edwards25519::elligator2::{
        EdVrfEdwards25519Ell2, EdVrfEdwards25519Ell2PublicKey,
    };
    use vrf_rfc9381::{Verifier, VRF};

    let verifier = EdVrfEdwards25519Ell2PublicKey::from_slice(public_key)
        .map_err(|_| AipowError::Rfc9381VrfProofInvalid)?;
    let output = EdVrfEdwards25519Ell2
        .verify(&verifier, alpha, vrf_proof)
        .map_err(|_| AipowError::Rfc9381VrfProofInvalid)?;
    let mut bytes = [0u8; RFC9381_ED25519_ELL2_OUTPUT_LEN];
    bytes.copy_from_slice(output.as_slice());
    Ok(bytes)
}

#[cfg(not(feature = "rfc9381-experimental"))]
fn verify_rfc9381_ed25519_ell2(
    _public_key: &[u8; 32],
    _alpha: &NulsHash,
    _vrf_proof: &[u8; RFC9381_ED25519_ELL2_PROOF_LEN],
) -> AipowResult<[u8; RFC9381_ED25519_ELL2_OUTPUT_LEN]> {
    Err(AipowError::Rfc9381VrfVerifierUnavailable)
}

/// Objective, challenge-bound work hash algorithms accepted by AIPOW.
///
/// This identifies verifiable work, not a hardware manufacturer. A GPU may be
/// an efficient solver, but consensus never accepts an unverifiable local GPU
/// claim as proof of work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AipowWorkAlgorithm {
    Sha3_256V1 = 1,
}

/// The currently implemented work function is an objective hashcash
/// baseline, not an approved GPU-competitive algorithm. This state is an
/// explicit production gate: changing it requires a versioned algorithm,
/// public reproducible benchmark corpus, and an independent security audit.
pub const fn active_aipow_work_algorithm_availability() -> ConsensusPrimitiveAvailability {
    ConsensusPrimitiveAvailability::Experimental {
        implementation_id: "sha3-256-v1",
    }
}

/// Fails closed unless the active work algorithm is source-allow-listed with
/// immutable specification and audit identities.
pub fn ensure_active_aipow_work_algorithm_production_approved() -> AipowResult<()> {
    let availability = active_aipow_work_algorithm_availability();
    if availability.is_production_approved() {
        Ok(())
    } else {
        Err(AipowError::ProductionPrimitiveNotApproved {
            primitive: "aipow-work-algorithm",
            availability,
        })
    }
}

/// Compatibility helper for existing gates. New callers should inspect
/// [`active_aipow_work_algorithm_availability`] or call the fail-closed
/// `ensure_*` helper.
pub const fn active_aipow_work_algorithm_is_production_approved() -> bool {
    active_aipow_work_algorithm_availability().is_production_approved()
}

pub const fn active_aipow_work_algorithm_name() -> &'static str {
    "sha3-256-v1"
}

/// Production admission must also cover election bias and proposer failure,
/// independently of work/VRF cryptographic implementation approval.
pub fn ensure_aipow_election_and_liveness_production_approved() -> AipowResult<()> {
    Err(AipowError::ProductionPrimitiveNotApproved {
        primitive: "aipow-election-beacon-and-timeout-protocol",
        availability: ConsensusPrimitiveAvailability::Unavailable,
    })
}

impl NulsEncode for AipowWorkAlgorithm {
    fn encode(&self, out: &mut Vec<u8>) {
        (*self as u8).encode(out);
    }
}

impl NulsDecode for AipowWorkAlgorithm {
    fn decode(reader: &mut NulsReader<'_>) -> nuls_core::Result<Self> {
        match u8::decode(reader)? {
            1 => Ok(Self::Sha3_256V1),
            value => Err(CoreError::InvalidUtf8(format!(
                "unknown AIPOW work algorithm {value}"
            ))),
        }
    }
}

/// One unit of AIPOW work. The consensus configuration fixes the difficulty
/// and the score credited for an accepted proof; neither is miner-controlled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AipowWorkProof {
    pub algorithm: AipowWorkAlgorithm,
    pub nonce: u64,
    pub work_hash: NulsHash,
}

impl AipowWorkProof {
    pub fn for_nonce(proof: &SubmitComputeProofData, nonce: u64) -> Self {
        Self {
            algorithm: AipowWorkAlgorithm::Sha3_256V1,
            nonce,
            work_hash: canonical_aipow_work_hash(proof, nonce),
        }
    }

    pub fn mine(
        proof: &SubmitComputeProofData,
        difficulty_bits: u8,
        start_nonce: u64,
        max_attempts: u64,
    ) -> Option<Self> {
        for offset in 0..max_attempts {
            let nonce = start_nonce.checked_add(offset)?;
            let candidate = Self::for_nonce(proof, nonce);
            if meets_aipow_work_difficulty(&candidate.work_hash, difficulty_bits) {
                return Some(candidate);
            }
        }
        None
    }

    pub fn validate(&self, proof: &SubmitComputeProofData, difficulty_bits: u8) -> AipowResult<()> {
        if self.algorithm != AipowWorkAlgorithm::Sha3_256V1 {
            return Err(AipowError::InvalidTransactionPayload(
                "AIPOW work proof algorithm is not enabled".to_owned(),
            ));
        }
        if self.work_hash != canonical_aipow_work_hash(proof, self.nonce) {
            return Err(AipowError::AipowWorkProofHashMismatch);
        }
        if !meets_aipow_work_difficulty(&self.work_hash, difficulty_bits) {
            return Err(AipowError::AipowWorkProofTargetNotMet);
        }
        Ok(())
    }
}

impl NulsEncode for AipowWorkProof {
    fn encode(&self, out: &mut Vec<u8>) {
        self.algorithm.encode(out);
        self.nonce.encode(out);
        self.work_hash.encode(out);
    }
}

impl NulsDecode for AipowWorkProof {
    fn decode(reader: &mut NulsReader<'_>) -> nuls_core::Result<Self> {
        Ok(Self {
            algorithm: AipowWorkAlgorithm::decode(reader)?,
            nonce: u64::decode(reader)?,
            work_hash: NulsHash::decode(reader)?,
        })
    }
}

/// Maximum Ethash epoch accepted by the experimental candidate verifier. The
/// cap makes its cache allocation auditable and prevents a benchmark request
/// from silently allocating an unbounded amount of memory.
#[cfg(feature = "ethash-light-candidate")]
pub const MAX_ETHASH_LIGHT_CANDIDATE_EPOCH: u64 = 64;
#[cfg(feature = "ethash-light-candidate")]
pub const ETHASH_LIGHT_CANDIDATE_EPOCH_LENGTH: u64 = 30_000;

/// A deterministic result from the experimental Ethash light verifier. This
/// is deliberately not a `SubmitComputeProof` payload and cannot contribute
/// to AIPOW score, rewards, or fork choice.
#[cfg(feature = "ethash-light-candidate")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EthashLightCandidateProof {
    pub dag_epoch: u64,
    pub nonce: u64,
    pub mix_hash: NulsHash,
    pub work_hash: NulsHash,
}

/// Pure-Rust light verifier used only for public candidate measurements. A
/// future consensus activation must define a new wire algorithm and pass the
/// production-admission process before this can be used in a block.
#[cfg(feature = "ethash-light-candidate")]
pub struct EthashLightCandidateVerifier {
    dag_epoch: u64,
    dag: ethash::LightDAG<ethash::EthereumPatch>,
    cache_bytes: usize,
    full_dataset_bytes: usize,
}

/// Reproducible local verifier-cost observation. It makes no hardware or
/// mining-performance claim and must not be treated as a consensus input.
#[cfg(feature = "ethash-light-candidate")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EthashLightCandidateMeasurement {
    pub dag_epoch: u64,
    pub cache_bytes: usize,
    pub full_dataset_bytes: usize,
    pub initialization_micros: u128,
    pub verification_micros: u128,
}

#[cfg(feature = "ethash-light-candidate")]
impl EthashLightCandidateVerifier {
    pub fn new(dag_epoch: u64) -> AipowResult<Self> {
        use ethereum_types::U256;

        if dag_epoch > MAX_ETHASH_LIGHT_CANDIDATE_EPOCH {
            return Err(AipowError::InvalidTransactionPayload(format!(
                "Ethash light candidate epoch {dag_epoch} exceeds maximum {MAX_ETHASH_LIGHT_CANDIDATE_EPOCH}"
            )));
        }
        let epoch = usize::try_from(dag_epoch).map_err(|_| {
            AipowError::InvalidTransactionPayload(
                "Ethash light candidate epoch does not fit the platform".to_owned(),
            )
        })?;
        let block_number = dag_epoch
            .checked_mul(ETHASH_LIGHT_CANDIDATE_EPOCH_LENGTH)
            .ok_or_else(|| {
                AipowError::InvalidTransactionPayload(
                    "Ethash light candidate block number overflow".to_owned(),
                )
            })?;
        Ok(Self {
            dag_epoch,
            dag: ethash::LightDAG::<ethash::EthereumPatch>::new(U256::from(block_number)),
            cache_bytes: ethash::get_cache_size(epoch),
            full_dataset_bytes: ethash::get_full_size(epoch),
        })
    }

    pub const fn dag_epoch(&self) -> u64 {
        self.dag_epoch
    }

    pub const fn cache_bytes(&self) -> usize {
        self.cache_bytes
    }

    pub const fn full_dataset_bytes(&self) -> usize {
        self.full_dataset_bytes
    }

    pub fn evaluate(
        &self,
        proof: &SubmitComputeProofData,
        nonce: u64,
    ) -> EthashLightCandidateProof {
        use ethereum_types::{H256, H64};

        let header = canonical_ethash_light_candidate_header(proof, self.dag_epoch);
        let (mix_hash, work_hash) = self.dag.hashimoto(
            H256::from_slice(header.as_bytes()),
            H64::from(nonce.to_be_bytes()),
        );
        let mut mix_hash_bytes = [0u8; NulsHash::LENGTH];
        mix_hash_bytes.copy_from_slice(mix_hash.as_bytes());
        let mut work_hash_bytes = [0u8; NulsHash::LENGTH];
        work_hash_bytes.copy_from_slice(work_hash.as_bytes());
        EthashLightCandidateProof {
            dag_epoch: self.dag_epoch,
            nonce,
            mix_hash: NulsHash::from_bytes(mix_hash_bytes),
            work_hash: NulsHash::from_bytes(work_hash_bytes),
        }
    }

    pub fn validate(
        &self,
        proof: &SubmitComputeProofData,
        candidate: &EthashLightCandidateProof,
    ) -> AipowResult<()> {
        if candidate.dag_epoch != self.dag_epoch {
            return Err(AipowError::InvalidTransactionPayload(
                "Ethash light candidate proof epoch does not match verifier".to_owned(),
            ));
        }
        if *candidate != self.evaluate(proof, candidate.nonce) {
            return Err(AipowError::InvalidTransactionPayload(
                "Ethash light candidate proof does not match canonical verifier output".to_owned(),
            ));
        }
        Ok(())
    }
}

#[cfg(feature = "ethash-light-candidate")]
pub fn measure_ethash_light_candidate_verification(
    proof: &SubmitComputeProofData,
    dag_epoch: u64,
    nonce: u64,
) -> AipowResult<EthashLightCandidateMeasurement> {
    use std::time::Instant;

    let initialization_started = Instant::now();
    let verifier = EthashLightCandidateVerifier::new(dag_epoch)?;
    let initialization_micros = initialization_started.elapsed().as_micros();
    let candidate = verifier.evaluate(proof, nonce);
    let verification_started = Instant::now();
    verifier.validate(proof, &candidate)?;
    Ok(EthashLightCandidateMeasurement {
        dag_epoch,
        cache_bytes: verifier.cache_bytes(),
        full_dataset_bytes: verifier.full_dataset_bytes(),
        initialization_micros,
        verification_micros: verification_started.elapsed().as_micros(),
    })
}

#[cfg(feature = "ethash-light-candidate")]
pub fn canonical_ethash_light_candidate_header(
    proof: &SubmitComputeProofData,
    dag_epoch: u64,
) -> NulsHash {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"nuls-mars:aipow:ethash-light-candidate-v1");
    bytes.extend_from_slice(proof.challenge_id.as_bytes());
    bytes.extend_from_slice(proof.miner_address.as_bytes());
    bytes.extend_from_slice(proof.result_hash.as_bytes());
    proof.proof_timestamp.encode(&mut bytes);
    bytes.extend_from_slice(proof.gpu_claim_hash.as_bytes());
    dag_epoch.encode(&mut bytes);
    NulsHash::digest(bytes)
}

impl NulsDecode for ComputeProofCheckpoint {
    fn decode(reader: &mut NulsReader<'_>) -> nuls_core::Result<Self> {
        Ok(Self {
            index: u16::decode(reader)?,
            state_hash: NulsHash::decode(reader)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubmitComputeProofData {
    pub proof_id: NulsHash,
    pub challenge_id: NulsHash,
    pub miner_address: Address,
    pub compute_score: u64,
    pub result_hash: NulsHash,
    pub computation_time_ms: u32,
    pub proof_timestamp: u64,
    pub gpu_claim_hash: NulsHash,
    pub checkpoints: Vec<ComputeProofCheckpoint>,
    pub vrf_attestation: Option<VrfSelectionAttestation>,
    /// Versioned RFC 9381 proof carried by the compute-proof transaction.
    /// This is distinct from the legacy signed-seed attestation above.
    pub rfc9381_vrf_selection: Option<Rfc9381VrfSelectionProof>,
    /// Versioned challenge-bound work proof. Production derives score from
    /// configuration and requires this proof instead of accepting a claim.
    pub work_proof: Option<AipowWorkProof>,
}

impl SubmitComputeProofData {
    pub fn new(
        challenge_id: NulsHash,
        miner_address: Address,
        compute_score: u64,
        computation_time_ms: u32,
        proof_timestamp: u64,
        gpu_claim_hash: NulsHash,
    ) -> Self {
        let result_hash = canonical_compute_proof_result_hash(
            &challenge_id,
            &miner_address,
            compute_score,
            computation_time_ms,
            &gpu_claim_hash,
        );
        let checkpoints = canonical_compute_proof_checkpoints(
            &challenge_id,
            &miner_address,
            &result_hash,
            DEFAULT_COMPUTE_PROOF_CHECKPOINTS,
        );
        let checkpoints_root = compute_proof_checkpoint_root(&checkpoints);
        let proof_id = canonical_compute_proof_id(
            &challenge_id,
            &miner_address,
            &result_hash,
            proof_timestamp,
            &gpu_claim_hash,
            &checkpoints_root,
        );
        Self {
            proof_id,
            challenge_id,
            miner_address,
            compute_score,
            result_hash,
            computation_time_ms,
            proof_timestamp,
            gpu_claim_hash,
            checkpoints,
            vrf_attestation: None,
            rfc9381_vrf_selection: None,
            work_proof: None,
        }
    }

    pub fn with_vrf_attestation(mut self, attestation: VrfSelectionAttestation) -> Self {
        self.vrf_attestation = Some(attestation);
        self
    }

    pub fn with_rfc9381_vrf_selection(mut self, selection: Rfc9381VrfSelectionProof) -> Self {
        self.rfc9381_vrf_selection = Some(selection);
        self
    }

    pub fn with_work_proof(mut self, work_proof: AipowWorkProof) -> Self {
        self.work_proof = Some(work_proof);
        self
    }

    pub fn decode_tx_data(bytes: &[u8]) -> AipowResult<Self> {
        decode_exact(bytes, Self::decode)
    }
}

impl NulsEncode for SubmitComputeProofData {
    fn encode(&self, out: &mut Vec<u8>) {
        self.proof_id.encode(out);
        self.challenge_id.encode(out);
        self.miner_address.encode(out);
        self.compute_score.encode(out);
        self.result_hash.encode(out);
        self.computation_time_ms.encode(out);
        self.proof_timestamp.encode(out);
        self.gpu_claim_hash.encode(out);
        write_var_u64(out, self.checkpoints.len() as u64);
        for checkpoint in &self.checkpoints {
            checkpoint.encode(out);
        }
        match &self.vrf_attestation {
            Some(attestation) => {
                1u8.encode(out);
                attestation.encode(out);
            }
            None => {
                0u8.encode(out);
            }
        }
        match &self.rfc9381_vrf_selection {
            Some(selection) => {
                1u8.encode(out);
                selection.encode(out);
            }
            None => {
                0u8.encode(out);
            }
        }
        match &self.work_proof {
            Some(work_proof) => {
                1u8.encode(out);
                work_proof.encode(out);
            }
            None => {
                0u8.encode(out);
            }
        }
    }
}

impl NulsDecode for SubmitComputeProofData {
    fn decode(reader: &mut NulsReader<'_>) -> nuls_core::Result<Self> {
        let proof_id = NulsHash::decode(reader)?;
        let challenge_id = NulsHash::decode(reader)?;
        let miner_address = Address::decode(reader)?;
        let compute_score = u64::decode(reader)?;
        let result_hash = NulsHash::decode(reader)?;
        let computation_time_ms = u32::decode(reader)?;
        let proof_timestamp = u64::decode(reader)?;
        let gpu_claim_hash = NulsHash::decode(reader)?;
        let checkpoint_count = reader.read_var_u64()? as usize;
        if checkpoint_count > MAX_COMPUTE_PROOF_CHECKPOINTS {
            return Err(CoreError::LengthLimitExceeded {
                actual: checkpoint_count,
                max: MAX_COMPUTE_PROOF_CHECKPOINTS,
            });
        }
        let mut checkpoints = Vec::with_capacity(checkpoint_count);
        for _ in 0..checkpoint_count {
            checkpoints.push(ComputeProofCheckpoint::decode(reader)?);
        }
        let vrf_attestation = if reader.is_finished() {
            None
        } else {
            match u8::decode(reader)? {
                0 => None,
                1 => Some(VrfSelectionAttestation::decode(reader)?),
                other => {
                    return Err(CoreError::InvalidUtf8(format!(
                        "unknown VRF attestation presence flag {other}"
                    )));
                }
            }
        };
        let rfc9381_vrf_selection = if reader.is_finished() {
            None
        } else {
            match u8::decode(reader)? {
                0 => None,
                1 => Some(Rfc9381VrfSelectionProof::decode(reader)?),
                other => {
                    return Err(CoreError::InvalidUtf8(format!(
                        "unknown RFC 9381 VRF selection presence flag {other}"
                    )));
                }
            }
        };
        let work_proof = if reader.is_finished() {
            None
        } else {
            match u8::decode(reader)? {
                0 => None,
                1 => Some(AipowWorkProof::decode(reader)?),
                other => {
                    return Err(CoreError::InvalidUtf8(format!(
                        "unknown AIPOW work proof presence flag {other}"
                    )));
                }
            }
        };
        Ok(Self {
            proof_id,
            challenge_id,
            miner_address,
            compute_score,
            result_hash,
            computation_time_ms,
            proof_timestamp,
            gpu_claim_hash,
            checkpoints,
            vrf_attestation,
            rfc9381_vrf_selection,
            work_proof,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochMinerScore {
    pub miner_address: Address,
    pub compute_score: u64,
}

impl NulsEncode for EpochMinerScore {
    fn encode(&self, out: &mut Vec<u8>) {
        self.miner_address.encode(out);
        self.compute_score.encode(out);
    }
}

impl NulsDecode for EpochMinerScore {
    fn decode(reader: &mut NulsReader<'_>) -> nuls_core::Result<Self> {
        Ok(Self {
            miner_address: Address::decode(reader)?,
            compute_score: u64::decode(reader)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochTransitionData {
    pub epoch_index: u64,
    pub start_height: u64,
    pub active_miners: u16,
    pub total_compute_score: u64,
    pub miner_scores: Vec<EpochMinerScore>,
    /// Consensus difficulty that applied to the completed epoch.
    pub previous_work_difficulty_bits: u8,
    /// Consensus difficulty that will apply after this transition. This is
    /// explicit in the system transaction so replay and rollback never rely
    /// on node-local retarget state.
    pub next_work_difficulty_bits: u8,
}

impl EpochTransitionData {
    pub fn decode_tx_data(bytes: &[u8]) -> AipowResult<Self> {
        decode_exact(bytes, Self::decode)
    }
}

impl NulsEncode for EpochTransitionData {
    fn encode(&self, out: &mut Vec<u8>) {
        self.epoch_index.encode(out);
        self.start_height.encode(out);
        self.active_miners.encode(out);
        self.total_compute_score.encode(out);
        write_var_u64(out, self.miner_scores.len() as u64);
        for score in &self.miner_scores {
            score.encode(out);
        }
        self.previous_work_difficulty_bits.encode(out);
        self.next_work_difficulty_bits.encode(out);
    }
}

impl NulsDecode for EpochTransitionData {
    fn decode(reader: &mut NulsReader<'_>) -> nuls_core::Result<Self> {
        let epoch_index = u64::decode(reader)?;
        let start_height = u64::decode(reader)?;
        let active_miners = u16::decode(reader)?;
        let total_compute_score = u64::decode(reader)?;
        let score_count = reader.read_var_u64()? as usize;
        if score_count > MAX_EPOCH_MINER_SCORES {
            return Err(CoreError::LengthLimitExceeded {
                actual: score_count,
                max: MAX_EPOCH_MINER_SCORES,
            });
        }
        let mut miner_scores = Vec::with_capacity(score_count);
        for _ in 0..score_count {
            miner_scores.push(EpochMinerScore::decode(reader)?);
        }
        let previous_work_difficulty_bits = u8::decode(reader)?;
        let next_work_difficulty_bits = u8::decode(reader)?;
        Ok(Self {
            epoch_index,
            start_height,
            active_miners,
            total_compute_score,
            miner_scores,
            previous_work_difficulty_bits,
            next_work_difficulty_bits,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlashMinerData {
    pub miner_address: Address,
    pub previous_deposit: u128,
    pub previous_status: MinerStatus,
    pub reason_code: u8,
    pub slash_ratio_percent: u8,
    pub slashed_amount: u128,
    pub burned_amount: u128,
    pub governance_amount: u128,
    pub evidence_hash: NulsHash,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingSlashEvent {
    pub miner_address: Address,
    pub height: u64,
    pub reason_code: u8,
    pub slash_ratio_percent: u8,
    pub evidence_hash: NulsHash,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FraudulentComputeProofEvidence {
    pub slash_height: u64,
    pub evidence_hash: NulsHash,
    pub proof: SubmitComputeProofData,
}

impl FraudulentComputeProofEvidence {
    pub fn new(slash_height: u64, proof: SubmitComputeProofData) -> Self {
        let evidence_hash = fraudulent_compute_proof_evidence_hash(&proof);
        Self {
            slash_height,
            evidence_hash,
            proof,
        }
    }

    pub fn decode_evidence(bytes: &[u8]) -> AipowResult<Self> {
        decode_exact(bytes, Self::decode)
    }
}

impl NulsEncode for FraudulentComputeProofEvidence {
    fn encode(&self, out: &mut Vec<u8>) {
        self.slash_height.encode(out);
        self.evidence_hash.encode(out);
        self.proof.encode(out);
    }
}

impl NulsDecode for FraudulentComputeProofEvidence {
    fn decode(reader: &mut NulsReader<'_>) -> nuls_core::Result<Self> {
        Ok(Self {
            slash_height: u64::decode(reader)?,
            evidence_hash: NulsHash::decode(reader)?,
            proof: SubmitComputeProofData::decode(reader)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VrfAbsenceEvidence {
    pub slash_height: u64,
    pub evidence_hash: NulsHash,
    pub validator_address: Address,
    pub missed_count: u8,
}

impl VrfAbsenceEvidence {
    pub fn new(slash_height: u64, validator_address: Address, missed_count: u8) -> Self {
        let evidence_hash =
            vrf_absence_evidence_hash(&validator_address, slash_height, missed_count);
        Self {
            slash_height,
            evidence_hash,
            validator_address,
            missed_count,
        }
    }

    pub fn decode_evidence(bytes: &[u8]) -> AipowResult<Self> {
        decode_exact(bytes, Self::decode)
    }
}

impl NulsEncode for VrfAbsenceEvidence {
    fn encode(&self, out: &mut Vec<u8>) {
        self.slash_height.encode(out);
        self.evidence_hash.encode(out);
        self.validator_address.encode(out);
        self.missed_count.encode(out);
    }
}

impl NulsDecode for VrfAbsenceEvidence {
    fn decode(reader: &mut NulsReader<'_>) -> nuls_core::Result<Self> {
        Ok(Self {
            slash_height: u64::decode(reader)?,
            evidence_hash: NulsHash::decode(reader)?,
            validator_address: Address::decode(reader)?,
            missed_count: u8::decode(reader)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AipowEvidence {
    FraudulentComputeProof(Box<FraudulentComputeProofEvidence>),
    VrfAbsence(VrfAbsenceEvidence),
}

impl AipowEvidence {
    pub fn evidence_hash(&self) -> NulsHash {
        match self {
            Self::FraudulentComputeProof(evidence) => evidence.evidence_hash,
            Self::VrfAbsence(evidence) => evidence.evidence_hash,
        }
    }

    pub fn slash_height(&self) -> u64 {
        match self {
            Self::FraudulentComputeProof(evidence) => evidence.slash_height,
            Self::VrfAbsence(evidence) => evidence.slash_height,
        }
    }

    pub fn decode_evidence(bytes: &[u8]) -> AipowResult<Self> {
        if bytes.starts_with(&AIPOW_EVIDENCE_MAGIC) {
            decode_exact(bytes, Self::decode)
        } else {
            FraudulentComputeProofEvidence::decode_evidence(bytes)
                .map(|evidence| Self::FraudulentComputeProof(Box::new(evidence)))
        }
    }
}

impl From<FraudulentComputeProofEvidence> for AipowEvidence {
    fn from(evidence: FraudulentComputeProofEvidence) -> Self {
        Self::FraudulentComputeProof(Box::new(evidence))
    }
}

impl From<VrfAbsenceEvidence> for AipowEvidence {
    fn from(evidence: VrfAbsenceEvidence) -> Self {
        Self::VrfAbsence(evidence)
    }
}

impl NulsEncode for AipowEvidence {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&AIPOW_EVIDENCE_MAGIC);
        match self {
            Self::FraudulentComputeProof(evidence) => {
                AIPOW_EVIDENCE_KIND_FRAUDULENT_COMPUTE_PROOF.encode(out);
                evidence.encode(out);
            }
            Self::VrfAbsence(evidence) => {
                AIPOW_EVIDENCE_KIND_VRF_ABSENCE.encode(out);
                evidence.encode(out);
            }
        }
    }
}

impl NulsDecode for AipowEvidence {
    fn decode(reader: &mut NulsReader<'_>) -> nuls_core::Result<Self> {
        let magic: [u8; 4] = reader.read_array()?;
        if magic != AIPOW_EVIDENCE_MAGIC {
            return Err(CoreError::UnexpectedEof);
        }
        match u8::decode(reader)? {
            AIPOW_EVIDENCE_KIND_FRAUDULENT_COMPUTE_PROOF => Ok(Self::FraudulentComputeProof(
                Box::new(FraudulentComputeProofEvidence::decode(reader)?),
            )),
            AIPOW_EVIDENCE_KIND_VRF_ABSENCE => {
                Ok(Self::VrfAbsence(VrfAbsenceEvidence::decode(reader)?))
            }
            kind => Err(CoreError::LengthLimitExceeded {
                actual: kind as usize,
                max: AIPOW_EVIDENCE_KIND_VRF_ABSENCE as usize,
            }),
        }
    }
}

impl SlashMinerData {
    pub fn decode_tx_data(bytes: &[u8]) -> AipowResult<Self> {
        decode_exact(bytes, Self::decode)
    }
}

impl NulsEncode for SlashMinerData {
    fn encode(&self, out: &mut Vec<u8>) {
        self.miner_address.encode(out);
        self.previous_deposit.encode(out);
        self.previous_status.encode(out);
        self.reason_code.encode(out);
        self.slash_ratio_percent.encode(out);
        self.slashed_amount.encode(out);
        self.burned_amount.encode(out);
        self.governance_amount.encode(out);
        self.evidence_hash.encode(out);
    }
}

impl NulsDecode for SlashMinerData {
    fn decode(reader: &mut NulsReader<'_>) -> nuls_core::Result<Self> {
        Ok(Self {
            miner_address: Address::decode(reader)?,
            previous_deposit: u128::decode(reader)?,
            previous_status: MinerStatus::decode(reader)?,
            reason_code: u8::decode(reader)?,
            slash_ratio_percent: u8::decode(reader)?,
            slashed_amount: u128::decode(reader)?,
            burned_amount: u128::decode(reader)?,
            governance_amount: u128::decode(reader)?,
            evidence_hash: NulsHash::decode(reader)?,
        })
    }
}

impl NulsEncode for GpuDeclaration {
    fn encode(&self, out: &mut Vec<u8>) {
        write_string(out, &self.gpu_model);
        self.gpu_count.encode(out);
        self.vram_gb.encode(out);
        self.declared_tflops_fp16_x100.encode(out);
        self.declared_tflops_fp32_x100.encode(out);
    }
}

impl NulsDecode for GpuDeclaration {
    fn decode(reader: &mut NulsReader<'_>) -> nuls_core::Result<Self> {
        let gpu_model = read_string(reader, MAX_GPU_MODEL_LEN)?;
        let gpu_count = u8::decode(reader)?;
        let vram_gb = u16::decode(reader)?;
        let declared_tflops_fp16_x100 = u64::decode(reader)?;
        let declared_tflops_fp32_x100 = u64::decode(reader)?;
        Ok(Self::new(
            gpu_model,
            gpu_count,
            vram_gb,
            declared_tflops_fp16_x100,
            declared_tflops_fp32_x100,
        ))
    }
}

pub fn register_ai_miner_transaction(
    chain_id: ChainId,
    data: RegisterAiMinerData,
    nonce: u64,
    timestamp: u64,
) -> Transaction {
    Transaction {
        chain_id,
        tx_type: TxType::RegisterAiMiner,
        nonce,
        timestamp,
        remark: Vec::new(),
        tx_data: data.to_bytes(),
        coin_data: CoinData {
            from: vec![CoinFrom {
                address: data.miner_address,
                amount: data.deposit,
            }],
            to: vec![CoinTo {
                address: data.miner_address,
                amount: data.deposit,
            }],
        },
        access_list: None,
        sponsor_data: None,
        signatures: Vec::new(),
    }
}

pub fn stop_ai_miner_transaction(
    chain_id: ChainId,
    data: StopAiMinerData,
    nonce: u64,
    timestamp: u64,
) -> Transaction {
    Transaction {
        chain_id,
        tx_type: TxType::StopAiMiner,
        nonce,
        timestamp,
        remark: Vec::new(),
        tx_data: data.to_bytes(),
        coin_data: CoinData {
            from: vec![CoinFrom {
                address: data.miner_address,
                amount: data.deposit,
            }],
            to: vec![CoinTo {
                address: data.miner_address,
                amount: data.deposit,
            }],
        },
        access_list: None,
        sponsor_data: None,
        signatures: Vec::new(),
    }
}

pub fn submit_compute_proof_transaction(
    chain_id: ChainId,
    data: SubmitComputeProofData,
    nonce: u64,
    timestamp: u64,
) -> Transaction {
    aipow_control_transaction(
        chain_id,
        TxType::SubmitComputeProof,
        data.miner_address,
        data,
        nonce,
        timestamp,
    )
}

pub fn epoch_transition_transaction(
    chain_id: ChainId,
    data: EpochTransitionData,
    nonce: u64,
    timestamp: u64,
) -> Transaction {
    Transaction {
        chain_id,
        tx_type: TxType::EpochTransition,
        nonce,
        timestamp,
        remark: Vec::new(),
        tx_data: data.to_bytes(),
        coin_data: CoinData {
            from: Vec::new(),
            to: Vec::new(),
        },
        access_list: None,
        sponsor_data: None,
        signatures: Vec::new(),
    }
}

pub fn slash_miner_transaction(
    chain_id: ChainId,
    data: SlashMinerData,
    nonce: u64,
    timestamp: u64,
    governance_address: Address,
) -> Transaction {
    let mut outputs = Vec::new();
    push_positive_output(&mut outputs, governance_address, data.governance_amount);
    Transaction {
        chain_id,
        tx_type: TxType::SlashMiner,
        nonce,
        timestamp,
        remark: Vec::new(),
        tx_data: data.to_bytes(),
        coin_data: CoinData {
            from: vec![CoinFrom {
                address: data.miner_address,
                amount: data.slashed_amount,
            }],
            to: outputs,
        },
        access_list: None,
        sponsor_data: None,
        signatures: Vec::new(),
    }
}

fn aipow_control_transaction<T: NulsEncode>(
    chain_id: ChainId,
    tx_type: TxType,
    signer: Address,
    data: T,
    nonce: u64,
    timestamp: u64,
) -> Transaction {
    Transaction {
        chain_id,
        tx_type,
        nonce,
        timestamp,
        remark: Vec::new(),
        tx_data: data.to_bytes(),
        coin_data: CoinData {
            from: vec![CoinFrom {
                address: signer,
                amount: 0,
            }],
            to: Vec::new(),
        },
        access_list: None,
        sponsor_data: None,
        signatures: Vec::new(),
    }
}

pub fn canonical_compute_proof_result_hash(
    challenge_id: &NulsHash,
    miner_address: &Address,
    compute_score: u64,
    computation_time_ms: u32,
    gpu_claim_hash: &NulsHash,
) -> NulsHash {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"aipow-compute-proof-result-v1");
    bytes.extend_from_slice(challenge_id.as_bytes());
    bytes.extend_from_slice(miner_address.as_bytes());
    compute_score.encode(&mut bytes);
    computation_time_ms.encode(&mut bytes);
    bytes.extend_from_slice(gpu_claim_hash.as_bytes());
    NulsHash::digest(bytes)
}

pub fn canonical_compute_proof_id(
    challenge_id: &NulsHash,
    miner_address: &Address,
    result_hash: &NulsHash,
    proof_timestamp: u64,
    gpu_claim_hash: &NulsHash,
    checkpoints_root: &NulsHash,
) -> NulsHash {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"aipow-compute-proof-id-v1");
    bytes.extend_from_slice(challenge_id.as_bytes());
    bytes.extend_from_slice(miner_address.as_bytes());
    bytes.extend_from_slice(result_hash.as_bytes());
    proof_timestamp.encode(&mut bytes);
    bytes.extend_from_slice(gpu_claim_hash.as_bytes());
    bytes.extend_from_slice(checkpoints_root.as_bytes());
    NulsHash::digest(bytes)
}

pub fn canonical_gpu_claim_hash(declared_gpu: &GpuDeclaration) -> NulsHash {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"aipow-gpu-claim-v1");
    declared_gpu.encode(&mut bytes);
    NulsHash::digest(bytes)
}

/// Hashcash-style, challenge-bound AIPOW work input. It is objectively
/// verifiable by every node, unlike a local computation-time or GPU claim.
pub fn canonical_aipow_work_hash(proof: &SubmitComputeProofData, nonce: u64) -> NulsHash {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"aipow-work-hash-v1");
    bytes.extend_from_slice(proof.challenge_id.as_bytes());
    bytes.extend_from_slice(proof.miner_address.as_bytes());
    bytes.extend_from_slice(proof.result_hash.as_bytes());
    proof.proof_timestamp.encode(&mut bytes);
    bytes.extend_from_slice(proof.gpu_claim_hash.as_bytes());
    nonce.encode(&mut bytes);
    NulsHash::digest(bytes)
}

pub fn meets_aipow_work_difficulty(work_hash: &NulsHash, difficulty_bits: u8) -> bool {
    let mut remaining = difficulty_bits;
    for byte in work_hash.as_bytes() {
        let zero_bits = byte.leading_zeros() as u8;
        if zero_bits >= remaining {
            return true;
        }
        if zero_bits != 8 {
            return false;
        }
        remaining = remaining.saturating_sub(8);
    }
    remaining == 0
}

/// Computes the next leading-zero target from the observed work-score units
/// in one completed epoch. The function deliberately uses only integer
/// arithmetic and a factor-of-two deadband: an epoch at least twice as busy
/// raises difficulty, while one at most half as busy lowers it. Each
/// transition is bounded so a transient partition cannot make the next epoch
/// impractical to mine or trivially cheap.
pub fn retarget_aipow_work_difficulty(
    current_difficulty_bits: u8,
    observed_work_score: u64,
    work_score_per_proof: u64,
    target_proofs_per_epoch: u64,
    min_difficulty_bits: u8,
    max_difficulty_bits: u8,
    max_step_bits: u8,
) -> AipowResult<u8> {
    if work_score_per_proof == 0
        || target_proofs_per_epoch == 0
        || min_difficulty_bits == 0
        || min_difficulty_bits > max_difficulty_bits
        || max_difficulty_bits > 248
        || current_difficulty_bits < min_difficulty_bits
        || current_difficulty_bits > max_difficulty_bits
        || max_step_bits == 0
    {
        return Err(AipowError::InvalidTransactionPayload(
            "invalid AIPOW work retarget parameters".to_owned(),
        ));
    }

    let observed_proofs = observed_work_score / work_score_per_proof;
    let requested_step = if observed_proofs == 0 {
        Some((false, max_step_bits))
    } else if observed_proofs / target_proofs_per_epoch >= 2 {
        Some((
            true,
            floor_log2_u64(observed_proofs / target_proofs_per_epoch),
        ))
    } else if target_proofs_per_epoch / observed_proofs >= 2 {
        Some((
            false,
            floor_log2_u64(target_proofs_per_epoch / observed_proofs),
        ))
    } else {
        None
    };

    let Some((increase, requested_step)) = requested_step else {
        return Ok(current_difficulty_bits);
    };
    let step = requested_step.clamp(1, max_step_bits);
    Ok(if increase {
        current_difficulty_bits
            .saturating_add(step)
            .min(max_difficulty_bits)
    } else {
        current_difficulty_bits
            .saturating_sub(step)
            .max(min_difficulty_bits)
    })
}

fn floor_log2_u64(value: u64) -> u8 {
    debug_assert!(value > 0);
    (u64::BITS - 1 - value.leading_zeros()) as u8
}

pub fn canonical_compute_proof_checkpoint_hash(
    challenge_id: &NulsHash,
    miner_address: &Address,
    result_hash: &NulsHash,
    index: u16,
) -> NulsHash {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"aipow-compute-proof-checkpoint-v1");
    bytes.extend_from_slice(challenge_id.as_bytes());
    bytes.extend_from_slice(miner_address.as_bytes());
    bytes.extend_from_slice(result_hash.as_bytes());
    index.encode(&mut bytes);
    NulsHash::digest(bytes)
}

pub fn canonical_compute_proof_checkpoints(
    challenge_id: &NulsHash,
    miner_address: &Address,
    result_hash: &NulsHash,
    checkpoint_count: u16,
) -> Vec<ComputeProofCheckpoint> {
    (0..checkpoint_count)
        .map(|index| ComputeProofCheckpoint {
            index,
            state_hash: canonical_compute_proof_checkpoint_hash(
                challenge_id,
                miner_address,
                result_hash,
                index,
            ),
        })
        .collect()
}

pub fn compute_proof_checkpoint_root(checkpoints: &[ComputeProofCheckpoint]) -> NulsHash {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"aipow-compute-proof-checkpoints-root-v1");
    write_var_u64(&mut bytes, checkpoints.len() as u64);
    for checkpoint in checkpoints {
        checkpoint.encode(&mut bytes);
    }
    NulsHash::digest(bytes)
}

/// Binds any observer-selection material into evidence identity. A fraudulent
/// proof report must not be reusable after changing its VRF or observer data.
pub fn compute_proof_vrf_binding_hash(proof: &SubmitComputeProofData) -> NulsHash {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"aipow-compute-proof-vrf-binding-v1");
    match &proof.vrf_attestation {
        Some(attestation) => {
            1u8.encode(&mut bytes);
            attestation.encode(&mut bytes);
        }
        None => 0u8.encode(&mut bytes),
    }
    match &proof.rfc9381_vrf_selection {
        Some(selection) => {
            1u8.encode(&mut bytes);
            selection.encode(&mut bytes);
        }
        None => 0u8.encode(&mut bytes),
    }
    match &proof.work_proof {
        Some(work_proof) => {
            1u8.encode(&mut bytes);
            work_proof.encode(&mut bytes);
        }
        None => 0u8.encode(&mut bytes),
    }
    NulsHash::digest(bytes)
}

pub fn fraudulent_compute_proof_evidence_hash(proof: &SubmitComputeProofData) -> NulsHash {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"aipow-fraudulent-compute-proof-evidence-v1");
    bytes.extend_from_slice(proof.proof_id.as_bytes());
    bytes.extend_from_slice(proof.challenge_id.as_bytes());
    bytes.extend_from_slice(proof.miner_address.as_bytes());
    bytes.extend_from_slice(proof.result_hash.as_bytes());
    proof.compute_score.encode(&mut bytes);
    proof.computation_time_ms.encode(&mut bytes);
    proof.proof_timestamp.encode(&mut bytes);
    bytes.extend_from_slice(proof.gpu_claim_hash.as_bytes());
    bytes.extend_from_slice(compute_proof_checkpoint_root(&proof.checkpoints).as_bytes());
    bytes.extend_from_slice(compute_proof_vrf_binding_hash(proof).as_bytes());
    NulsHash::digest(bytes)
}

pub fn vrf_absence_evidence_hash(
    validator_address: &Address,
    slash_height: u64,
    missed_count: u8,
) -> NulsHash {
    slash_evidence_hash(
        validator_address,
        slash_height,
        &PenaltyReason::VrfAttestationAbsent { missed_count },
    )
}

pub fn vrf_eligible_miners_root(miners: &[AiMiner]) -> NulsHash {
    let mut packing_addresses = miners
        .iter()
        .map(|miner| miner.packing_address)
        .collect::<Vec<_>>();
    packing_addresses.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"aipow-vrf-eligible-miners-root-v1");
    write_var_u64(&mut bytes, packing_addresses.len() as u64);
    for address in packing_addresses {
        bytes.extend_from_slice(address.as_bytes());
    }
    NulsHash::digest(bytes)
}

/// Commits the exact RFC 9381 beacon identity set, including its registered
/// public keys. The legacy root intentionally remains unchanged for replay.
pub fn rfc9381_eligible_miners_root(miners: &[AiMiner]) -> AipowResult<NulsHash> {
    let mut miners = miners.to_vec();
    miners.sort_by(|left, right| {
        left.miner_address
            .as_bytes()
            .cmp(right.miner_address.as_bytes())
    });
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"aipow-rfc9381-eligible-miners-root-v1");
    write_var_u64(&mut bytes, miners.len() as u64);
    for miner in miners {
        let public_key = miner.vrf_public_key.ok_or_else(|| {
            AipowError::InvalidTransactionPayload(
                "RFC 9381 eligible miner is missing vrf_public_key".to_owned(),
            )
        })?;
        if public_key == [0; 32] {
            return Err(AipowError::InvalidTransactionPayload(
                "RFC 9381 eligible miner vrf_public_key must not be all zero".to_owned(),
            ));
        }
        bytes.extend_from_slice(miner.miner_address.as_bytes());
        bytes.extend_from_slice(miner.packing_address.as_bytes());
        bytes.extend_from_slice(&public_key);
    }
    Ok(NulsHash::digest(bytes))
}

pub fn canonical_vrf_selection_seed(
    proof: &SubmitComputeProofData,
    eligible_miners_root: &NulsHash,
) -> NulsHash {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"aipow-selection-seed-v2");
    bytes.extend_from_slice(proof.challenge_id.as_bytes());
    bytes.extend_from_slice(eligible_miners_root.as_bytes());
    NulsHash::digest(bytes)
}

/// Canonical ECVRF alpha string for the pre-mainnet v2 selection protocol.
///
/// Only the already-committed chain challenge and the key-bearing eligible-set
/// root are accepted here. In particular, no submitter-controlled compute
/// result, timestamp, checkpoint, miner payload, or derived proof identity may
/// influence beacon selection after the challenge is known.
pub fn canonical_rfc9381_vrf_alpha(
    challenge_id: &NulsHash,
    eligible_miners_root: &NulsHash,
) -> NulsHash {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"aipow-rfc9381-ed25519-ell2-alpha-v2");
    bytes.extend_from_slice(challenge_id.as_bytes());
    bytes.extend_from_slice(eligible_miners_root.as_bytes());
    NulsHash::digest(bytes)
}

pub fn rfc9381_observer_attestation_subject(
    proof: &SubmitComputeProofData,
    selection: &Rfc9381VrfSelectionProof,
) -> NulsHash {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"aipow-rfc9381-observer-attestation-v1");
    bytes.extend_from_slice(proof.proof_id.as_bytes());
    selection.beacon_miner_address.encode(&mut bytes);
    selection.eligible_miners_root.encode(&mut bytes);
    selection.alpha.encode(&mut bytes);
    selection.beacon_index.encode(&mut bytes);
    bytes.extend_from_slice(&selection.vrf_proof);
    bytes.extend_from_slice(&selection.vrf_output);
    selection.observer_index.encode(&mut bytes);
    selection.observer_address.encode(&mut bytes);
    NulsHash::digest(bytes)
}

/// Binds a compute challenge to one candidate block and the active miner set.
/// A miner cannot select this value without controlling the parent block, so it
/// is a prerequisite for any production VRF/compute-proof scheme.
pub fn canonical_compute_challenge_id(
    chain_id: ChainId,
    block_height: u64,
    parent_hash: NulsHash,
    epoch_index: u64,
    eligible_miners_root: NulsHash,
) -> NulsHash {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"aipow-compute-challenge-v1");
    chain_id.get().encode(&mut bytes);
    block_height.encode(&mut bytes);
    parent_hash.encode(&mut bytes);
    epoch_index.encode(&mut bytes);
    eligible_miners_root.encode(&mut bytes);
    NulsHash::digest(bytes)
}

pub fn vrf_selection_index(seed: &NulsHash, candidate_count: usize) -> usize {
    if candidate_count == 0 {
        return 0;
    }
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&seed.as_bytes()[..8]);
    u64::from_le_bytes(bytes) as usize % candidate_count
}

/// Samples a verifier from the 64-byte RFC 9381 output without modulo bias.
pub fn rfc9381_output_selection_index(
    output: &[u8; RFC9381_ED25519_ELL2_OUTPUT_LEN],
    candidate_count: usize,
) -> usize {
    if candidate_count == 0 {
        return 0;
    }
    let candidate_count = u64::try_from(candidate_count).unwrap_or(u64::MAX);
    let accepted_upper_bound = u64::MAX - (u64::MAX % candidate_count);
    for chunk in output.chunks_exact(8) {
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(chunk);
        let value = u64::from_le_bytes(bytes);
        if value < accepted_upper_bound {
            return (value % candidate_count) as usize;
        }
    }
    // The output is fixed by the proof. A domain-separated retry is
    // deterministic if every 64-bit sample lands in the rejection tail.
    let retry = NulsHash::digest([b"aipow-rfc9381-selection-retry-v1".as_slice(), output].concat());
    vrf_selection_index(&retry, candidate_count as usize)
}

fn write_string(out: &mut Vec<u8>, value: &str) {
    write_var_bytes(out, value.as_bytes());
}

fn read_string(reader: &mut NulsReader<'_>, max_len: usize) -> nuls_core::Result<String> {
    let bytes = reader.read_var_bytes(max_len)?;
    String::from_utf8(bytes).map_err(|err| CoreError::InvalidUtf8(err.to_string()))
}

fn decode_exact<T>(
    bytes: &[u8],
    decode: impl FnOnce(&mut NulsReader<'_>) -> nuls_core::Result<T>,
) -> AipowResult<T> {
    let mut reader = NulsReader::new(bytes);
    let value = decode(&mut reader)
        .map_err(|err| AipowError::InvalidTransactionPayload(err.to_string()))?;
    if !reader.is_finished() {
        return Err(AipowError::InvalidTransactionPayload(
            "trailing bytes after AIPOW payload".to_owned(),
        ));
    }
    Ok(value)
}

fn ensure_tx_type(transaction: &Transaction, expected: TxType) -> AipowResult<()> {
    if transaction.tx_type != expected {
        return Err(AipowError::TransactionTypeMismatch {
            expected,
            actual: transaction.tx_type,
        });
    }
    Ok(())
}

fn ensure_primary_sender(transaction: &Transaction, expected: &Address) -> AipowResult<()> {
    let sender = transaction
        .primary_sender()
        .map_err(|err| AipowError::InvalidTransactionPayload(err.to_string()))?;
    if sender != *expected {
        return Err(AipowError::TransactionSignerMismatch);
    }
    Ok(())
}

fn ensure_register_coin_data(
    transaction: &Transaction,
    data: &RegisterAiMinerData,
) -> AipowResult<()> {
    if transaction.coin_data.from.len() != 1 || transaction.coin_data.to.len() != 1 {
        return Err(AipowError::InvalidTransactionPayload(
            "register miner must contain exactly one deposit input and one mirrored output"
                .to_owned(),
        ));
    }
    let input = &transaction.coin_data.from[0];
    let output = &transaction.coin_data.to[0];
    if input.address != data.miner_address
        || output.address != data.miner_address
        || input.amount != data.deposit
        || output.amount != data.deposit
    {
        return Err(AipowError::InvalidTransactionPayload(
            "register miner coin data must mirror the declared miner deposit".to_owned(),
        ));
    }
    Ok(())
}

fn ensure_stop_coin_data(transaction: &Transaction, data: &StopAiMinerData) -> AipowResult<()> {
    if transaction.coin_data.from.len() != 1 || transaction.coin_data.to.len() != 1 {
        return Err(AipowError::InvalidTransactionPayload(
            "stop miner must contain exactly one locked deposit input and one release output"
                .to_owned(),
        ));
    }
    let input = &transaction.coin_data.from[0];
    let output = &transaction.coin_data.to[0];
    if input.address != data.miner_address
        || output.address != data.miner_address
        || input.amount != data.deposit
        || output.amount != data.deposit
        || data.deposit == 0
    {
        return Err(AipowError::InvalidTransactionPayload(
            "stop miner coin data must mirror the registered miner deposit".to_owned(),
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Epoch {
    pub index: u64,
    pub start_height: u64,
    pub end_height: Option<u64>,
    pub active_miners: u16,
    pub total_compute_score: u64,
    pub total_challenges_issued: u32,
    pub total_challenges_answered: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochManager {
    epoch_height: u64,
    current_epoch: Epoch,
    current_work_difficulty_bits: u8,
    /// Genesis miners may carry a nonzero score solely to make the first
    /// packing rotation live. It is excluded from the first retarget window
    /// so a configured bootstrap value cannot be mistaken for mined work.
    bootstrap_work_score: u64,
}

impl EpochManager {
    pub fn new(
        epoch_height: u64,
        initial_height: u64,
        active_miners: u16,
        initial_work_difficulty_bits: u8,
        bootstrap_work_score: u64,
    ) -> Self {
        let index = initial_height / epoch_height;
        Self {
            epoch_height,
            current_epoch: Epoch {
                index,
                start_height: index * epoch_height,
                end_height: None,
                active_miners,
                total_compute_score: 0,
                total_challenges_issued: 0,
                total_challenges_answered: 0,
            },
            current_work_difficulty_bits: initial_work_difficulty_bits,
            bootstrap_work_score,
        }
    }

    pub const fn current_epoch(&self) -> &Epoch {
        &self.current_epoch
    }

    pub const fn current_work_difficulty_bits(&self) -> u8 {
        self.current_work_difficulty_bits
    }

    pub fn retarget_work_score(&self, total_compute_score: u64) -> AipowResult<u64> {
        if self.current_epoch.index != 0 {
            return Ok(total_compute_score);
        }
        total_compute_score
            .checked_sub(self.bootstrap_work_score)
            .ok_or_else(|| {
                AipowError::InvalidTransactionPayload(
                    "epoch compute score is below the deterministic genesis bootstrap score"
                        .to_owned(),
                )
            })
    }

    pub fn epoch_index_at_height(&self, height: u64) -> u64 {
        height / self.epoch_height
    }

    pub fn is_epoch_boundary(&self, height: u64) -> bool {
        height > 0 && height.is_multiple_of(self.epoch_height)
    }

    pub fn should_transition(&self, height: u64) -> bool {
        self.epoch_index_at_height(height) > self.current_epoch.index
    }

    pub fn transition(
        &mut self,
        height: u64,
        active_miners: u16,
        next_work_difficulty_bits: u8,
    ) -> Epoch {
        let mut completed = self.current_epoch.clone();
        completed.end_height = Some(height.saturating_sub(1));
        let next_index = self.epoch_index_at_height(height);
        self.current_epoch = Epoch {
            index: next_index,
            start_height: next_index * self.epoch_height,
            end_height: None,
            active_miners,
            total_compute_score: 0,
            total_challenges_issued: 0,
            total_challenges_answered: 0,
        };
        self.current_work_difficulty_bits = next_work_difficulty_bits;
        completed
    }

    pub fn rollback_transition(&mut self, data: &EpochTransitionData) -> AipowResult<()> {
        if self.current_epoch.index != data.epoch_index {
            return Err(AipowError::InvalidTransactionPayload(
                "rollback epoch index does not match current epoch".to_owned(),
            ));
        }
        if data.epoch_index == 0 {
            return Err(AipowError::InvalidTransactionPayload(
                "cannot rollback genesis epoch".to_owned(),
            ));
        }
        let previous_index = data.epoch_index - 1;
        self.current_epoch = Epoch {
            index: previous_index,
            start_height: previous_index.saturating_mul(self.epoch_height),
            end_height: None,
            active_miners: data.active_miners,
            total_compute_score: data.total_compute_score,
            total_challenges_issued: 0,
            total_challenges_answered: 0,
        };
        self.current_work_difficulty_bits = data.previous_work_difficulty_bits;
        Ok(())
    }
}

fn miner_from_genesis(config: &AipowGenesisMinerConfig) -> AiMiner {
    let mut miner = AiMiner::new(
        config.miner_address,
        config.packing_address,
        config.reward_address,
        config.deposit,
        NulsHash::digest(
            [
                b"aipow-genesis-miner".as_slice(),
                config.miner_address.as_bytes(),
                config.packing_address.as_bytes(),
            ]
            .concat(),
        ),
        0,
        GpuDeclaration::new(
            config.gpu_model.clone(),
            config.gpu_count,
            config.vram_gb,
            config.declared_tflops_fp16_x100,
            config.declared_tflops_fp32_x100,
        ),
        config.rpc_endpoint.clone(),
    );
    miner.status = MinerStatus::Active;
    miner.compute_score = config.compute_score;
    miner.vrf_public_key = config.vrf_public_key;
    miner
}

#[derive(Debug, Clone)]
pub struct AipowEngine {
    config: ConsensusConfig,
    aipow_config: AipowConsensusConfig,
    miners: MinerManager,
    applied_compute_proofs: HashMap<NulsHash, ProofUndo>,
    stop_undo: HashMap<NulsHash, StopUndo>,
    retention_undo: HashMap<u64, RetentionUndo>,
    pending_slash_events: VecDeque<PendingSlashEvent>,
    epoch_manager: EpochManager,
    state: ConsensusState,
    last_confirmed_height: u64,
    last_confirmed_hash: NulsHash,
    // Operational callbacks only. Provider-local observations must never
    // participate in header, reward, packing, or fork-choice calculations.
    ai_provider: Option<AiServiceProviderHandle>,
}

#[derive(Debug, Clone, Copy)]
struct ProofUndo {
    previous_status: MinerStatus,
    height: u64,
}

#[derive(Debug, Clone, Copy)]
struct StopUndo {
    previous_status: MinerStatus,
    previous_stop_height: Option<u64>,
    height: u64,
}

#[derive(Debug, Clone, Default)]
struct RetentionUndo {
    miners: Vec<AiMiner>,
    proofs: Vec<(NulsHash, ProofUndo)>,
    stops: Vec<(NulsHash, StopUndo)>,
}

impl AipowEngine {
    pub fn new(config: ConsensusConfig) -> nuls_consensus::Result<Self> {
        if config.consensus_type != ConsensusType::Aipow {
            return Err(AipowError::InvalidConsensusType(config.consensus_type).into());
        }
        config.validate()?;
        let aipow_config = config.aipow_config();
        let mut miners = MinerManager::new(&aipow_config);
        for genesis_miner in &aipow_config.genesis_miners {
            miners.register_miner(miner_from_genesis(genesis_miner))?;
        }
        let active_miner_count = miners.active_miner_count();
        let bootstrap_work_score = miners.miners.values().try_fold(0u64, |total, miner| {
            total.checked_add(miner.compute_score).ok_or_else(|| {
                AipowError::InvalidTransactionPayload(
                    "genesis miner bootstrap score total overflow".to_owned(),
                )
            })
        })?;
        let epoch_manager = EpochManager::new(
            aipow_config.epoch_height,
            0,
            active_miner_count,
            aipow_config.work_difficulty_bits,
            bootstrap_work_score,
        );
        Ok(Self {
            config,
            aipow_config,
            miners,
            applied_compute_proofs: HashMap::new(),
            stop_undo: HashMap::new(),
            retention_undo: HashMap::new(),
            pending_slash_events: VecDeque::new(),
            epoch_manager,
            state: ConsensusState::Initializing,
            last_confirmed_height: 0,
            last_confirmed_hash: NulsHash::default(),
            ai_provider: None,
        })
    }

    pub fn register_with_registry(registry: &mut ConsensusEngineRegistry) {
        registry.replace(ConsensusType::Aipow, |config| {
            Ok(Box::new(AipowEngine::new(config.clone())?) as ConsensusEngineBox)
        });
    }

    pub fn miners(&self) -> &MinerManager {
        &self.miners
    }

    pub fn miners_mut(&mut self) -> &mut MinerManager {
        &mut self.miners
    }

    /// Imports the replayed chain state from another AIPOW profile while
    /// retaining this engine's consensus configuration. Profile upgrades may
    /// change selection and safety parameters, but miner and proof state is
    /// chain state and must remain continuous at the activation height.
    pub fn sync_chain_state_from(&mut self, source: &Self) {
        self.miners = source.miners.clone();
        self.applied_compute_proofs = source.applied_compute_proofs.clone();
        self.stop_undo = source.stop_undo.clone();
        self.retention_undo = source.retention_undo.clone();
        self.pending_slash_events = source.pending_slash_events.clone();
        self.epoch_manager = source.epoch_manager.clone();
        self.last_confirmed_height = source.last_confirmed_height;
        self.last_confirmed_hash = source.last_confirmed_hash;
        self.ai_provider = source.ai_provider.clone();
        self.state = match source.state {
            ConsensusState::Initializing | ConsensusState::Syncing | ConsensusState::Stopped => {
                source.state
            }
            ConsensusState::Running | ConsensusState::Degraded | ConsensusState::SafeHalted => {
                self.state_for_safety_mode()
            }
        };
    }

    pub fn pending_slash_count(&self) -> usize {
        self.pending_slash_events.len()
    }

    pub fn queue_fraudulent_compute_proof_slash(
        &mut self,
        address: &Address,
        height: u64,
    ) -> nuls_consensus::Result<()> {
        let event = pending_slash_event(
            address,
            height,
            &PenaltyReason::FraudulentComputeProof,
            self.aipow_config.fraudulent_proof_slash_ratio,
        );
        self.queue_slash_event(event).map_err(ConsensusError::from)
    }

    pub fn queue_fraudulent_compute_proof_evidence_slash(
        &mut self,
        evidence: &FraudulentComputeProofEvidence,
    ) -> nuls_consensus::Result<()> {
        self.validate_fraudulent_compute_proof_evidence(evidence)
            .map_err(ConsensusError::from)?;
        let event = PendingSlashEvent {
            miner_address: evidence.proof.miner_address,
            height: evidence.slash_height,
            reason_code: penalty_reason_code(&PenaltyReason::FraudulentComputeProof),
            slash_ratio_percent: self.aipow_config.fraudulent_proof_slash_ratio,
            evidence_hash: evidence.evidence_hash,
        };
        self.queue_slash_event(event).map_err(ConsensusError::from)
    }

    pub fn queue_vrf_absence_evidence_slash(
        &mut self,
        evidence: &VrfAbsenceEvidence,
    ) -> nuls_consensus::Result<()> {
        self.validate_vrf_absence_evidence(evidence)
            .map_err(ConsensusError::from)?;
        let event = PendingSlashEvent {
            miner_address: evidence.validator_address,
            height: evidence.slash_height,
            reason_code: penalty_reason_code(&PenaltyReason::VrfAttestationAbsent {
                missed_count: evidence.missed_count,
            }),
            slash_ratio_percent: self.aipow_config.vrf_absent_slash_ratio,
            evidence_hash: evidence.evidence_hash,
        };
        self.queue_slash_event(event).map_err(ConsensusError::from)
    }

    pub fn queue_aipow_evidence_slash(
        &mut self,
        evidence: &AipowEvidence,
    ) -> nuls_consensus::Result<()> {
        match evidence {
            AipowEvidence::FraudulentComputeProof(evidence) => {
                self.queue_fraudulent_compute_proof_evidence_slash(evidence)
            }
            AipowEvidence::VrfAbsence(evidence) => self.queue_vrf_absence_evidence_slash(evidence),
        }
    }

    pub fn validate_fraudulent_compute_proof_evidence(
        &self,
        evidence: &FraudulentComputeProofEvidence,
    ) -> AipowResult<()> {
        if evidence.slash_height == 0 {
            return Err(AipowError::InvalidTransactionPayload(
                "fraudulent compute proof evidence slash_height must be positive".to_owned(),
            ));
        }
        let expected_hash = fraudulent_compute_proof_evidence_hash(&evidence.proof);
        if evidence.evidence_hash != expected_hash {
            return Err(AipowError::InvalidTransactionPayload(
                "fraudulent compute proof evidence hash does not match proof payload".to_owned(),
            ));
        }
        let miner = self
            .miners
            .get_miner(&evidence.proof.miner_address)
            .ok_or(AipowError::MinerNotFound)?;
        if miner.status == MinerStatus::Stopped {
            return Err(AipowError::InvalidStatusTransition {
                from: miner.status,
                to: MinerStatus::Stopped,
            });
        }
        match self.validate_compute_proof(&evidence.proof) {
            Ok(()) => Err(AipowError::InvalidTransactionPayload(
                "fraudulent compute proof evidence does not prove an invalid proof".to_owned(),
            )),
            Err(err) if is_compute_proof_fraud_error(&err) => Ok(()),
            Err(err) => Err(err),
        }
    }

    pub fn validate_vrf_absence_evidence(&self, evidence: &VrfAbsenceEvidence) -> AipowResult<()> {
        if evidence.slash_height == 0 {
            return Err(AipowError::InvalidTransactionPayload(
                "VRF absence evidence slash_height must be positive".to_owned(),
            ));
        }
        if evidence.missed_count == 0 {
            return Err(AipowError::InvalidTransactionPayload(
                "VRF absence evidence missed_count must be positive".to_owned(),
            ));
        }
        let expected_hash = vrf_absence_evidence_hash(
            &evidence.validator_address,
            evidence.slash_height,
            evidence.missed_count,
        );
        if evidence.evidence_hash != expected_hash {
            return Err(AipowError::InvalidTransactionPayload(
                "VRF absence evidence hash does not match payload".to_owned(),
            ));
        }
        let miner = self
            .miners
            .get_miner(&evidence.validator_address)
            .ok_or(AipowError::MinerNotFound)?;
        if miner.status == MinerStatus::Stopped {
            return Err(AipowError::InvalidStatusTransition {
                from: miner.status,
                to: MinerStatus::Stopped,
            });
        }
        Ok(())
    }

    pub fn validate_aipow_evidence(&self, evidence: &AipowEvidence) -> AipowResult<()> {
        match evidence {
            AipowEvidence::FraudulentComputeProof(evidence) => {
                self.validate_fraudulent_compute_proof_evidence(evidence)
            }
            AipowEvidence::VrfAbsence(evidence) => self.validate_vrf_absence_evidence(evidence),
        }
    }

    pub fn queue_vrf_absent_slash(
        &mut self,
        address: &Address,
        height: u64,
        missed_count: u8,
    ) -> nuls_consensus::Result<()> {
        let event = pending_slash_event(
            address,
            height,
            &PenaltyReason::VrfAttestationAbsent { missed_count },
            self.aipow_config.vrf_absent_slash_ratio,
        );
        self.queue_slash_event(event).map_err(ConsensusError::from)
    }

    pub fn epoch_manager(&self) -> &EpochManager {
        &self.epoch_manager
    }

    pub fn ai_provider(&self) -> Option<&AiServiceProviderHandle> {
        self.ai_provider.as_ref()
    }

    /// Registers the optional operational service provider. Its observations
    /// are deliberately excluded from consensus state transitions.
    pub fn set_ai_provider(&mut self, provider: AiServiceProviderHandle) {
        self.ai_provider = Some(provider);
    }

    pub fn restore_confirmed_tip(
        &mut self,
        height: u64,
        hash: NulsHash,
    ) -> nuls_consensus::Result<()> {
        if height == 0 && hash != NulsHash::default() {
            return Err(ConsensusError::BlockHeaderVerification(
                "genesis confirmed tip must use the default hash".to_owned(),
            ));
        }
        self.last_confirmed_height = height;
        self.last_confirmed_hash = hash;
        Ok(())
    }

    /// Replays consensus state from a locally audited historical block while
    /// retaining the execution-state trust boundary used by testnet recovery.
    pub fn replay_trusted_block(
        &mut self,
        chain_id: u16,
        block: &Block,
    ) -> nuls_consensus::Result<()> {
        self.apply_consensus_transactions(chain_id, block)
            .map_err(ConsensusError::from)?;
        self.prune_replay_tracking(block.header.height);
        self.last_confirmed_height = block.header.height;
        self.last_confirmed_hash = block.hash();
        Ok(())
    }

    fn apply_consensus_transactions(&mut self, chain_id: u16, block: &Block) -> AipowResult<()> {
        if block.transactions.iter().any(Transaction::is_poc_consensus) {
            return Err(AipowError::InvalidTransactionPayload(
                "PoC transactions are not authorized on an AIPOW chain".to_owned(),
            ));
        }
        for transaction in &block.transactions {
            match transaction.tx_type {
                TxType::RegisterAgent
                | TxType::Delegate
                | TxType::CancelDelegate
                | TxType::StopAgent
                | TxType::AppendDeposit
                | TxType::ReduceDeposit
                | TxType::YellowCard
                | TxType::RedCard => {
                    return Err(AipowError::InvalidTransactionPayload(
                        "foreign PoC transaction".to_owned(),
                    ));
                }
                TxType::EpochTransition => {
                    self.apply_epoch_transition(transaction, block.header.height)?
                }
                TxType::SlashMiner => self.apply_slash_miner(transaction)?,
                TxType::RegisterAiMiner => {
                    self.apply_register_ai_miner(transaction, block.header.height)?
                }
                TxType::StopAiMiner => {
                    self.apply_stop_ai_miner(transaction, block.header.height)?
                }
                TxType::SubmitComputeProof => {
                    self.apply_compute_proof(chain_id, block, transaction)?
                }
                TxType::CoinBase
                | TxType::Transfer
                | TxType::BurnForEnergy
                | TxType::CreateContract
                | TxType::CallContract
                | TxType::DeleteContract
                | TxType::ShieldTransfer
                | TxType::ShieldedTransfer
                | TxType::UnshieldTransfer
                | TxType::RegisterModel
                | TxType::UnregisterModel
                | TxType::StakeForEnergy
                | TxType::UnstakeEnergy
                | TxType::ClaimEnergy
                | TxType::EnergyConsumption
                | TxType::DelegateEnergy
                | TxType::ReclaimEnergyDelegation
                | TxType::PlaceRentalOrder
                | TxType::CancelRentalOrder
                | TxType::MatchRentalOrder
                | TxType::SettleEnergyRental
                | TxType::ServiceEpochTransition => {}
            }
        }
        Ok(())
    }

    fn prune_replay_tracking(&mut self, height: u64) {
        let floor = height
            .saturating_sub(1)
            .saturating_sub(nuls_core::protocol::MAX_REORG_HORIZON_BLOCKS);
        let mut undo = RetentionUndo {
            proofs: self
                .applied_compute_proofs
                .iter()
                .filter(|(_, undo)| undo.height <= floor)
                .map(|(id, undo)| (*id, *undo))
                .collect(),
            stops: self
                .stop_undo
                .iter()
                .filter(|(_, undo)| undo.height <= floor)
                .map(|(id, undo)| (*id, *undo))
                .collect(),
            miners: Vec::new(),
        };
        self.applied_compute_proofs
            .retain(|_, undo| undo.height > floor);
        self.stop_undo.retain(|_, undo| undo.height > floor);
        // Stopped identities retain scored epoch data until reset, and retain
        // rollback data until the shared reorg horizon expires.
        let retired = self
            .miners
            .miners
            .values()
            .filter(|miner| {
                miner.status == MinerStatus::Stopped
                    && miner.compute_score == 0
                    && miner.stop_height.is_some_and(|stopped| stopped <= floor)
            })
            .map(|miner| miner.miner_address)
            .collect::<Vec<_>>();
        for address in retired {
            if let Ok(miner) = self.miners.remove_registered_miner(&address) {
                undo.miners.push(miner);
            }
        }
        self.retention_undo
            .retain(|applied_height, _| *applied_height > floor);
        if !undo.miners.is_empty() || !undo.proofs.is_empty() || !undo.stops.is_empty() {
            self.retention_undo.insert(height, undo);
        }
    }

    fn restore_retention_before_rollback(&mut self, height: u64) -> AipowResult<()> {
        let Some(undo) = self.retention_undo.get(&height).cloned() else {
            return Ok(());
        };
        for miner in &undo.miners {
            if self.miners.miners.contains_key(&miner.miner_address)
                || miner
                    .vrf_public_key
                    .is_some_and(|key| self.miners.vrf_key_to_miner.contains_key(&key))
            {
                return Err(AipowError::InvalidTransactionPayload(
                    "retired miner rollback identity conflicts with current state".to_owned(),
                ));
            }
        }
        if undo
            .proofs
            .iter()
            .any(|(id, _)| self.applied_compute_proofs.contains_key(id))
            || undo
                .stops
                .iter()
                .any(|(id, _)| self.stop_undo.contains_key(id))
        {
            return Err(AipowError::InvalidTransactionPayload(
                "retention rollback history conflicts with current state".to_owned(),
            ));
        }
        for miner in undo.miners {
            // Retired miners are stopped: restoring one must not overwrite a
            // packing index legitimately reused by a different active miner.
            if let Some(key) = miner.vrf_public_key {
                self.miners
                    .vrf_key_to_miner
                    .insert(key, miner.miner_address);
            }
            self.miners.miners.insert(miner.miner_address, miner);
        }
        self.applied_compute_proofs.extend(undo.proofs);
        self.stop_undo.extend(undo.stops);
        self.retention_undo.remove(&height);
        Ok(())
    }

    fn rollback_consensus_transactions(&mut self, block: &Block) -> AipowResult<()> {
        if block.transactions.iter().any(Transaction::is_poc_consensus) {
            return Err(AipowError::InvalidTransactionPayload(
                "PoC transactions are not authorized on an AIPOW chain".to_owned(),
            ));
        }
        for transaction in block.transactions.iter().rev() {
            match transaction.tx_type {
                TxType::RegisterAgent
                | TxType::Delegate
                | TxType::CancelDelegate
                | TxType::StopAgent
                | TxType::AppendDeposit
                | TxType::ReduceDeposit
                | TxType::YellowCard
                | TxType::RedCard => {
                    return Err(AipowError::InvalidTransactionPayload(
                        "foreign PoC transaction".to_owned(),
                    ));
                }
                TxType::EpochTransition => self.rollback_epoch_transition(transaction)?,
                TxType::SlashMiner => self.rollback_slash_miner(transaction)?,
                TxType::RegisterAiMiner => self.rollback_register_ai_miner(transaction)?,
                TxType::StopAiMiner => self.rollback_stop_ai_miner(transaction)?,
                TxType::SubmitComputeProof => self.rollback_compute_proof(transaction)?,
                TxType::CoinBase
                | TxType::Transfer
                | TxType::BurnForEnergy
                | TxType::CreateContract
                | TxType::CallContract
                | TxType::DeleteContract
                | TxType::ShieldTransfer
                | TxType::ShieldedTransfer
                | TxType::UnshieldTransfer
                | TxType::RegisterModel
                | TxType::UnregisterModel
                | TxType::StakeForEnergy
                | TxType::UnstakeEnergy
                | TxType::ClaimEnergy
                | TxType::EnergyConsumption
                | TxType::DelegateEnergy
                | TxType::ReclaimEnergyDelegation
                | TxType::PlaceRentalOrder
                | TxType::CancelRentalOrder
                | TxType::MatchRentalOrder
                | TxType::SettleEnergyRental
                | TxType::ServiceEpochTransition => {}
            }
        }
        Ok(())
    }

    fn build_epoch_transition_data(&self, height: u64) -> AipowResult<Option<EpochTransitionData>> {
        if !self.epoch_manager.should_transition(height) {
            return Ok(None);
        }
        let miner_scores = self.miner_score_snapshot()?;
        let total_compute_score = miner_scores.iter().try_fold(0u64, |total, score| {
            total.checked_add(score.compute_score).ok_or_else(|| {
                AipowError::InvalidTransactionPayload(
                    "epoch compute score total overflow".to_owned(),
                )
            })
        })?;
        let previous_work_difficulty_bits = self.epoch_manager.current_work_difficulty_bits();
        let next_work_difficulty_bits = self.next_work_difficulty_bits(total_compute_score)?;
        Ok(Some(EpochTransitionData {
            epoch_index: self.epoch_manager.epoch_index_at_height(height),
            start_height: height,
            active_miners: self.miners.active_miner_count(),
            total_compute_score,
            miner_scores,
            previous_work_difficulty_bits,
            next_work_difficulty_bits,
        }))
    }

    fn miner_score_snapshot(&self) -> AipowResult<Vec<EpochMinerScore>> {
        let mut scores = self
            .miners
            .miners
            .values()
            .filter(|miner| miner.compute_score > 0)
            .map(|miner| EpochMinerScore {
                miner_address: miner.miner_address,
                compute_score: miner.compute_score,
            })
            .collect::<Vec<_>>();
        scores.sort_by(|a, b| a.miner_address.as_bytes().cmp(b.miner_address.as_bytes()));
        if scores.len() > MAX_EPOCH_MINER_SCORES {
            return Err(AipowError::InvalidTransactionPayload(
                "epoch score state requires an explicit migration".to_owned(),
            ));
        }
        Ok(scores)
    }

    fn apply_epoch_transition(
        &mut self,
        transaction: &Transaction,
        block_height: u64,
    ) -> AipowResult<()> {
        ensure_tx_type(transaction, TxType::EpochTransition)?;
        let data = EpochTransitionData::decode_tx_data(&transaction.tx_data)?;
        self.validate_epoch_transition(transaction, block_height, &data)?;
        self.epoch_manager.transition(
            block_height,
            self.miners.active_miner_count(),
            data.next_work_difficulty_bits,
        );
        self.miners.reset_compute_scores();
        Ok(())
    }

    fn rollback_epoch_transition(&mut self, transaction: &Transaction) -> AipowResult<()> {
        ensure_tx_type(transaction, TxType::EpochTransition)?;
        let data = EpochTransitionData::decode_tx_data(&transaction.tx_data)?;
        self.ensure_epoch_coin_data_empty(transaction)?;
        self.epoch_manager.rollback_transition(&data)?;
        self.miners.restore_compute_scores(&data.miner_scores)?;
        Ok(())
    }

    fn validate_epoch_transition(
        &self,
        transaction: &Transaction,
        block_height: u64,
        data: &EpochTransitionData,
    ) -> AipowResult<()> {
        self.ensure_epoch_coin_data_empty(transaction)?;
        if !self.epoch_manager.should_transition(block_height) {
            return Err(AipowError::InvalidTransactionPayload(
                "epoch transition is not expected at this height".to_owned(),
            ));
        }
        if data.start_height != block_height {
            return Err(AipowError::InvalidTransactionPayload(
                "epoch transition start_height must match block height".to_owned(),
            ));
        }
        if data.epoch_index != self.epoch_manager.epoch_index_at_height(block_height) {
            return Err(AipowError::InvalidTransactionPayload(
                "epoch transition index does not match block height".to_owned(),
            ));
        }
        if data.active_miners != self.miners.active_miner_count() {
            return Err(AipowError::InvalidTransactionPayload(
                "epoch transition active miner count does not match state".to_owned(),
            ));
        }
        let expected_scores = self.miner_score_snapshot()?;
        if data.miner_scores != expected_scores {
            return Err(AipowError::InvalidTransactionPayload(
                "epoch transition miner score snapshot does not match state".to_owned(),
            ));
        }
        let total_compute_score = data.miner_scores.iter().try_fold(0u64, |total, score| {
            total.checked_add(score.compute_score).ok_or_else(|| {
                AipowError::InvalidTransactionPayload(
                    "epoch transition compute score total overflow".to_owned(),
                )
            })
        })?;
        if data.total_compute_score != total_compute_score {
            return Err(AipowError::InvalidTransactionPayload(
                "epoch transition total_compute_score does not match snapshot".to_owned(),
            ));
        }
        if data.previous_work_difficulty_bits != self.epoch_manager.current_work_difficulty_bits() {
            return Err(AipowError::InvalidTransactionPayload(
                "epoch transition previous work difficulty does not match state".to_owned(),
            ));
        }
        if data.next_work_difficulty_bits != self.next_work_difficulty_bits(total_compute_score)? {
            return Err(AipowError::InvalidTransactionPayload(
                "epoch transition next work difficulty does not match retarget".to_owned(),
            ));
        }
        Ok(())
    }

    fn next_work_difficulty_bits(&self, total_compute_score: u64) -> AipowResult<u8> {
        let current_difficulty_bits = self.epoch_manager.current_work_difficulty_bits();
        if !self.aipow_config.work_retarget_enabled {
            return Ok(current_difficulty_bits);
        }
        let retarget_work_score = self
            .epoch_manager
            .retarget_work_score(total_compute_score)?;
        retarget_aipow_work_difficulty(
            current_difficulty_bits,
            retarget_work_score,
            self.aipow_config.work_score_per_proof,
            self.aipow_config.work_target_proofs_per_epoch,
            self.aipow_config.work_min_difficulty_bits,
            self.aipow_config.work_max_difficulty_bits,
            self.aipow_config.work_max_difficulty_step,
        )
    }

    fn ensure_epoch_coin_data_empty(&self, transaction: &Transaction) -> AipowResult<()> {
        if !transaction.coin_data.from.is_empty() || !transaction.coin_data.to.is_empty() {
            return Err(AipowError::InvalidTransactionPayload(
                "epoch transition must not contain coin data".to_owned(),
            ));
        }
        Ok(())
    }

    fn build_slash_miner_system_transaction_from_event(
        &self,
        chain_id: ChainId,
        event: &PendingSlashEvent,
        timestamp: u64,
    ) -> nuls_consensus::Result<Transaction> {
        let miner = self
            .miners
            .get_miner(&event.miner_address)
            .ok_or(AipowError::MinerNotFound)?;
        if miner.status == MinerStatus::Stopped {
            return Err(AipowError::InvalidStatusTransition {
                from: miner.status,
                to: MinerStatus::Stopped,
            }
            .into());
        }
        if event.slash_ratio_percent > 100 {
            return Err(AipowError::InvalidTransactionPayload(
                "slash ratio must be in 0..=100".to_owned(),
            )
            .into());
        }
        let slashed_amount = ratio_amount(miner.deposit, event.slash_ratio_percent);
        if slashed_amount == 0 {
            return Err(AipowError::InvalidTransactionPayload(
                "slash amount must be greater than zero".to_owned(),
            )
            .into());
        }
        let burned_amount = ratio_amount(slashed_amount, self.aipow_config.slash_burn_ratio);
        let governance_amount = slashed_amount - burned_amount;
        let data = SlashMinerData {
            miner_address: event.miner_address,
            previous_deposit: miner.deposit,
            previous_status: miner.status,
            reason_code: event.reason_code,
            slash_ratio_percent: event.slash_ratio_percent,
            slashed_amount,
            burned_amount,
            governance_amount,
            evidence_hash: event.evidence_hash,
        };
        Ok(slash_miner_transaction(
            chain_id,
            data,
            event.height,
            timestamp,
            self.governance_reward_address(chain_id),
        ))
    }

    fn apply_slash_miner(&mut self, transaction: &Transaction) -> AipowResult<()> {
        ensure_tx_type(transaction, TxType::SlashMiner)?;
        let data = SlashMinerData::decode_tx_data(&transaction.tx_data)?;
        self.validate_slash_miner(transaction, &data)?;
        let slashed = self
            .miners
            .slash_deposit(&data.miner_address, data.slash_ratio_percent)?;
        if slashed != data.slashed_amount {
            return Err(AipowError::InvalidTransactionPayload(
                "applied slash amount does not match payload".to_owned(),
            ));
        }
        if data.slash_ratio_percent >= 100 {
            self.notify_ai_provider(&data.miner_address, ProviderStatus::Stopped);
        }
        self.remove_pending_slash_event(&data);
        Ok(())
    }

    fn rollback_slash_miner(&mut self, transaction: &Transaction) -> AipowResult<()> {
        ensure_tx_type(transaction, TxType::SlashMiner)?;
        let data = SlashMinerData::decode_tx_data(&transaction.tx_data)?;
        self.validate_slash_amounts(&data)?;
        self.ensure_slash_coin_data(transaction, &data)?;
        let miner = self
            .miners
            .get_miner(&data.miner_address)
            .ok_or(AipowError::MinerNotFound)?;
        let expected_current_deposit = data.previous_deposit.saturating_sub(data.slashed_amount);
        if miner.deposit != expected_current_deposit {
            return Err(AipowError::InvalidTransactionPayload(
                "rollback slash current miner deposit does not match payload".to_owned(),
            ));
        }
        self.miners.restore_slashed_deposit(
            &data.miner_address,
            data.previous_deposit,
            data.previous_status,
        )?;
        self.notify_ai_provider(
            &data.miner_address,
            provider_status_for_miner_status(data.previous_status),
        );
        self.requeue_pending_slash_from_data(transaction, &data)?;
        Ok(())
    }

    fn validate_slash_miner(
        &self,
        transaction: &Transaction,
        data: &SlashMinerData,
    ) -> AipowResult<()> {
        self.validate_slash_amounts(data)?;
        self.ensure_slash_coin_data(transaction, data)?;
        let miner = self
            .miners
            .get_miner(&data.miner_address)
            .ok_or(AipowError::MinerNotFound)?;
        if miner.deposit != data.previous_deposit || miner.status != data.previous_status {
            return Err(AipowError::InvalidTransactionPayload(
                "slash payload previous miner state does not match current state".to_owned(),
            ));
        }
        if data.previous_status == MinerStatus::Stopped {
            return Err(AipowError::InvalidTransactionPayload(
                "stopped miner cannot be slashed again".to_owned(),
            ));
        }
        Ok(())
    }

    fn queue_slash_event(&mut self, event: PendingSlashEvent) -> AipowResult<()> {
        if event.slash_ratio_percent == 0 || event.slash_ratio_percent > 100 {
            return Err(AipowError::InvalidTransactionPayload(
                "pending slash ratio must be in 1..=100".to_owned(),
            ));
        }
        let miner = self
            .miners
            .get_miner(&event.miner_address)
            .ok_or(AipowError::MinerNotFound)?;
        if miner.status == MinerStatus::Stopped {
            return Err(AipowError::InvalidStatusTransition {
                from: miner.status,
                to: MinerStatus::Stopped,
            });
        }
        if self.pending_slash_events.iter().any(|pending| {
            pending.miner_address == event.miner_address
                || pending.evidence_hash == event.evidence_hash
        }) {
            return Ok(());
        }
        if self.pending_slash_events.len() >= MAX_PENDING_SLASH_EVENTS {
            return Err(AipowError::InvalidTransactionPayload(
                "pending slash event queue is full".to_owned(),
            ));
        }
        self.pending_slash_events.push_back(event);
        Ok(())
    }

    fn remove_pending_slash_event(&mut self, data: &SlashMinerData) {
        if let Some(position) = self.pending_slash_events.iter().position(|event| {
            event.miner_address == data.miner_address && event.evidence_hash == data.evidence_hash
        }) {
            self.pending_slash_events.remove(position);
        }
    }

    fn requeue_pending_slash_from_data(
        &mut self,
        transaction: &Transaction,
        data: &SlashMinerData,
    ) -> AipowResult<()> {
        self.queue_slash_event(PendingSlashEvent {
            miner_address: data.miner_address,
            height: transaction.nonce,
            reason_code: data.reason_code,
            slash_ratio_percent: data.slash_ratio_percent,
            evidence_hash: data.evidence_hash,
        })
    }

    fn validate_slash_amounts(&self, data: &SlashMinerData) -> AipowResult<()> {
        if data.slash_ratio_percent > 100 {
            return Err(AipowError::InvalidTransactionPayload(
                "slash ratio must be in 0..=100".to_owned(),
            ));
        }
        let expected_slashed = ratio_amount(data.previous_deposit, data.slash_ratio_percent);
        if data.slashed_amount == 0 || data.slashed_amount != expected_slashed {
            return Err(AipowError::InvalidTransactionPayload(
                "slash amount does not match previous_deposit and ratio".to_owned(),
            ));
        }
        if data.burned_amount.checked_add(data.governance_amount) != Some(data.slashed_amount) {
            return Err(AipowError::InvalidTransactionPayload(
                "slash burn/governance split does not equal slashed amount".to_owned(),
            ));
        }
        let expected_burned = ratio_amount(data.slashed_amount, self.aipow_config.slash_burn_ratio);
        if data.burned_amount != expected_burned
            || data.governance_amount != data.slashed_amount.saturating_sub(expected_burned)
        {
            return Err(AipowError::InvalidTransactionPayload(
                "slash burn/governance split does not match configured ratio".to_owned(),
            ));
        }
        Ok(())
    }

    fn ensure_slash_coin_data(
        &self,
        transaction: &Transaction,
        data: &SlashMinerData,
    ) -> AipowResult<()> {
        if transaction.coin_data.from.len() != 1 {
            return Err(AipowError::InvalidTransactionPayload(
                "slash transaction must contain one miner locked-balance input".to_owned(),
            ));
        }
        let input = &transaction.coin_data.from[0];
        if input.address != data.miner_address || input.amount != data.slashed_amount {
            return Err(AipowError::InvalidTransactionPayload(
                "slash input must match miner and slashed amount".to_owned(),
            ));
        }
        if transaction.coin_data.to.len() > 1 {
            return Err(AipowError::InvalidTransactionPayload(
                "slash transaction can only credit one governance output".to_owned(),
            ));
        }
        let governance_address = self.governance_reward_address(transaction.chain_id);
        let output_total = transaction
            .coin_data
            .output_total()
            .map_err(|err| AipowError::InvalidTransactionPayload(err.to_string()))?;
        if output_total != data.governance_amount {
            return Err(AipowError::InvalidTransactionPayload(
                "slash governance output amount does not match payload".to_owned(),
            ));
        }
        if let Some(output) = transaction.coin_data.to.first() {
            if output.address != governance_address || output.amount == 0 {
                return Err(AipowError::InvalidTransactionPayload(
                    "slash output must credit the AIPOW governance address".to_owned(),
                ));
            }
        } else if data.governance_amount != 0 {
            return Err(AipowError::InvalidTransactionPayload(
                "slash governance amount requires a governance output".to_owned(),
            ));
        }
        Ok(())
    }

    fn apply_register_ai_miner(
        &mut self,
        transaction: &Transaction,
        register_height: u64,
    ) -> AipowResult<()> {
        ensure_tx_type(transaction, TxType::RegisterAiMiner)?;
        let data = RegisterAiMinerData::decode_tx_data(&transaction.tx_data)?;
        data.validate_for_vrf_mode(self.aipow_config.vrf_mode)?;
        ensure_primary_sender(transaction, &data.miner_address)?;
        ensure_register_coin_data(transaction, &data)?;
        let miner = data.to_miner(transaction.hash(), register_height);
        self.miners.register_miner(miner)?;
        self.notify_ai_provider(&data.miner_address, ProviderStatus::Registering);
        Ok(())
    }

    fn rollback_register_ai_miner(&mut self, transaction: &Transaction) -> AipowResult<()> {
        ensure_tx_type(transaction, TxType::RegisterAiMiner)?;
        let data = RegisterAiMinerData::decode_tx_data(&transaction.tx_data)?;
        let miner = self.miners.remove_registered_miner(&data.miner_address)?;
        if miner.tx_hash != transaction.hash() {
            return Err(AipowError::InvalidTransactionPayload(
                "rollback register tx hash does not match miner registration".to_owned(),
            ));
        }
        self.notify_ai_provider(&data.miner_address, ProviderStatus::Stopped);
        Ok(())
    }

    fn apply_stop_ai_miner(
        &mut self,
        transaction: &Transaction,
        stop_height: u64,
    ) -> AipowResult<()> {
        ensure_tx_type(transaction, TxType::StopAiMiner)?;
        let data = StopAiMinerData::decode_tx_data(&transaction.tx_data)?;
        ensure_primary_sender(transaction, &data.miner_address)?;
        ensure_stop_coin_data(transaction, &data)?;
        let registered_deposit = self
            .miners
            .get_miner(&data.miner_address)
            .ok_or(AipowError::MinerNotFound)?
            .deposit;
        if data.deposit != registered_deposit {
            return Err(AipowError::InvalidTransactionPayload(
                "stop miner deposit does not match registered miner deposit".to_owned(),
            ));
        }
        let previous = self
            .miners
            .get_miner(&data.miner_address)
            .ok_or(AipowError::MinerNotFound)?;
        let undo = StopUndo {
            previous_status: previous.status,
            previous_stop_height: previous.stop_height,
            height: stop_height,
        };
        self.miners.stop_miner(&data.miner_address, stop_height)?;
        self.stop_undo.insert(transaction.hash(), undo);
        self.notify_ai_provider(&data.miner_address, ProviderStatus::Stopped);
        Ok(())
    }

    fn rollback_stop_ai_miner(&mut self, transaction: &Transaction) -> AipowResult<()> {
        ensure_tx_type(transaction, TxType::StopAiMiner)?;
        let data = StopAiMinerData::decode_tx_data(&transaction.tx_data)?;
        ensure_stop_coin_data(transaction, &data)?;
        let undo = self
            .stop_undo
            .get(&transaction.hash())
            .copied()
            .ok_or_else(|| {
                AipowError::InvalidTransactionPayload(
                    "stop rollback history is missing or outside retention".to_owned(),
                )
            })?;
        let miner = self
            .miners
            .miners
            .get_mut(&data.miner_address)
            .ok_or(AipowError::MinerNotFound)?;
        if data.deposit != miner.deposit {
            return Err(AipowError::InvalidTransactionPayload(
                "rollback stop deposit does not match registered miner deposit".to_owned(),
            ));
        }
        if miner.status != MinerStatus::Stopped {
            return Err(AipowError::InvalidStatusTransition {
                from: miner.status,
                to: MinerStatus::Active,
            });
        }
        miner.status = undo.previous_status;
        miner.stop_height = undo.previous_stop_height;
        if miner.status != MinerStatus::Stopped {
            self.miners
                .packing_to_miner
                .insert(miner.packing_address, miner.miner_address);
        }
        self.stop_undo.remove(&transaction.hash());
        self.notify_ai_provider(
            &data.miner_address,
            provider_status_for_miner_status(undo.previous_status),
        );
        Ok(())
    }

    fn apply_compute_proof(
        &mut self,
        chain_id: u16,
        block: &Block,
        transaction: &Transaction,
    ) -> AipowResult<()> {
        ensure_tx_type(transaction, TxType::SubmitComputeProof)?;
        let proof = SubmitComputeProofData::decode_tx_data(&transaction.tx_data)?;
        ensure_primary_sender(transaction, &proof.miner_address)?;
        self.validate_compute_proof(&proof)?;
        self.validate_compute_proof_challenge(chain_id, block, &proof)?;
        if self.applied_compute_proofs.contains_key(&proof.proof_id) {
            return Err(AipowError::DuplicateComputeProof);
        }
        let previous_status = self
            .miners
            .get_miner(&proof.miner_address)
            .ok_or(AipowError::MinerNotFound)?
            .status;
        self.miners
            .add_compute_score(&proof.miner_address, proof.compute_score)?;
        if matches!(
            previous_status,
            MinerStatus::Registering | MinerStatus::Suspended
        ) {
            self.miners
                .set_miner_status(&proof.miner_address, MinerStatus::Active)?;
            self.notify_ai_provider(&proof.miner_address, ProviderStatus::Active);
        }
        self.applied_compute_proofs.insert(
            proof.proof_id,
            ProofUndo {
                previous_status,
                height: block.header.height,
            },
        );
        Ok(())
    }

    fn validate_compute_proof_challenge(
        &self,
        chain_id: u16,
        block: &Block,
        proof: &SubmitComputeProofData,
    ) -> AipowResult<()> {
        if !self.aipow_config.require_canonical_challenge {
            return Ok(());
        }
        let chain_id = ChainId::new(chain_id).map_err(|err| {
            AipowError::InvalidTransactionPayload(format!("invalid AIPOW chain id: {err}"))
        })?;
        let active_miners = self.miners.active_miners();
        let expected = canonical_compute_challenge_id(
            chain_id,
            block.header.height,
            block.header.parent_hash,
            self.epoch_manager
                .epoch_index_at_height(block.header.height),
            vrf_eligible_miners_root(&active_miners),
        );
        if proof.challenge_id != expected {
            return Err(AipowError::InvalidTransactionPayload(
                "compute proof challenge_id is not bound to the candidate block context".to_owned(),
            ));
        }
        Ok(())
    }

    fn rollback_compute_proof(&mut self, transaction: &Transaction) -> AipowResult<()> {
        ensure_tx_type(transaction, TxType::SubmitComputeProof)?;
        let proof = SubmitComputeProofData::decode_tx_data(&transaction.tx_data)?;
        let undo = self
            .applied_compute_proofs
            .get(&proof.proof_id)
            .copied()
            .ok_or(AipowError::ComputeProofNotFound)?;
        self.miners
            .subtract_compute_score(&proof.miner_address, proof.compute_score)?;
        let miner = self
            .miners
            .miners
            .get_mut(&proof.miner_address)
            .ok_or(AipowError::MinerNotFound)?;
        miner.status = undo.previous_status;
        self.applied_compute_proofs.remove(&proof.proof_id);
        self.notify_ai_provider(
            &proof.miner_address,
            provider_status_for_miner_status(undo.previous_status),
        );
        Ok(())
    }

    fn validate_compute_proof(&self, proof: &SubmitComputeProofData) -> AipowResult<()> {
        if proof.compute_score == 0 {
            return Err(AipowError::InvalidComputeScore(proof.compute_score));
        }
        let miner = self
            .miners
            .get_miner(&proof.miner_address)
            .ok_or(AipowError::MinerNotFound)?;
        if miner.status == MinerStatus::Stopped {
            return Err(AipowError::InvalidStatusTransition {
                from: miner.status,
                to: MinerStatus::Active,
            });
        }
        let expected_gpu_claim_hash = canonical_gpu_claim_hash(&miner.declared_gpu);
        if proof.gpu_claim_hash != expected_gpu_claim_hash {
            return Err(AipowError::InvalidTransactionPayload(
                "compute proof gpu_claim_hash does not match registered GPU declaration".to_owned(),
            ));
        }
        let expected_result_hash = canonical_compute_proof_result_hash(
            &proof.challenge_id,
            &proof.miner_address,
            proof.compute_score,
            proof.computation_time_ms,
            &proof.gpu_claim_hash,
        );
        if proof.result_hash != expected_result_hash {
            return Err(AipowError::ComputeProofResultMismatch);
        }
        self.validate_compute_proof_checkpoints(proof)?;
        let checkpoints_root = compute_proof_checkpoint_root(&proof.checkpoints);
        let expected_proof_id = canonical_compute_proof_id(
            &proof.challenge_id,
            &proof.miner_address,
            &proof.result_hash,
            proof.proof_timestamp,
            &proof.gpu_claim_hash,
            &checkpoints_root,
        );
        if proof.proof_id != expected_proof_id {
            return Err(AipowError::InvalidTransactionPayload(
                "proof_id does not match canonical proof fields".to_owned(),
            ));
        }
        if self.aipow_config.require_work_proof {
            if proof.compute_score != self.aipow_config.work_score_per_proof {
                return Err(AipowError::InvalidTransactionPayload(format!(
                    "compute_score {} does not match configured work_score_per_proof {}",
                    proof.compute_score, self.aipow_config.work_score_per_proof
                )));
            }
            proof
                .work_proof
                .as_ref()
                .ok_or(AipowError::MissingAipowWorkProof)?
                .validate(proof, self.epoch_manager.current_work_difficulty_bits())?;
        } else if proof.work_proof.is_some() {
            return Err(AipowError::InvalidTransactionPayload(
                "AIPOW work proof is not enabled by the active consensus configuration".to_owned(),
            ));
        }
        let active_miners = self.miners.active_miners();
        match self.aipow_config.vrf_mode {
            AipowVrfMode::LegacySignedSeed => {
                if proof.rfc9381_vrf_selection.is_some() {
                    return Err(AipowError::InvalidTransactionPayload(
                        "legacy-signed-seed mode does not accept RFC 9381 selection data"
                            .to_owned(),
                    ));
                }
                if let Some(attestation) = &proof.vrf_attestation {
                    attestation.validate(proof, &active_miners)?;
                }
            }
            AipowVrfMode::Rfc9381Ed25519Ell2 => {
                if proof.vrf_attestation.is_some() {
                    return Err(AipowError::InvalidTransactionPayload(
                        "RFC 9381 mode does not accept legacy signed-seed attestations".to_owned(),
                    ));
                }
                let selection = proof
                    .rfc9381_vrf_selection
                    .as_ref()
                    .ok_or(AipowError::MissingRfc9381VrfSelectionProof)?;
                selection.validate(proof, &active_miners)?;
            }
        }
        Ok(())
    }

    fn validate_compute_proof_checkpoints(
        &self,
        proof: &SubmitComputeProofData,
    ) -> AipowResult<()> {
        if proof.checkpoints.len() < MIN_COMPUTE_PROOF_CHECKPOINTS {
            return Err(AipowError::InvalidTransactionPayload(
                "compute proof must include enough deep checkpoints".to_owned(),
            ));
        }
        if proof.checkpoints.len() > MAX_COMPUTE_PROOF_CHECKPOINTS {
            return Err(AipowError::InvalidTransactionPayload(
                "compute proof checkpoint count exceeds maximum".to_owned(),
            ));
        }
        for (expected_index, checkpoint) in proof.checkpoints.iter().enumerate() {
            if usize::from(checkpoint.index) != expected_index {
                return Err(AipowError::InvalidTransactionPayload(
                    "compute proof checkpoints must be contiguous from zero".to_owned(),
                ));
            }
            let expected = canonical_compute_proof_checkpoint_hash(
                &proof.challenge_id,
                &proof.miner_address,
                &proof.result_hash,
                checkpoint.index,
            );
            if checkpoint.state_hash != expected {
                return Err(AipowError::InvalidTransactionPayload(
                    "compute proof checkpoint hash does not match canonical deep proof".to_owned(),
                ));
            }
        }
        Ok(())
    }

    fn build_coinbase_outputs(
        &self,
        chain_id: ChainId,
        base_total_reward: u128,
        packer: &AiMiner,
    ) -> AipowResult<Vec<CoinTo>> {
        let ratios = self.aipow_config.reward_ratio;
        let producer_reward = ratio_amount(base_total_reward, ratios.block_producer_ratio);
        let active_miners_reward = ratio_amount(base_total_reward, ratios.active_miners_ratio);
        let mut governance_reward = base_total_reward
            .checked_sub(producer_reward)
            .and_then(|remaining| remaining.checked_sub(active_miners_reward))
            .ok_or_else(|| {
                AipowError::InvalidTransactionPayload("reward split exceeds total".to_owned())
            })?;

        let mut outputs = Vec::new();
        push_positive_output(&mut outputs, packer.reward_address, producer_reward);

        let weighted_miners = self.miners.weighted_active_miners();
        let total_weight = weighted_miners.iter().try_fold(0u128, |total, miner| {
            total.checked_add(miner.effective_weight()).ok_or_else(|| {
                AipowError::InvalidTransactionPayload("reward weight total overflow".to_owned())
            })
        })?;
        if active_miners_reward > 0 && total_weight > 0 {
            let mut allocated = 0u128;
            let last_index = weighted_miners.len().saturating_sub(1);
            for (index, miner) in weighted_miners.iter().enumerate() {
                let share = if index == last_index {
                    active_miners_reward.checked_sub(allocated).ok_or_else(|| {
                        AipowError::InvalidTransactionPayload(
                            "allocated reward exceeds pool".to_owned(),
                        )
                    })?
                } else {
                    proportional_amount(
                        active_miners_reward,
                        miner.effective_weight(),
                        total_weight,
                    )?
                };
                allocated = allocated.checked_add(share).ok_or_else(|| {
                    AipowError::InvalidTransactionPayload(
                        "allocated reward total overflow".to_owned(),
                    )
                })?;
                push_positive_output(&mut outputs, miner.reward_address, share);
            }
        } else {
            governance_reward = governance_reward
                .checked_add(active_miners_reward)
                .ok_or_else(|| {
                    AipowError::InvalidTransactionPayload("governance reward overflow".to_owned())
                })?;
        }

        push_positive_output(
            &mut outputs,
            self.governance_reward_address(chain_id),
            governance_reward,
        );
        Ok(outputs)
    }

    fn build_coinbase_transaction_for_parent(
        &self,
        chain_id: u16,
        height: u64,
        round: &RoundInfo,
        tx_fees: Amount,
        parent_hash: NulsHash,
    ) -> nuls_consensus::Result<Option<Transaction>> {
        let packer = match self.select_packer_for_parent(height, parent_hash) {
            Ok(packer) => packer,
            Err(AipowError::NoActiveMiners) => return Ok(None),
            Err(err) => return Err(err.into()),
        };
        let block_reward = calculate_block_reward_na(
            &self.config.inflation,
            self.config.packing_interval_secs,
            height,
        );
        let base_total_reward = block_reward
            .checked_add(tx_fees)
            .ok_or_else(|| ConsensusError::InvalidConfig("coinbase reward overflow".to_owned()))?;
        if base_total_reward == 0 {
            return Ok(None);
        }
        let chain_id = ChainId::new(chain_id).map_err(|err| {
            ConsensusError::InvalidConfig(format!("invalid coinbase chain_id: {err}"))
        })?;
        let outputs = self.build_coinbase_outputs(chain_id, base_total_reward, &packer)?;
        if outputs.is_empty() {
            return Ok(None);
        }
        Ok(Some(Transaction::coinbase_with_outputs_and_unlock_height(
            chain_id,
            outputs,
            height,
            height.saturating_add(self.config.coinbase_unlock_height),
            round.start_time,
        )))
    }

    /// Builds the AIPOW coinbase against the exact parent that the candidate
    /// block extends. Proposal construction must not derive this from a
    /// mutable local tip after it has selected a parent from chain state.
    pub fn build_coinbase_for_parent(
        &self,
        chain_id: u16,
        height: u64,
        round: &RoundInfo,
        tx_fees: Amount,
        parent_hash: NulsHash,
    ) -> nuls_consensus::Result<Option<Transaction>> {
        self.build_coinbase_transaction_for_parent(chain_id, height, round, tx_fees, parent_hash)
    }

    fn verify_block_coinbase(&self, chain_id: u16, block: &Block) -> AipowResult<()> {
        let tx_fees = block
            .transactions
            .iter()
            .filter(|transaction| {
                !transaction.is_coinbase()
                    && !matches!(
                        transaction.tx_type,
                        TxType::EpochTransition | TxType::SlashMiner
                    )
            })
            .try_fold(0u128, |total, transaction| {
                let fee = transaction.fee().map_err(|err| {
                    AipowError::InvalidTransactionPayload(format!(
                        "invalid transaction fee in block: {err}"
                    ))
                })?;
                total.checked_add(fee).ok_or_else(|| {
                    AipowError::InvalidTransactionPayload(
                        "block transaction fee total overflow".to_owned(),
                    )
                })
            })?;
        let round = self.round_for_parent(
            block.header.height,
            block.header.time,
            block.header.parent_hash,
        )?;
        let expected = self.build_coinbase_transaction_for_parent(
            chain_id,
            block.header.height,
            &round,
            tx_fees,
            block.header.parent_hash,
        )?;
        let actual_coinbases = block
            .transactions
            .iter()
            .filter(|transaction| transaction.is_coinbase())
            .collect::<Vec<_>>();
        let coinbase_index = block
            .transactions
            .iter()
            .position(|transaction| transaction.is_coinbase());

        match expected {
            Some(expected_coinbase) => {
                let Some(index) = coinbase_index else {
                    return Err(AipowError::InvalidTransactionPayload(
                        "block is missing expected AIPOW coinbase".to_owned(),
                    ));
                };
                if block.transactions.get(index) != Some(&expected_coinbase)
                    || actual_coinbases.len() != 1
                {
                    return Err(AipowError::InvalidTransactionPayload(
                        "block coinbase does not match AIPOW reward split".to_owned(),
                    ));
                }
                if block.transactions[..index].iter().any(|transaction| {
                    !matches!(
                        transaction.tx_type,
                        TxType::EpochTransition | TxType::SlashMiner
                    )
                }) {
                    return Err(AipowError::InvalidTransactionPayload(
                        "only AIPOW system transactions may precede coinbase".to_owned(),
                    ));
                }
                if block.transactions[index.saturating_add(1)..]
                    .iter()
                    .any(|transaction| {
                        matches!(
                            transaction.tx_type,
                            TxType::EpochTransition | TxType::SlashMiner
                        )
                    })
                {
                    return Err(AipowError::InvalidTransactionPayload(
                        "AIPOW system transactions must precede coinbase".to_owned(),
                    ));
                }
            }
            None => {
                if !actual_coinbases.is_empty() {
                    return Err(AipowError::InvalidTransactionPayload(
                        "block contains unexpected coinbase".to_owned(),
                    ));
                }
            }
        }
        Ok(())
    }

    fn verify_required_system_transactions(&self, chain_id: u16, block: &Block) -> AipowResult<()> {
        let round = self.round_for_parent(
            block.header.height,
            block.header.time,
            block.header.parent_hash,
        )?;
        let expected = self
            .build_system_transactions(chain_id, block.header.height, &round)
            .map_err(AipowError::Consensus)?;
        let actual_system_transactions = block
            .transactions
            .iter()
            .filter(|transaction| {
                matches!(
                    transaction.tx_type,
                    TxType::EpochTransition | TxType::SlashMiner
                )
            })
            .collect::<Vec<_>>();
        if actual_system_transactions.len() == expected.len()
            && actual_system_transactions
                .iter()
                .zip(expected.iter())
                .all(|(actual, expected)| *actual == expected)
        {
            return Ok(());
        }
        let expected_epoch = expected
            .iter()
            .find(|transaction| transaction.tx_type == TxType::EpochTransition);
        let actual_epochs = block
            .transactions
            .iter()
            .filter(|transaction| transaction.tx_type == TxType::EpochTransition)
            .collect::<Vec<_>>();
        match expected_epoch {
            Some(expected_transaction) => {
                if actual_epochs.len() != 1 || actual_epochs[0] != expected_transaction {
                    return Err(AipowError::InvalidTransactionPayload(
                        "required epoch transition transaction is missing or mismatched".to_owned(),
                    ));
                }
            }
            None => {
                if !actual_epochs.is_empty() {
                    return Err(AipowError::InvalidTransactionPayload(
                        "unexpected epoch transition transaction".to_owned(),
                    ));
                }
            }
        }
        Err(AipowError::InvalidTransactionPayload(
            "required AIPOW system transactions are missing or mismatched".to_owned(),
        ))
    }

    fn governance_reward_address(&self, chain_id: ChainId) -> Address {
        self.aipow_config
            .governance_reward_address
            .unwrap_or_else(|| default_aipow_governance_address(chain_id))
    }

    pub fn safety_mode(&self) -> ConsensusSafetyMode {
        self.aipow_config
            .safety_mode(self.miners.active_miner_count())
    }

    /// Selects the next proposer from the current, on-chain candidate set.
    ///
    /// Every eligible miner receives a deterministic lottery value derived
    /// from the parent block. Its verified challenge score is converted to an
    /// integer square-root weight before that value is compared. This keeps
    /// selection deterministic for validators while making a higher verified
    /// score increase, rather than merely reorder, the miner's chance to
    /// produce the next block.
    pub fn select_packer_for_parent(
        &self,
        height: u64,
        parent_hash: NulsHash,
    ) -> AipowResult<AiMiner> {
        if self.safety_mode() == ConsensusSafetyMode::SafeHalt {
            return Err(AipowError::NoActiveMiners);
        }
        let mut miners = self.miners.weighted_active_miners();
        // Epoch transition resets proof scores before the first proof of the
        // new epoch can be included. Keep active miners selectable during
        // that bootstrap window; otherwise every validator returns
        // NoActiveMiners and the chain deadlocks exactly at the boundary.
        if miners.is_empty() && self.epoch_manager.current_epoch().index > 0 {
            miners = self.miners.active_miners();
        }
        if miners.is_empty() {
            return Err(AipowError::NoActiveMiners);
        }

        if self.aipow_config.proposer_selection == AipowProposerSelection::LegacyRoundRobinV1 {
            let index = (height % miners.len() as u64) as usize;
            return Ok(miners[index].clone());
        }

        miners
            .into_iter()
            .map(|miner| {
                let sort_value =
                    canonical_packer_sort_value(&miner.miner_address, height, parent_hash);
                let weighted_sort = u128::from(sort_value) * miner.effective_weight();
                (weighted_sort, miner)
            })
            .max_by(|(left_score, left_miner), (right_score, right_miner)| {
                left_score.cmp(right_score).then_with(|| {
                    // A stable tie-breaker avoids any map-iteration influence
                    // when two weighted lottery values are identical.
                    right_miner
                        .miner_address
                        .as_bytes()
                        .cmp(left_miner.miner_address.as_bytes())
                })
            })
            .map(|(_, miner)| miner)
            .ok_or(AipowError::NoActiveMiners)
    }

    /// Selects a packer against the local engine tip. Producers call this
    /// before building a child block; validators use
    /// `select_packer_for_parent` with the header parent explicitly.
    pub fn select_packer(&self, height: u64) -> AipowResult<AiMiner> {
        self.select_packer_for_parent(height, self.last_confirmed_hash)
    }

    /// Returns the on-chain AIPOW miner scheduled to sign a non-genesis block.
    pub fn expected_block_proposer(&self, height: u64) -> AipowResult<Address> {
        if height == 0 {
            return Err(AipowError::NetworkGenesisBlockNotAllowed);
        }
        self.select_packer(height)
            .map(|miner| miner.packing_address)
    }

    /// As `expected_block_proposer`, but binds scheduling to the explicit
    /// parent supplied by a received header.
    pub fn expected_block_proposer_for_parent(
        &self,
        height: u64,
        parent_hash: NulsHash,
    ) -> AipowResult<Address> {
        if height == 0 {
            return Err(AipowError::NetworkGenesisBlockNotAllowed);
        }
        self.select_packer_for_parent(height, parent_hash)
            .map(|miner| miner.packing_address)
    }

    /// Verifies the domain-separated proposer signature against the scheduled
    /// AIPOW miner. Callers are responsible for evaluating this engine at the
    /// block's parent state when validating a side chain.
    pub fn verify_block_proposer(
        &self,
        context: &BlockSigningContext,
        header: &BlockHeader,
    ) -> AipowResult<()> {
        let expected =
            self.expected_block_proposer_for_parent(header.height, header.parent_hash)?;
        header
            .verify_proposer_signature(context, &expected, &CryptoRegistry::new())
            .map_err(|err| AipowError::BlockProposerVerification(err.to_string()))
    }

    pub fn effective_confirmation_depth(&self, base_depth: u64) -> u64 {
        if self.safety_mode() == ConsensusSafetyMode::Degraded {
            base_depth.saturating_mul(2)
        } else {
            base_depth
        }
    }

    fn round_for_parent(
        &self,
        height: u64,
        timestamp: u64,
        parent_hash: NulsHash,
    ) -> AipowResult<RoundInfo> {
        let member_count = self.miners.active_miner_count();
        let packing_index = self
            .select_packer_for_parent(height, parent_hash)
            .ok()
            .and_then(|selected| {
                self.miners
                    .weighted_active_miners()
                    .iter()
                    .position(|miner| miner.miner_address == selected.miner_address)
            })
            .and_then(|index| u16::try_from(index).ok())
            .unwrap_or(0);
        Ok(RoundInfo {
            index: self.aipow_config.epoch_for_height(height),
            start_time: timestamp,
            end_time: timestamp
                .checked_add(u64::from(self.config.packing_interval_secs))
                .ok_or_else(|| {
                    AipowError::InvalidTransactionPayload(
                        "AIPOW round timestamp overflow".to_owned(),
                    )
                })?,
            member_count,
            packing_index,
            consensus_type: ConsensusType::Aipow,
        })
    }

    fn round_for(&self, height: u64, timestamp: u64) -> AipowResult<RoundInfo> {
        self.round_for_parent(height, timestamp, self.last_confirmed_hash)
    }

    pub fn build_block_extension_for_parent(
        &self,
        height: u64,
        timestamp: u64,
        parent_hash: NulsHash,
    ) -> nuls_consensus::Result<ConsensusBlockData> {
        let round = self.round_for_parent(height, timestamp, parent_hash)?;
        let aipow_compute_score = self
            .select_packer_for_parent(height, parent_hash)
            .map(|miner| miner.compute_score)
            .unwrap_or(0);
        Ok(ConsensusBlockData {
            round_index: round.index as u32,
            consensus_member_count: round.member_count,
            round_start_time: round.start_time,
            slot_index_in_round: round.packing_index,
            aipow_compute_score,
            aipow_service_multiplier_ppm: AIPOW_RESERVED_SERVICE_MULTIPLIER_PPM,
            pbft_commit_vote_count: 0,
            pbft_commit_quorum: 0,
            pbft_validator_set_id: 0,
            poc_round_commitment: None,
        })
    }

    /// Evaluates local packing eligibility against the explicit parent of a
    /// candidate block. This keeps proposer selection, block extension and
    /// coinbase generation on one parent-bound consensus view.
    pub fn should_pack_for_parent(
        &self,
        _chain_id: u16,
        height: u64,
        timestamp: u64,
        parent_hash: NulsHash,
    ) -> nuls_consensus::Result<Option<PackingInfo>> {
        if matches!(
            self.state,
            ConsensusState::Stopped | ConsensusState::SafeHalted
        ) {
            return Ok(None);
        }
        let Some(local_packing_address) = self.config.local_packing_address else {
            return Ok(None);
        };
        let packer = match self.select_packer_for_parent(height, parent_hash) {
            Ok(packer) => packer,
            Err(AipowError::NoActiveMiners) => return Ok(None),
            Err(err) => return Err(err.into()),
        };
        if packer.packing_address != local_packing_address {
            return Ok(None);
        }
        let round = self.round_for_parent(height, timestamp, parent_hash)?;
        Ok(Some(PackingInfo {
            packing_address: packer.packing_address,
            pack_start_time: round.start_time,
            pack_end_time: round.end_time,
            round,
        }))
    }

    fn state_for_safety_mode(&self) -> ConsensusState {
        match self.safety_mode() {
            ConsensusSafetyMode::Normal => ConsensusState::Running,
            ConsensusSafetyMode::Degraded => ConsensusState::Degraded,
            ConsensusSafetyMode::SafeHalt => ConsensusState::SafeHalted,
        }
    }

    fn discover_ai_provider(
        &mut self,
        ctx: &ModuleContext,
        phase: &'static str,
    ) -> nuls_module::Result<()> {
        if self.ai_provider.is_some() {
            return Ok(());
        }
        match ctx.services().get::<AiServiceProviderHandle>() {
            Ok(provider) => {
                self.ai_provider = Some((*provider).clone());
                Ok(())
            }
            Err(err) if self.aipow_config.ai_service_required => Err(ModuleError::Lifecycle {
                module: ModuleId::Consensus,
                phase,
                message: format!("AIPOW requires nuls-ai-service: {err}"),
            }),
            Err(_) => Ok(()),
        }
    }

    fn notify_ai_provider(&self, miner_address: &Address, status: ProviderStatus) {
        if let Some(provider) = &self.ai_provider {
            provider.on_provider_status_changed(miner_address, status);
        }
    }
}

impl Module for AipowEngine {
    fn id(&self) -> ModuleId {
        ModuleId::Consensus
    }

    fn name(&self) -> &str {
        "consensus-aipow"
    }

    fn dependencies(&self) -> Vec<ModuleId> {
        let mut dependencies = vec![
            ModuleId::Storage,
            ModuleId::Ledger,
            ModuleId::Transaction,
            ModuleId::Block,
            ModuleId::Network,
        ];
        if self.aipow_config.ai_service_required {
            dependencies.push(ModuleId::Custom("ai-service".to_owned()));
        }
        dependencies
    }

    fn init(&mut self, ctx: &ModuleContext) -> nuls_module::Result<()> {
        self.config
            .validate()
            .map_err(|err| ModuleError::Lifecycle {
                module: ModuleId::Consensus,
                phase: "init",
                message: err.to_string(),
            })?;
        self.discover_ai_provider(ctx, "init")?;
        self.state = ConsensusState::Syncing;
        Ok(())
    }

    fn start(&mut self, _ctx: &ModuleContext) -> nuls_module::Result<()> {
        self.state = self.state_for_safety_mode();
        Ok(())
    }

    fn on_dependencies_ready(&mut self, ctx: &ModuleContext) -> nuls_module::Result<()> {
        self.discover_ai_provider(ctx, "on_dependencies_ready")?;
        for miner in self.miners.active_miners() {
            self.notify_ai_provider(&miner.miner_address, ProviderStatus::Active);
        }
        Ok(())
    }

    fn stop(&mut self) -> nuls_module::Result<()> {
        self.state = ConsensusState::Stopped;
        Ok(())
    }
}

impl ConsensusEngine for AipowEngine {
    fn consensus_type(&self) -> ConsensusType {
        ConsensusType::Aipow
    }

    fn should_pack(
        &self,
        _chain_id: u16,
        height: u64,
        timestamp: u64,
    ) -> nuls_consensus::Result<Option<PackingInfo>> {
        self.should_pack_for_parent(_chain_id, height, timestamp, self.last_confirmed_hash)
    }

    fn build_block_extension(
        &self,
        _chain_id: u16,
        height: u64,
        timestamp: u64,
    ) -> nuls_consensus::Result<ConsensusBlockData> {
        self.build_block_extension_for_parent(height, timestamp, self.last_confirmed_hash)
    }

    fn build_coinbase(
        &self,
        chain_id: u16,
        height: u64,
        round: &RoundInfo,
        tx_fees: Amount,
    ) -> nuls_consensus::Result<Option<Transaction>> {
        self.build_coinbase_transaction_for_parent(
            chain_id,
            height,
            round,
            tx_fees,
            self.last_confirmed_hash,
        )
    }

    fn build_system_transactions(
        &self,
        chain_id: u16,
        height: u64,
        round: &RoundInfo,
    ) -> nuls_consensus::Result<Vec<Transaction>> {
        let chain_id = ChainId::new(chain_id)
            .map_err(|err| ConsensusError::InvalidConfig(format!("invalid chain_id: {err}")))?;
        let mut transactions = Vec::new();
        if let Some(data) = self.build_epoch_transition_data(height)? {
            transactions.push(epoch_transition_transaction(
                chain_id,
                data,
                height,
                round.start_time,
            ));
        }
        for event in &self.pending_slash_events {
            transactions.push(self.build_slash_miner_system_transaction_from_event(
                chain_id,
                event,
                round.start_time,
            )?);
        }
        Ok(transactions)
    }

    fn get_system_tx_types(&self, _height: u64) -> Vec<u16> {
        if self.safety_mode() == ConsensusSafetyMode::SafeHalt {
            return vec![nuls_core::protocol::tx_type::REGISTER_AI_MINER];
        }
        AIPOW_CONSENSUS_TX_TYPES.to_vec()
    }

    fn verify_block_header(
        &self,
        _chain_id: u16,
        header: &BlockHeader,
    ) -> nuls_consensus::Result<()> {
        let expected = self
            .build_block_extension_for_parent(header.height, header.time, header.parent_hash)?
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
                "expected AIPOW round={} members={} start={} slot={} compute_score={} reserved_multiplier_ppm={}, got round={} members={} start={} slot={} compute_score={} reserved_multiplier_ppm={}",
                expected.round_index,
                expected.consensus_member_count,
                expected.round_start_time,
                expected.slot_index_in_round,
                expected.aipow_compute_score,
                expected.aipow_service_multiplier_ppm,
                actual.round_index,
                actual.consensus_member_count,
                actual.round_start_time,
                actual.slot_index_in_round,
                actual.aipow_compute_score,
                actual.aipow_service_multiplier_ppm
            )));
        }
        Ok(())
    }

    fn fork_choice_weight(
        &self,
        _chain_id: u16,
        block: &Block,
    ) -> nuls_consensus::Result<ConsensusForkChoiceWeight> {
        Ok(ConsensusForkChoiceWeight::aipow_compute(
            block.header.extension.aipow_compute_score,
        ))
    }

    fn receive_block(&mut self, chain_id: u16, block: &Block) -> nuls_consensus::Result<()> {
        self.verify_required_system_transactions(chain_id, block)?;
        self.verify_block_coinbase(chain_id, block)?;
        self.apply_consensus_transactions(chain_id, block)?;
        self.prune_replay_tracking(block.header.height);
        self.last_confirmed_height = block.header.height;
        self.last_confirmed_hash = block.hash();
        Ok(())
    }

    fn rollback_block(&mut self, _chain_id: u16, block: &Block) -> nuls_consensus::Result<()> {
        self.restore_retention_before_rollback(block.header.height)?;
        self.rollback_consensus_transactions(block)?;
        if self.last_confirmed_height == block.header.height {
            self.last_confirmed_height = block.header.height.saturating_sub(1);
            self.last_confirmed_hash = block.header.parent_hash;
        }
        Ok(())
    }

    fn get_current_round(&self) -> nuls_consensus::Result<RoundInfo> {
        self.round_for(self.last_confirmed_height, 0)
            .map_err(ConsensusError::from)
    }

    fn get_packer_info(&self) -> nuls_consensus::Result<Option<PackerInfo>> {
        let Some(local_packing_address) = self.config.local_packing_address else {
            return Ok(None);
        };
        let Some(miner) = self
            .miners
            .get_miner_by_packing_addr(&local_packing_address)
        else {
            return Ok(None);
        };
        if miner.status != MinerStatus::Active {
            return Ok(None);
        }
        let round = self.get_current_round()?;
        Ok(Some(PackerInfo {
            packing_address: local_packing_address,
            pack_start_time: round.start_time,
            pack_end_time: round.end_time,
        }))
    }

    fn get_consensus_status(&self) -> nuls_consensus::Result<ConsensusStatus> {
        Ok(ConsensusStatus {
            consensus_type: ConsensusType::Aipow,
            state: self.state,
            current_round: self.get_current_round()?,
            active_member_count: self.miners.active_miner_count(),
            safety_mode: self.safety_mode(),
            last_confirmed_height: self.last_confirmed_height,
            last_confirmed_hash: self.last_confirmed_hash,
        })
    }

    fn report_yellow_card(
        &mut self,
        _chain_id: u16,
        address: &Address,
        _height: u64,
        reason: PenaltyReason,
    ) -> nuls_consensus::Result<Option<Transaction>> {
        if matches!(reason, PenaltyReason::ComputeChallengeFailed { .. }) {
            self.miners
                .set_miner_status(address, MinerStatus::Suspended)?;
            self.notify_ai_provider(address, ProviderStatus::Suspended);
        }
        Ok(None)
    }

    fn report_red_card(
        &mut self,
        _chain_id: u16,
        address: &Address,
        height: u64,
        reason: PenaltyReason,
    ) -> nuls_consensus::Result<Option<Transaction>> {
        self.queue_slash_event(pending_slash_event(address, height, &reason, 100))?;
        Ok(None)
    }

    fn consensus_specific_tx_types(&self) -> Vec<u16> {
        AIPOW_CONSENSUS_TX_TYPES.to_vec()
    }
}

pub fn register_with_registry(registry: &mut ConsensusEngineRegistry) {
    AipowEngine::register_with_registry(registry);
}

pub fn isqrt(value: u128) -> u128 {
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

/// Derives the deterministic lottery input used for one AIPOW packing slot.
/// The parent hash domain-separates this experimental lottery, but it is
/// proposer-controlled and is not an unbiased production election beacon.
/// Production admission also requires an independently reviewed election and
/// timeout protocol. The score multiplication is bounded to `u128`.
fn canonical_packer_sort_value(miner_address: &Address, height: u64, parent_hash: NulsHash) -> u64 {
    let mut bytes = Vec::with_capacity(32 + miner_address.as_bytes().len() + 8 + NulsHash::LENGTH);
    bytes.extend_from_slice(b"nuls-mars:aipow:packer-selection-v1");
    bytes.extend_from_slice(miner_address.as_bytes());
    height.encode(&mut bytes);
    parent_hash.encode(&mut bytes);
    let hash = NulsHash::digest(bytes);
    let mut sort_bytes = [0u8; 8];
    sort_bytes.copy_from_slice(&hash.as_bytes()[..8]);
    u64::from_le_bytes(sort_bytes)
}

pub fn default_aipow_governance_address(chain_id: ChainId) -> Address {
    Address::from_public_key(
        chain_id,
        AddressType::System,
        CryptoSuite::PqStandard,
        b"nuls-mars:aipow-governance-fund",
    )
}

fn penalty_reason_code(reason: &PenaltyReason) -> u8 {
    match reason {
        PenaltyReason::MissedBlock => 1,
        PenaltyReason::ConsecutiveFork { .. } => 2,
        PenaltyReason::DoubleSign => 3,
        PenaltyReason::CreditBelowThreshold => 4,
        PenaltyReason::YellowCardAccumulated { .. } => 5,
        PenaltyReason::ComputeChallengeFailed { .. } => 6,
        PenaltyReason::FraudulentComputeProof => 7,
        PenaltyReason::ExtendedOffline { .. } => 8,
        PenaltyReason::ByzantineBehavior { .. } => 9,
        PenaltyReason::VrfAttestationAbsent { .. } => 10,
    }
}

fn is_compute_proof_fraud_error(error: &AipowError) -> bool {
    matches!(
        error,
        AipowError::InvalidComputeScore(_)
            | AipowError::ComputeProofResultMismatch
            | AipowError::InvalidTransactionPayload(_)
    )
}

fn pending_slash_event(
    address: &Address,
    height: u64,
    reason: &PenaltyReason,
    slash_ratio_percent: u8,
) -> PendingSlashEvent {
    PendingSlashEvent {
        miner_address: *address,
        height,
        reason_code: penalty_reason_code(reason),
        slash_ratio_percent,
        evidence_hash: slash_evidence_hash(address, height, reason),
    }
}

fn slash_evidence_hash(address: &Address, height: u64, reason: &PenaltyReason) -> NulsHash {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"aipow-slash-evidence-v1");
    bytes.extend_from_slice(address.as_bytes());
    height.encode(&mut bytes);
    penalty_reason_code(reason).encode(&mut bytes);
    match reason {
        PenaltyReason::MissedBlock => {}
        PenaltyReason::ConsecutiveFork { fork_count } => {
            fork_count.encode(&mut bytes);
        }
        PenaltyReason::DoubleSign => {}
        PenaltyReason::CreditBelowThreshold => {}
        PenaltyReason::YellowCardAccumulated { count } => {
            count.encode(&mut bytes);
        }
        PenaltyReason::ComputeChallengeFailed { fail_count } => {
            fail_count.encode(&mut bytes);
        }
        PenaltyReason::FraudulentComputeProof => {}
        PenaltyReason::VrfAttestationAbsent { missed_count } => {
            missed_count.encode(&mut bytes);
        }
        PenaltyReason::ExtendedOffline { duration_secs } => {
            duration_secs.encode(&mut bytes);
        }
        PenaltyReason::ByzantineBehavior { description } => {
            write_var_bytes(&mut bytes, description.as_bytes());
        }
    }
    NulsHash::digest(bytes)
}

fn provider_status_for_miner_status(status: MinerStatus) -> ProviderStatus {
    match status {
        MinerStatus::Registering => ProviderStatus::Registering,
        MinerStatus::Active => ProviderStatus::Active,
        MinerStatus::Suspended => ProviderStatus::Suspended,
        MinerStatus::Stopped => ProviderStatus::Stopped,
    }
}

fn ratio_amount(amount: u128, ratio_percent: u8) -> u128 {
    // Every caller validates percent <= 100. Dividing first avoids silently
    // clipping a valid u128 amount before applying the percentage.
    debug_assert!(ratio_percent <= 100);
    let ratio = u128::from(ratio_percent);
    (amount / 100) * ratio + ((amount % 100) * ratio) / 100
}

fn proportional_amount(amount: u128, weight: u128, total_weight: u128) -> AipowResult<u128> {
    if total_weight == 0 || weight > total_weight {
        return Err(AipowError::InvalidTransactionPayload(
            "invalid reward weight".to_owned(),
        ));
    }
    if let Some(product) = amount.checked_mul(weight) {
        return Ok(product / total_weight);
    }
    // Exact binary division of the 256-bit product without an overflowing
    // intermediate or an extra numeric dependency. At each bit, remainder is
    // below total_weight and quotient <= the processed prefix of amount.
    let mut quotient = 0u128;
    let mut remainder = 0u128;
    for bit in (0..128).rev() {
        let mut carry = 0u128;
        if remainder >= total_weight - remainder {
            remainder -= total_weight - remainder;
            carry = 1;
        } else {
            remainder += remainder;
        }
        if (amount >> bit) & 1 != 0 {
            if remainder >= total_weight - weight {
                remainder -= total_weight - weight;
                carry += 1;
            } else {
                remainder += weight;
            }
        }
        quotient = quotient
            .checked_mul(2)
            .and_then(|value| value.checked_add(carry))
            .ok_or_else(|| {
                AipowError::InvalidTransactionPayload(
                    "weighted reward quotient overflow".to_owned(),
                )
            })?;
    }
    Ok(quotient)
}

fn push_positive_output(outputs: &mut Vec<CoinTo>, address: Address, amount: u128) {
    if amount > 0 {
        outputs.push(CoinTo { address, amount });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nuls_ai_service::{
        AiServiceModule, InferenceEngineType, ModelCapability, ModelRegistration,
    };
    use nuls_consensus::{
        AIPOW_EPOCH_HEIGHT, DEFAULT_COINBASE_UNLOCK_HEIGHT, DEFAULT_PACKING_INTERVAL_SECS,
    };
    use nuls_core::{AddressType, ChainId, CryptoSuite};
    use nuls_crypto::{Ed25519Engine, KeyPair};
    use nuls_module::ServiceRegistry;
    use std::sync::Arc;

    #[cfg(any(feature = "rfc9381-experimental", feature = "ethash-light-candidate"))]
    fn hex_array<const N: usize>(value: &str) -> [u8; N] {
        assert_eq!(value.len(), N * 2, "unexpected fixed hex length");
        let mut bytes = [0u8; N];
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
                .expect("test vector must contain valid hex");
        }
        bytes
    }

    #[derive(Default)]
    struct CallRecordingProvider;

    impl nuls_ai_service::AiServiceProvider for CallRecordingProvider {
        fn has_active_model(&self, _provider_address: &Address) -> bool {
            true
        }

        fn get_provider_models(
            &self,
            _provider_address: &Address,
        ) -> Vec<nuls_ai_service::ModelId> {
            Vec::new()
        }

        fn online_model_count(&self, _provider_address: &Address) -> usize {
            0
        }

        fn on_provider_status_changed(
            &self,
            _provider_address: &Address,
            _status: nuls_ai_service::ProviderStatus,
        ) {
        }

        fn get_available_energy(&self, _address: &Address) -> u64 {
            0
        }

        fn current_service_epoch(&self) -> u64 {
            0
        }
    }

    fn address(seed: u8) -> Address {
        Address::from_public_key(
            ChainId::new(1).unwrap(),
            AddressType::External,
            CryptoSuite::PqStandard,
            [seed; 32],
        )
    }

    fn key(seed: u8) -> KeyPair {
        KeyPair::from_ed25519_seed([seed; 32])
    }

    fn test_block(height: u64, transactions: Vec<Transaction>) -> Block {
        Block {
            header: BlockHeader {
                parent_hash: if height == 1 {
                    NulsHash::default()
                } else {
                    NulsHash::digest(height.saturating_sub(1).to_le_bytes())
                },
                merkle_hash: NulsHash::default(),
                state_root: NulsHash::default(),
                time: height,
                height,
                tx_count: transactions.len() as u32,
                extension: Default::default(),
                signature: None,
            },
            transactions,
        }
    }

    fn miner(seed: u8, deposit: u128, compute_score: u64) -> AiMiner {
        let mut miner = AiMiner::new(
            address(seed),
            address(seed.wrapping_add(40)),
            address(seed.wrapping_add(80)),
            deposit,
            NulsHash::digest([seed; 8]),
            1,
            GpuDeclaration::new("H100", 1, 80, 98_900, 50_000),
            "https://miner.example",
        );
        miner.status = MinerStatus::Active;
        miner.compute_score = compute_score;
        miner
    }

    fn engine_config() -> ConsensusConfig {
        ConsensusConfig {
            packing_interval_secs: DEFAULT_PACKING_INTERVAL_SECS,
            ..ConsensusConfig::default()
        }
    }

    fn optional_ai_engine_config() -> ConsensusConfig {
        let mut config = engine_config();
        config
            .aipow
            .as_mut()
            .expect("default config contains AIPOW config")
            .ai_service_required = false;
        config
    }

    fn genesis_miner(seed: u8, deposit: u128, compute_score: u64) -> AipowGenesisMinerConfig {
        AipowGenesisMinerConfig {
            miner_address: address(seed),
            packing_address: address(seed.wrapping_add(40)),
            reward_address: address(seed.wrapping_add(80)),
            deposit,
            compute_score,
            gpu_model: "H100".to_owned(),
            gpu_count: 1,
            vram_gb: 80,
            declared_tflops_fp16_x100: 98_900,
            declared_tflops_fp32_x100: 50_000,
            rpc_endpoint: "https://miner.example".to_owned(),
            vrf_public_key: None,
        }
    }

    fn online_model(provider: &Address, name: &str) -> ModelRegistration {
        ModelRegistration::new(
            provider,
            name,
            "llama",
            "70b",
            vec![ModelCapability::TextGeneration],
            InferenceEngineType::Ollama,
            "http://127.0.0.1:11434",
            100,
        )
        .online()
    }

    #[test]
    fn gpu_tier_is_derived_from_integer_tflops_claim() {
        assert_eq!(GpuTier::from_fp16_tflops_x100(4_999), GpuTier::Entry);
        assert_eq!(GpuTier::from_fp16_tflops_x100(5_000), GpuTier::Mid);
        assert_eq!(GpuTier::from_fp16_tflops_x100(15_000), GpuTier::High);
        assert_eq!(GpuTier::from_fp16_tflops_x100(40_000), GpuTier::Ultra);
    }

    #[test]
    fn miner_manager_rejects_bad_deposit_duplicates_and_packing_reuse() {
        let config = AipowConsensusConfig::default();
        let mut manager = MinerManager::new(&config);

        assert_eq!(
            manager
                .register_miner(miner(1, config.miner_deposit_min - 1, 100))
                .unwrap_err(),
            AipowError::InvalidDeposit {
                actual: config.miner_deposit_min - 1,
                min: config.miner_deposit_min,
                max: DEFAULT_MINER_DEPOSIT_MAX
            }
        );

        let first = miner(1, config.miner_deposit_min, 100);
        manager.register_miner(first.clone()).unwrap();
        assert_eq!(
            manager.register_miner(first.clone()).unwrap_err(),
            AipowError::MinerAlreadyRegistered
        );

        let mut reused_packing = miner(2, config.miner_deposit_min, 100);
        reused_packing.packing_address = first.packing_address;
        assert_eq!(
            manager.register_miner(reused_packing).unwrap_err(),
            AipowError::PackingAddressInUse
        );
    }

    #[test]
    fn vrf_public_key_registration_is_versioned_and_unique() {
        let config = AipowConsensusConfig::default();
        let data = RegisterAiMinerData {
            miner_address: address(11),
            packing_address: address(51),
            reward_address: address(91),
            deposit: config.miner_deposit_min,
            declared_gpu: GpuDeclaration::new("H100", 1, 80, 98_900, 50_000),
            rpc_endpoint: "https://miner.example".to_owned(),
            vrf_public_key: None,
        };

        // The original registration payload ended after rpc_endpoint. New
        // decoders retain replay compatibility with those historical bytes.
        let mut legacy_wire = data.to_bytes();
        assert_eq!(legacy_wire.pop(), Some(0));
        assert_eq!(
            RegisterAiMinerData::decode_tx_data(&legacy_wire).unwrap(),
            data
        );

        assert!(matches!(
            data.validate_for_vrf_mode(AipowVrfMode::Rfc9381Ed25519Ell2),
            Err(AipowError::InvalidTransactionPayload(message))
                if message.contains("vrf_public_key")
        ));

        let mut registered = data.clone();
        registered.vrf_public_key = Some([7; 32]);
        assert_eq!(
            RegisterAiMinerData::decode_tx_data(&registered.to_bytes()).unwrap(),
            registered
        );
        registered
            .validate_for_vrf_mode(AipowVrfMode::Rfc9381Ed25519Ell2)
            .unwrap();

        let mut manager = MinerManager::new(&config);
        manager
            .register_miner(registered.to_miner(NulsHash::digest(b"first"), 1))
            .unwrap();
        let mut duplicate = registered.to_miner(NulsHash::digest(b"second"), 2);
        duplicate.miner_address = address(12);
        duplicate.packing_address = address(52);
        assert_eq!(
            manager.register_miner(duplicate).unwrap_err(),
            AipowError::VrfPublicKeyInUse
        );
    }

    #[test]
    fn rfc9381_alpha_and_beacon_depend_only_on_challenge_and_key_bearing_set() {
        let challenge = NulsHash::digest(b"rfc9381-canonical-challenge");
        let mut eligible_miners = vec![miner(1, 100_000, 100), miner(2, 100_000, 200)];
        eligible_miners[0].vrf_public_key = Some([11; 32]);
        eligible_miners[1].vrf_public_key = Some([12; 32]);
        let eligible_root = rfc9381_eligible_miners_root(&eligible_miners).unwrap();

        let base = SubmitComputeProofData::new(
            challenge,
            address(1),
            40_000,
            1_500,
            11,
            NulsHash::digest(b"base-gpu-claim"),
        );
        let mut expected_alpha_preimage = b"aipow-rfc9381-ed25519-ell2-alpha-v2".to_vec();
        expected_alpha_preimage.extend_from_slice(challenge.as_bytes());
        expected_alpha_preimage.extend_from_slice(eligible_root.as_bytes());
        assert_eq!(
            canonical_rfc9381_vrf_alpha(&challenge, &eligible_root),
            NulsHash::digest(expected_alpha_preimage)
        );
        let timestamp_variant = SubmitComputeProofData::new(
            challenge,
            address(1),
            40_000,
            1_500,
            12,
            NulsHash::digest(b"base-gpu-claim"),
        );
        let result_variant = SubmitComputeProofData::new(
            challenge,
            address(1),
            41_000,
            1_500,
            11,
            NulsHash::digest(b"base-gpu-claim"),
        );
        let miner_payload_variant = SubmitComputeProofData::new(
            challenge,
            address(9),
            99_000,
            777,
            88,
            NulsHash::digest(b"different-gpu-claim"),
        );
        let mut checkpoint_variant = base.clone();
        checkpoint_variant.checkpoints[0].state_hash =
            NulsHash::digest(b"different-checkpoint-state");
        checkpoint_variant.proof_id = canonical_compute_proof_id(
            &checkpoint_variant.challenge_id,
            &checkpoint_variant.miner_address,
            &checkpoint_variant.result_hash,
            checkpoint_variant.proof_timestamp,
            &checkpoint_variant.gpu_claim_hash,
            &compute_proof_checkpoint_root(&checkpoint_variant.checkpoints),
        );

        for variant in [
            &timestamp_variant,
            &result_variant,
            &miner_payload_variant,
            &checkpoint_variant,
        ] {
            assert_ne!(variant.proof_id, base.proof_id);
            let base_alpha = canonical_rfc9381_vrf_alpha(&base.challenge_id, &eligible_root);
            let variant_alpha = canonical_rfc9381_vrf_alpha(&variant.challenge_id, &eligible_root);
            assert_eq!(variant_alpha, base_alpha);
            assert_eq!(
                vrf_selection_index(&variant_alpha, eligible_miners.len()),
                vrf_selection_index(&base_alpha, eligible_miners.len())
            );
        }

        let different_challenge = SubmitComputeProofData::new(
            NulsHash::digest(b"different-canonical-challenge"),
            base.miner_address,
            base.compute_score,
            base.computation_time_ms,
            base.proof_timestamp,
            base.gpu_claim_hash,
        );
        assert_ne!(
            canonical_rfc9381_vrf_alpha(&different_challenge.challenge_id, &eligible_root),
            canonical_rfc9381_vrf_alpha(&base.challenge_id, &eligible_root)
        );

        eligible_miners[1].vrf_public_key = Some([13; 32]);
        let different_root = rfc9381_eligible_miners_root(&eligible_miners).unwrap();
        assert_ne!(different_root, eligible_root);
        assert_ne!(
            canonical_rfc9381_vrf_alpha(&base.challenge_id, &different_root),
            canonical_rfc9381_vrf_alpha(&base.challenge_id, &eligible_root)
        );
    }

    #[test]
    fn rfc9381_observer_subject_still_binds_full_compute_proof_identity() {
        let challenge = NulsHash::digest(b"rfc9381-observer-binding-challenge");
        let root = NulsHash::digest(b"rfc9381-observer-binding-root");
        let base = SubmitComputeProofData::new(
            challenge,
            address(1),
            40_000,
            1_500,
            11,
            NulsHash::digest(b"base-gpu-claim"),
        );
        let timestamp_variant = SubmitComputeProofData::new(
            challenge,
            address(1),
            40_000,
            1_500,
            12,
            NulsHash::digest(b"base-gpu-claim"),
        );
        let result_variant = SubmitComputeProofData::new(
            challenge,
            address(1),
            41_000,
            1_500,
            11,
            NulsHash::digest(b"base-gpu-claim"),
        );
        let miner_payload_variant = SubmitComputeProofData::new(
            challenge,
            address(9),
            99_000,
            777,
            88,
            NulsHash::digest(b"different-gpu-claim"),
        );
        let mut checkpoint_variant = base.clone();
        checkpoint_variant.checkpoints[0].state_hash =
            NulsHash::digest(b"different-checkpoint-state");
        checkpoint_variant.proof_id = canonical_compute_proof_id(
            &checkpoint_variant.challenge_id,
            &checkpoint_variant.miner_address,
            &checkpoint_variant.result_hash,
            checkpoint_variant.proof_timestamp,
            &checkpoint_variant.gpu_claim_hash,
            &compute_proof_checkpoint_root(&checkpoint_variant.checkpoints),
        );

        let observer_key = key(51);
        let selection = Rfc9381VrfSelectionProof {
            beacon_miner_address: address(1),
            eligible_miners_root: root,
            alpha: canonical_rfc9381_vrf_alpha(&base.challenge_id, &root),
            beacon_index: 0,
            vrf_proof: [1; RFC9381_ED25519_ELL2_PROOF_LEN],
            vrf_output: [2; RFC9381_ED25519_ELL2_OUTPUT_LEN],
            observer_index: 1,
            observer_address: observer_key.address(ChainId::new(1).unwrap()),
            observer_signature: CryptoRegistry::new()
                .sign(&observer_key, b"placeholder")
                .unwrap(),
        };

        let base_alpha = canonical_rfc9381_vrf_alpha(&base.challenge_id, &root);
        let base_subject = rfc9381_observer_attestation_subject(&base, &selection);
        for variant in [
            &timestamp_variant,
            &result_variant,
            &miner_payload_variant,
            &checkpoint_variant,
        ] {
            assert_eq!(
                canonical_rfc9381_vrf_alpha(&variant.challenge_id, &root),
                base_alpha
            );
            assert_ne!(variant.proof_id, base.proof_id);
            assert_ne!(
                rfc9381_observer_attestation_subject(variant, &selection),
                base_subject
            );
        }
    }

    #[test]
    fn active_consensus_primitives_expose_fail_closed_production_availability() {
        let work = active_aipow_work_algorithm_availability();
        assert_eq!(
            work,
            ConsensusPrimitiveAvailability::Experimental {
                implementation_id: "sha3-256-v1"
            }
        );
        assert!(!work.is_production_approved());
        assert_eq!(
            ensure_active_aipow_work_algorithm_production_approved().unwrap_err(),
            AipowError::ProductionPrimitiveNotApproved {
                primitive: "aipow-work-algorithm",
                availability: work,
            }
        );

        let verifier = rfc9381_verifier_availability();
        let expected_verifier = if cfg!(feature = "rfc9381-experimental") {
            ConsensusPrimitiveAvailability::Experimental {
                implementation_id: "vrf-rfc9381-0.0.7-ed25519-ell2",
            }
        } else {
            ConsensusPrimitiveAvailability::Unavailable
        };
        assert_eq!(verifier, expected_verifier);
        assert!(!verifier.is_production_approved());
        assert_eq!(
            ensure_rfc9381_verifier_production_approved().unwrap_err(),
            AipowError::ProductionPrimitiveNotApproved {
                primitive: "rfc9381-ed25519-ell2-verifier",
                availability: verifier,
            }
        );
    }

    #[test]
    fn rfc9381_mode_fails_closed_until_an_audited_verifier_is_linked() {
        let mut config = optional_ai_engine_config();
        config.aipow.as_mut().unwrap().vrf_mode = AipowVrfMode::Rfc9381Ed25519Ell2;
        let chain_id = ChainId::new(1).unwrap();
        let observer_key = key(51);
        let mut active_miner = AiMiner::new(
            address(1),
            observer_key.address(chain_id),
            address(81),
            config.aipow_config().miner_deposit_min,
            NulsHash::digest(b"rfc9381-fail-closed-miner"),
            1,
            GpuDeclaration::new("H100", 1, 80, 98_900, 50_000),
            "https://miner.example",
        );
        active_miner.status = MinerStatus::Active;
        active_miner.compute_score = 100;
        active_miner.vrf_public_key = Some([1; 32]);
        let mut engine = AipowEngine::new(config).unwrap();
        engine
            .miners_mut()
            .register_miner(active_miner.clone())
            .unwrap();
        let mut proof = SubmitComputeProofData::new(
            NulsHash::digest(b"rfc9381-gate"),
            active_miner.miner_address,
            40_000,
            1_500,
            11,
            canonical_gpu_claim_hash(&active_miner.declared_gpu),
        );
        let active_miners = engine.miners().active_miners();
        let root = rfc9381_eligible_miners_root(&active_miners).unwrap();
        let alpha = canonical_rfc9381_vrf_alpha(&proof.challenge_id, &root);
        let mut selection = Rfc9381VrfSelectionProof {
            beacon_miner_address: active_miner.miner_address,
            eligible_miners_root: root,
            alpha,
            beacon_index: 0,
            vrf_proof: [0; RFC9381_ED25519_ELL2_PROOF_LEN],
            vrf_output: [0; RFC9381_ED25519_ELL2_OUTPUT_LEN],
            observer_index: 0,
            observer_address: active_miner.packing_address,
            observer_signature: CryptoRegistry::new()
                .sign(&observer_key, b"placeholder")
                .unwrap(),
        };
        selection.observer_signature = CryptoRegistry::new()
            .sign(
                &observer_key,
                selection.observer_attestation_subject(&proof).as_bytes(),
            )
            .unwrap();
        proof = proof.with_rfc9381_vrf_selection(selection);

        let error = engine.validate_compute_proof(&proof).unwrap_err();
        if rfc9381_verifier_is_experimental() {
            assert_eq!(error, AipowError::Rfc9381VrfProofInvalid);
        } else {
            assert_eq!(error, AipowError::Rfc9381VrfVerifierUnavailable);
        }
    }

    #[test]
    fn challenge_bound_work_proof_derives_score_and_rejects_tampering() {
        let mut config = optional_ai_engine_config();
        let aipow = config.aipow.as_mut().unwrap();
        aipow.require_work_proof = true;
        aipow.work_difficulty_bits = 4;
        aipow.work_min_difficulty_bits = 4;
        aipow.work_score_per_proof = 500;
        let mut engine = AipowEngine::new(config).unwrap();
        let active_miner = miner(7, AipowConsensusConfig::default().miner_deposit_min, 100);
        engine
            .miners_mut()
            .register_miner(active_miner.clone())
            .unwrap();
        let mut proof = SubmitComputeProofData::new(
            NulsHash::digest(b"work-proof-challenge"),
            active_miner.miner_address,
            500,
            1_500,
            11,
            canonical_gpu_claim_hash(&active_miner.declared_gpu),
        );
        let work_proof = AipowWorkProof::mine(&proof, 4, 0, 100_000)
            .expect("test work target should be found quickly");
        assert!(meets_aipow_work_difficulty(&work_proof.work_hash, 4));
        proof = proof.with_work_proof(work_proof);
        assert_eq!(
            SubmitComputeProofData::decode_tx_data(&proof.to_bytes()).unwrap(),
            proof
        );
        engine.validate_compute_proof(&proof).unwrap();

        let mut tampered = proof.clone();
        tampered.work_proof.as_mut().unwrap().nonce ^= 1;
        assert_eq!(
            engine.validate_compute_proof(&tampered).unwrap_err(),
            AipowError::AipowWorkProofHashMismatch
        );

        let mut self_reported_score = proof.clone();
        self_reported_score.compute_score = 501;
        self_reported_score.result_hash = canonical_compute_proof_result_hash(
            &self_reported_score.challenge_id,
            &self_reported_score.miner_address,
            self_reported_score.compute_score,
            self_reported_score.computation_time_ms,
            &self_reported_score.gpu_claim_hash,
        );
        self_reported_score.checkpoints = canonical_compute_proof_checkpoints(
            &self_reported_score.challenge_id,
            &self_reported_score.miner_address,
            &self_reported_score.result_hash,
            DEFAULT_COMPUTE_PROOF_CHECKPOINTS,
        );
        self_reported_score.proof_id = canonical_compute_proof_id(
            &self_reported_score.challenge_id,
            &self_reported_score.miner_address,
            &self_reported_score.result_hash,
            self_reported_score.proof_timestamp,
            &self_reported_score.gpu_claim_hash,
            &compute_proof_checkpoint_root(&self_reported_score.checkpoints),
        );
        assert_eq!(
            engine
                .validate_compute_proof(&self_reported_score)
                .unwrap_err(),
            AipowError::InvalidTransactionPayload(
                "compute_score 501 does not match configured work_score_per_proof 500".to_owned()
            )
        );
    }

    #[cfg(feature = "ethash-light-candidate")]
    #[test]
    fn ethash_light_candidate_is_deterministic_bounded_and_not_consensus_work() {
        let gpu = GpuDeclaration::new("candidate-gpu", 1, 16, 1_000, 500);
        let proof = SubmitComputeProofData::new(
            NulsHash::digest(b"ethash-light-candidate-challenge"),
            address(17),
            1,
            1_500,
            42,
            canonical_gpu_claim_hash(&gpu),
        );
        let verifier = EthashLightCandidateVerifier::new(0).unwrap();
        assert_eq!(verifier.cache_bytes(), ethash::get_cache_size(0));
        assert_eq!(verifier.full_dataset_bytes(), ethash::get_full_size(0));

        let reference_address = Address::from_public_key_hash(
            ChainId::new(1).unwrap(),
            AddressType::External,
            CryptoSuite::Ed25519,
            [0x42; NulsHash::LENGTH],
        );
        let reference_proof = SubmitComputeProofData::new(
            NulsHash::digest(b"nuls-mars:aipow:ethash-light-benchmark:challenge:v1"),
            reference_address,
            1,
            1,
            1,
            NulsHash::digest(b"nuls-mars:aipow:ethash-light-benchmark:gpu-claim:v1"),
        );
        assert_eq!(
            canonical_ethash_light_candidate_header(&reference_proof, 0),
            NulsHash::from_bytes(hex_array(
                "9f1fd0bd8aaed1267de6dce27b10551006c57310f6708146f547e8910cfacda4"
            ))
        );
        assert_eq!(
            verifier.evaluate(&reference_proof, 0),
            EthashLightCandidateProof {
                dag_epoch: 0,
                nonce: 0,
                mix_hash: NulsHash::from_bytes(hex_array(
                    "122899bfda683f6da5887aefab2bd5fac8e43aa7fd540f14b95f13e211926c86"
                )),
                work_hash: NulsHash::from_bytes(hex_array(
                    "fcbd8969373c48a5dc79c9362a67a466444bd7d645cc00242781dbb9b191caa7"
                )),
            }
        );

        let candidate = verifier.evaluate(&proof, 7);
        verifier.validate(&proof, &candidate).unwrap();

        let mut tampered = candidate.clone();
        tampered.dag_epoch = 1;
        assert!(matches!(
            verifier.validate(&proof, &tampered),
            Err(AipowError::InvalidTransactionPayload(message))
                if message.contains("epoch does not match")
        ));
        assert!(matches!(
            EthashLightCandidateVerifier::new(MAX_ETHASH_LIGHT_CANDIDATE_EPOCH + 1),
            Err(AipowError::InvalidTransactionPayload(message)) if message.contains("exceeds maximum")
        ));
    }

    #[test]
    fn work_retarget_uses_integer_deadband_step_and_bounds() {
        assert_eq!(
            retarget_aipow_work_difficulty(20, 100, 1, 100, 8, 30, 2).unwrap(),
            20
        );
        assert_eq!(
            retarget_aipow_work_difficulty(20, 200, 1, 100, 8, 30, 2).unwrap(),
            21
        );
        assert_eq!(
            retarget_aipow_work_difficulty(20, 800, 1, 100, 8, 30, 2).unwrap(),
            22
        );
        assert_eq!(
            retarget_aipow_work_difficulty(20, 50, 1, 100, 8, 30, 2).unwrap(),
            19
        );
        assert_eq!(
            retarget_aipow_work_difficulty(9, 0, 1, 100, 8, 30, 2).unwrap(),
            8
        );
        assert_eq!(
            retarget_aipow_work_difficulty(29, 10_000, 1, 100, 8, 30, 2).unwrap(),
            30
        );
    }

    #[test]
    fn first_epoch_retarget_excludes_genesis_packing_bootstrap_score() {
        let mut config = optional_ai_engine_config();
        let aipow = config.aipow.as_mut().unwrap();
        aipow.require_work_proof = true;
        aipow.work_difficulty_bits = 4;
        aipow.work_score_per_proof = 1;
        aipow.work_retarget_enabled = true;
        aipow.work_target_proofs_per_epoch = 1;
        aipow.work_min_difficulty_bits = 2;
        aipow.work_max_difficulty_bits = 8;
        aipow.work_max_difficulty_step = 1;
        aipow.genesis_miners = vec![genesis_miner(
            19,
            AipowConsensusConfig::default().miner_deposit_min,
            1_000_000,
        )];
        let engine = AipowEngine::new(config).unwrap();

        let transition = engine
            .build_epoch_transition_data(AIPOW_EPOCH_HEIGHT)
            .unwrap()
            .unwrap();
        assert_eq!(transition.total_compute_score, 1_000_000);
        assert_eq!(transition.previous_work_difficulty_bits, 4);
        assert_eq!(transition.next_work_difficulty_bits, 3);
    }

    #[cfg(feature = "rfc9381-experimental")]
    #[test]
    fn experimental_rfc9381_elligator2_proof_roundtrips_and_binds_observer_selection() {
        let mut config = optional_ai_engine_config();
        config.aipow.as_mut().unwrap().vrf_mode = AipowVrfMode::Rfc9381Ed25519Ell2;
        let chain_id = ChainId::new(1).unwrap();
        let vrf_seeds = [[11; 32], [12; 32], [13; 32]];
        let packing_keys = [key(61), key(62), key(63)];
        let mut engine = AipowEngine::new(config).unwrap();
        for (index, (vrf_seed, packing_key)) in
            vrf_seeds.iter().zip(packing_keys.iter()).enumerate()
        {
            let mut active_miner = AiMiner::new(
                address((index + 1) as u8),
                packing_key.address(chain_id),
                address((index + 81) as u8),
                AipowConsensusConfig::default().miner_deposit_min,
                NulsHash::digest(format!("rfc9381-miner-{index}")),
                1,
                GpuDeclaration::new("H100", 1, 80, 98_900, 50_000),
                "https://miner.example",
            );
            active_miner.status = MinerStatus::Active;
            active_miner.compute_score = 100 + index as u64;
            active_miner.vrf_public_key = Some(
                KeyPair::from_ed25519_seed(*vrf_seed)
                    .public_key()
                    .try_into()
                    .unwrap(),
            );
            engine.miners_mut().register_miner(active_miner).unwrap();
        }

        let submitting_miner = engine.miners().active_miners()[0].clone();
        let mut proof = SubmitComputeProofData::new(
            NulsHash::digest(b"rfc9381-experimental-challenge"),
            submitting_miner.miner_address,
            40_000,
            1_500,
            11,
            canonical_gpu_claim_hash(&submitting_miner.declared_gpu),
        );
        let active_miners = engine.miners().active_miners();
        let root = rfc9381_eligible_miners_root(&active_miners).unwrap();
        let alpha = canonical_rfc9381_vrf_alpha(&proof.challenge_id, &root);
        let beacon_index = vrf_selection_index(&alpha, active_miners.len());
        let (public_key, vrf_proof, vrf_output) =
            rfc9381_elligator2_prove(vrf_seeds[beacon_index], &alpha).unwrap();
        assert_eq!(active_miners[beacon_index].vrf_public_key, Some(public_key));
        let observer_index = rfc9381_output_selection_index(&vrf_output, active_miners.len());
        let observer = &active_miners[observer_index];
        let mut selection = Rfc9381VrfSelectionProof {
            beacon_miner_address: active_miners[beacon_index].miner_address,
            eligible_miners_root: root,
            alpha,
            beacon_index: beacon_index as u16,
            vrf_proof,
            vrf_output,
            observer_index: observer_index as u16,
            observer_address: observer.packing_address,
            observer_signature: CryptoRegistry::new()
                .sign(&packing_keys[observer_index], b"placeholder")
                .unwrap(),
        };
        selection.observer_signature = CryptoRegistry::new()
            .sign(
                &packing_keys[observer_index],
                selection.observer_attestation_subject(&proof).as_bytes(),
            )
            .unwrap();
        proof = proof.with_rfc9381_vrf_selection(selection.clone());

        assert_eq!(
            SubmitComputeProofData::decode_tx_data(&proof.to_bytes()).unwrap(),
            proof
        );
        engine.validate_compute_proof(&proof).unwrap();

        let mut tampered_output = proof.clone();
        tampered_output
            .rfc9381_vrf_selection
            .as_mut()
            .unwrap()
            .vrf_output[0] ^= 1;
        assert_eq!(
            engine.validate_compute_proof(&tampered_output).unwrap_err(),
            AipowError::Rfc9381VrfProofInvalid
        );
    }

    #[cfg(feature = "rfc9381-experimental")]
    #[test]
    fn experimental_rfc9381_elligator2_matches_rfc9381_appendix_b4_vector_19() {
        let public_key =
            hex_array("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        let proof = hex_array(
            "7d9c633ffeee27349264cf5c667579fc583b4bda63ab71d001f89c10003ab46f\
             14adf9a3cd8b8412d9038531e865c341cafa73589b023d14311c331a9ad15ff\
             2fb37831e00f0acaa6d73bc9997b06501",
        );
        let expected_output = hex_array(
            "9d574bf9b8302ec0fc1e21c3ec5368269527b87b462ce36dab2d14ccf80c53cc\
             cf6758f058c5b1c856b116388152bbe509ee3b9ecfe63d93c3b4346c1fbc6c54",
        );

        assert_eq!(
            verify_rfc9381_ed25519_ell2_bytes(&public_key, b"", &proof).unwrap(),
            expected_output
        );

        let mut invalid_proof = proof;
        invalid_proof[0] ^= 1;
        assert_eq!(
            verify_rfc9381_ed25519_ell2_bytes(&public_key, b"", &invalid_proof).unwrap_err(),
            AipowError::Rfc9381VrfProofInvalid
        );
    }

    #[test]
    fn gpu_compute_weight_is_deterministic() {
        let config = AipowConsensusConfig::default();
        let mut manager = MinerManager::new(&config);
        manager
            .register_miner(miner(1, config.miner_deposit_min, 10_000))
            .unwrap();

        let miner = manager.get_miner(&address(1)).unwrap();
        assert_eq!(isqrt(10_000), 100);
        assert_eq!(miner.effective_weight(), 100);
    }

    #[test]
    fn weighted_packer_selection_is_parent_bound_and_uses_verified_score_weight() {
        let config = AipowConsensusConfig::default();
        let mut engine_config = optional_ai_engine_config();
        engine_config.aipow.as_mut().unwrap().proposer_selection =
            AipowProposerSelection::ParentBoundWeightedV2;
        let mut engine = AipowEngine::new(engine_config).unwrap();
        for seed in 1..=5 {
            engine
                .miners_mut()
                .register_miner(miner(seed, config.miner_deposit_min, (seed as u64) * 100))
                .unwrap();
        }

        assert_eq!(engine.safety_mode(), ConsensusSafetyMode::Normal);
        let parent = NulsHash::digest(b"weighted-selection-parent");
        let height = 42;
        let selected = engine.select_packer_for_parent(height, parent).unwrap();
        let expected = engine
            .miners()
            .weighted_active_miners()
            .into_iter()
            .map(|miner| {
                let score = u128::from(canonical_packer_sort_value(
                    &miner.miner_address,
                    height,
                    parent,
                )) * miner.effective_weight();
                (score, miner)
            })
            .max_by(|(left_score, left_miner), (right_score, right_miner)| {
                left_score.cmp(right_score).then_with(|| {
                    right_miner
                        .miner_address
                        .as_bytes()
                        .cmp(left_miner.miner_address.as_bytes())
                })
            })
            .unwrap()
            .1;
        assert_eq!(selected, expected);
        assert_eq!(
            engine.select_packer_for_parent(height, parent).unwrap(),
            selected
        );
        let alternate = (0..64)
            .map(|index| NulsHash::digest(format!("other-parent-{index}")))
            .find(|candidate_parent| {
                engine
                    .select_packer_for_parent(height, *candidate_parent)
                    .unwrap()
                    .miner_address
                    != selected.miner_address
            });
        assert!(alternate.is_some(), "parent hash must influence selection");
    }

    #[test]
    fn local_ai_service_observations_cannot_mutate_consensus_weights() {
        let config = AipowConsensusConfig::default();
        let mut engine_config = optional_ai_engine_config();
        engine_config.aipow.as_mut().unwrap().min_viable_miners = 1;
        engine_config.aipow.as_mut().unwrap().safe_halt_miners = 1;
        let miner = miner(1, config.miner_deposit_min, 10_000);
        let mut first = AipowEngine::new(engine_config).unwrap();
        let mut second = first.clone();
        first.miners_mut().register_miner(miner.clone()).unwrap();
        second.miners_mut().register_miner(miner).unwrap();

        let first_provider = Arc::new(CallRecordingProvider);
        let second_provider = Arc::new(CallRecordingProvider);
        first.set_ai_provider(nuls_ai_service::AiServiceProviderHandle::new(
            first_provider.clone(),
        ));
        second.set_ai_provider(nuls_ai_service::AiServiceProviderHandle::new(
            second_provider.clone(),
        ));

        let first_extension = first.build_block_extension(1, 1, 1).unwrap();
        let second_extension = second.build_block_extension(1, 1, 1).unwrap();
        let first_round = first.round_for(1, 1).unwrap();
        let second_round = second.round_for(1, 1).unwrap();
        let first_coinbase = first
            .build_coinbase(1, 1, &first_round, 10_000)
            .unwrap()
            .unwrap();
        let second_coinbase = second
            .build_coinbase(1, 1, &second_round, 10_000)
            .unwrap()
            .unwrap();
        let first_block = Block {
            header: BlockHeader {
                extension: first_extension.to_block_extension(),
                ..test_block(1, Vec::new()).header
            },
            transactions: Vec::new(),
        };
        let second_block = Block {
            header: BlockHeader {
                extension: second_extension.to_block_extension(),
                ..test_block(1, Vec::new()).header
            },
            transactions: Vec::new(),
        };

        assert_eq!(first_extension, second_extension);
        assert_eq!(
            first_extension.aipow_service_multiplier_ppm,
            AIPOW_RESERVED_SERVICE_MULTIPLIER_PPM
        );
        assert_eq!(first_coinbase, second_coinbase);
        assert_eq!(
            first.fork_choice_weight(1, &first_block).unwrap(),
            second.fork_choice_weight(1, &second_block).unwrap()
        );
    }

    #[test]
    fn genesis_miners_bootstrap_active_aipow_set() {
        let config = AipowConsensusConfig::default();
        let mut engine_config = optional_ai_engine_config();
        engine_config.initial_member_count = 1;
        engine_config.local_packing_address = Some(address(41));
        engine_config.aipow.as_mut().unwrap().min_viable_miners = 1;
        engine_config.aipow.as_mut().unwrap().safe_halt_miners = 1;
        engine_config.aipow.as_mut().unwrap().genesis_miners =
            vec![genesis_miner(1, config.miner_deposit_min, 1_000_000)];

        let mut engine = AipowEngine::new(engine_config).unwrap();
        engine.start(&ModuleContext::default()).unwrap();

        assert_eq!(engine.safety_mode(), ConsensusSafetyMode::Normal);
        assert_eq!(engine.miners().active_miner_count(), 1);
        let packing = engine.should_pack(1, 1, 9).unwrap().unwrap();
        assert_eq!(packing.packing_address, address(41));
        let extension = engine.build_block_extension(1, 1, 9).unwrap();
        assert_eq!(extension.aipow_compute_score, 1_000_000);
        assert_eq!(
            extension.aipow_service_multiplier_ppm,
            AIPOW_RESERVED_SERVICE_MULTIPLIER_PPM
        );
    }

    #[test]
    fn build_coinbase_rewards_selected_genesis_miner_in_na() {
        let config = AipowConsensusConfig::default();
        let mut engine_config = optional_ai_engine_config();
        engine_config.initial_member_count = 1;
        engine_config.local_packing_address = Some(address(41));
        engine_config.aipow.as_mut().unwrap().min_viable_miners = 1;
        engine_config.aipow.as_mut().unwrap().safe_halt_miners = 1;
        engine_config.aipow.as_mut().unwrap().genesis_miners =
            vec![genesis_miner(1, config.miner_deposit_min, 1_000_000)];
        let mut engine = AipowEngine::new(engine_config.clone()).unwrap();

        engine.start(&ModuleContext::default()).unwrap();
        let round = engine.round_for(1, 42).unwrap();
        let coinbase = engine.build_coinbase(1, 1, &round, 0).unwrap().unwrap();
        let expected_reward = calculate_block_reward_na(
            &engine_config.inflation,
            engine_config.packing_interval_secs,
            1,
        );

        assert!(coinbase.is_coinbase());
        assert_eq!(coinbase.chain_id, ChainId::new(1).unwrap());
        assert_eq!(coinbase.coin_data.from.len(), 0);
        assert_eq!(coinbase.coin_data.to.len(), 3);
        let producer_reward = expected_reward * 60 / 100;
        let active_reward = expected_reward * 30 / 100;
        let governance_reward = expected_reward - producer_reward - active_reward;
        assert_eq!(coinbase.coin_data.to[0].address, address(81));
        assert_eq!(coinbase.coin_data.to[0].amount, producer_reward);
        assert_eq!(coinbase.coin_data.to[1].address, address(81));
        assert_eq!(coinbase.coin_data.to[1].amount, active_reward);
        assert_eq!(
            coinbase.coin_data.to[2].address,
            default_aipow_governance_address(ChainId::new(1).unwrap())
        );
        assert_eq!(coinbase.coin_data.to[2].amount, governance_reward);
        assert_eq!(
            coinbase
                .coin_data
                .to
                .iter()
                .map(|output| output.amount)
                .sum::<u128>(),
            expected_reward
        );
        assert_eq!(expected_reward, 158_548_959_915);
        assert_eq!(coinbase.coinbase_height().unwrap(), 1);
        assert_eq!(
            coinbase.coinbase_unlock_height().unwrap(),
            1 + DEFAULT_COINBASE_UNLOCK_HEIGHT
        );
    }

    #[test]
    fn build_coinbase_uses_gpu_compute_weights_without_service_penalty() {
        let config = AipowConsensusConfig::default();
        let mut engine = AipowEngine::new(optional_ai_engine_config()).unwrap();
        let packer = miner(1, config.miner_deposit_min, 10_000);
        let other = miner(2, config.miner_deposit_min, 10_000);
        engine.miners_mut().register_miner(packer).unwrap();
        engine.miners_mut().register_miner(other).unwrap();

        let round = engine.round_for(1, 42).unwrap();
        let coinbase = engine.build_coinbase(1, 1, &round, 0).unwrap().unwrap();
        let base_reward = calculate_block_reward_na(
            &engine.config.inflation,
            engine.config.packing_interval_secs,
            1,
        );
        let producer_reward = base_reward * 60 / 100;
        let active_pool = base_reward * 30 / 100;
        let governance_reward = base_reward - producer_reward - active_pool;
        let selected = engine.select_packer(1).unwrap();
        let weighted_miners = engine.miners().weighted_active_miners();

        assert_eq!(coinbase.coin_data.to[0].address, selected.reward_address);
        assert_eq!(coinbase.coin_data.to[0].amount, producer_reward);
        assert_eq!(weighted_miners.len(), 2);
        assert!(weighted_miners
            .iter()
            .all(|miner| miner.effective_weight() == 100));
        assert_eq!(
            coinbase.coin_data.to[1].address,
            weighted_miners[0].reward_address
        );
        assert_eq!(coinbase.coin_data.to[1].amount, active_pool / 2);
        assert_eq!(
            coinbase.coin_data.to[2].address,
            weighted_miners[1].reward_address
        );
        assert_eq!(
            coinbase.coin_data.to[2].amount,
            active_pool - active_pool / 2
        );
        assert_eq!(
            coinbase.coin_data.to[3].address,
            default_aipow_governance_address(ChainId::new(1).unwrap())
        );
        assert_eq!(coinbase.coin_data.to[3].amount, governance_reward);
        assert_eq!(
            coinbase
                .coin_data
                .to
                .iter()
                .map(|output| output.amount)
                .sum::<u128>(),
            base_reward
        );
    }

    #[test]
    fn build_coinbase_splits_transaction_fees_with_block_reward() {
        let config = AipowConsensusConfig::default();
        let mut engine_config = optional_ai_engine_config();
        engine_config.initial_member_count = 1;
        engine_config.local_packing_address = Some(address(41));
        engine_config.aipow.as_mut().unwrap().min_viable_miners = 1;
        engine_config.aipow.as_mut().unwrap().safe_halt_miners = 1;
        engine_config.aipow.as_mut().unwrap().genesis_miners =
            vec![genesis_miner(1, config.miner_deposit_min, 1_000_000)];
        let mut engine = AipowEngine::new(engine_config.clone()).unwrap();

        engine.start(&ModuleContext::default()).unwrap();
        let round = engine.round_for(1, 42).unwrap();
        let tx_fees = 10_000;
        let coinbase = engine
            .build_coinbase(1, 1, &round, tx_fees)
            .unwrap()
            .unwrap();
        let expected_reward = calculate_block_reward_na(
            &engine_config.inflation,
            engine_config.packing_interval_secs,
            1,
        ) + tx_fees;

        assert_eq!(
            coinbase
                .coin_data
                .to
                .iter()
                .map(|output| output.amount)
                .sum::<u128>(),
            expected_reward
        );
    }

    #[test]
    fn receive_block_rejects_coinbase_that_omits_transaction_fees() {
        let config = AipowConsensusConfig::default();
        let mut engine_config = optional_ai_engine_config();
        engine_config.initial_member_count = 1;
        engine_config.local_packing_address = Some(address(41));
        engine_config.aipow.as_mut().unwrap().min_viable_miners = 1;
        engine_config.aipow.as_mut().unwrap().safe_halt_miners = 1;
        engine_config.aipow.as_mut().unwrap().genesis_miners =
            vec![genesis_miner(1, config.miner_deposit_min, 1_000_000)];
        let mut engine = AipowEngine::new(engine_config).unwrap();
        engine.start(&ModuleContext::default()).unwrap();
        let round = engine.round_for(1, 1).unwrap();
        let coinbase_without_fee = engine.build_coinbase(1, 1, &round, 0).unwrap().unwrap();
        let mut fee_tx = Transaction::transfer(
            ChainId::new(1).unwrap(),
            address(1),
            address(2),
            1_000,
            0,
            1,
        );
        fee_tx.coin_data.from[0].amount = 1_123;

        let block = test_block(1, vec![coinbase_without_fee, fee_tx]);
        assert!(engine.receive_block(1, &block).is_err());
    }

    #[test]
    fn chain_transactions_register_activate_stop_and_rollback_miner() {
        let config = AipowConsensusConfig::default();
        let mut engine_config = optional_ai_engine_config();
        engine_config.aipow.as_mut().unwrap().min_viable_miners = 1;
        engine_config.aipow.as_mut().unwrap().safe_halt_miners = 1;
        let mut engine = AipowEngine::new(engine_config).unwrap();
        let chain_id = ChainId::new(1).unwrap();
        let miner_key = key(9);
        let miner_address = miner_key.address(chain_id);
        let register_data = RegisterAiMinerData {
            miner_address,
            packing_address: address(49),
            reward_address: address(89),
            deposit: config.miner_deposit_min,
            declared_gpu: GpuDeclaration::new("H100", 1, 80, 98_900, 50_000),
            rpc_endpoint: "https://miner.example".to_owned(),
            vrf_public_key: None,
        };
        let mut register_tx = register_ai_miner_transaction(chain_id, register_data.clone(), 0, 10);
        register_tx.sign(&Ed25519Engine, &miner_key).unwrap();
        let proof_data = SubmitComputeProofData::new(
            NulsHash::digest(b"challenge-1"),
            miner_address,
            40_000,
            1_500,
            11,
            canonical_gpu_claim_hash(&register_data.declared_gpu),
        );
        let mut proof_tx = submit_compute_proof_transaction(chain_id, proof_data.clone(), 1, 11);
        proof_tx.sign(&Ed25519Engine, &miner_key).unwrap();

        let block = test_block(1, vec![register_tx.clone(), proof_tx.clone()]);
        engine.receive_block(1, &block).unwrap();

        let miner = engine.miners().get_miner(&miner_address).unwrap();
        assert_eq!(miner.status, MinerStatus::Active);
        assert_eq!(miner.compute_score, proof_data.compute_score);
        assert_eq!(miner.packing_address, register_data.packing_address);
        let selected = engine.select_packer(2).unwrap();
        assert_eq!(selected.miner_address, miner_address);
        assert_eq!(selected.compute_score, proof_data.compute_score);

        let mut stop_tx = stop_ai_miner_transaction(
            chain_id,
            StopAiMinerData {
                miner_address,
                deposit: config.miner_deposit_min,
            },
            2,
            12,
        );
        stop_tx.sign(&Ed25519Engine, &miner_key).unwrap();
        let stop_round = engine.round_for(2, 2).unwrap();
        let stop_coinbase = engine
            .build_coinbase(1, 2, &stop_round, 0)
            .unwrap()
            .unwrap();
        let stop_block = test_block(2, vec![stop_coinbase, stop_tx]);
        engine.receive_block(1, &stop_block).unwrap();
        assert_eq!(
            engine.miners().get_miner(&miner_address).unwrap().status,
            MinerStatus::Stopped
        );

        engine.rollback_block(1, &stop_block).unwrap();
        assert_eq!(
            engine.miners().get_miner(&miner_address).unwrap().status,
            MinerStatus::Active
        );
        engine.rollback_block(1, &block).unwrap();
        assert!(engine.miners().get_miner(&miner_address).is_none());
    }

    #[test]
    fn dynamic_miner_activation_receives_rewards_and_exits_through_safe_degradation() {
        let config = AipowConsensusConfig::default();
        let mut engine_config = optional_ai_engine_config();
        let aipow = engine_config.aipow.as_mut().unwrap();
        aipow.min_viable_miners = 3;
        aipow.safe_halt_miners = 2;
        // This is the proposer identity configured on the joining full node;
        // it is deliberately absent from the initial miner set.
        engine_config.local_packing_address = Some(address(93));
        let mut engine = AipowEngine::new(engine_config).unwrap();
        let chain_id = ChainId::new(1).unwrap();

        // These two miners model the existing on-chain candidate set. Their
        // owner keys are retained so their later StopAiMiner transactions are
        // authorized exactly as they are on the network.
        let owner_one = key(31);
        let owner_two = key(32);
        for (index, owner, score) in [(1u8, &owner_one, 10_000u64), (2u8, &owner_two, 40_000)] {
            let mut existing = AiMiner::new(
                owner.address(chain_id),
                address(60 + index),
                address(80 + index),
                config.miner_deposit_min,
                NulsHash::digest([index; 8]),
                0,
                GpuDeclaration::new("H100", 1, 80, 98_900, 50_000),
                "https://existing-miner.example",
            );
            existing.status = MinerStatus::Active;
            existing.compute_score = score;
            engine.miners_mut().register_miner(existing).unwrap();
        }
        assert_eq!(engine.safety_mode(), ConsensusSafetyMode::Degraded);

        let joining_owner = key(33);
        let joining_address = joining_owner.address(chain_id);
        let joining_gpu = GpuDeclaration::new("H100", 1, 80, 98_900, 50_000);
        let registration = RegisterAiMinerData {
            miner_address: joining_address,
            packing_address: address(93),
            reward_address: address(94),
            deposit: config.miner_deposit_min,
            declared_gpu: joining_gpu.clone(),
            rpc_endpoint: "https://joining-miner.example".to_owned(),
            vrf_public_key: None,
        };
        let mut register_tx = register_ai_miner_transaction(chain_id, registration.clone(), 0, 1);
        register_tx.sign(&Ed25519Engine, &joining_owner).unwrap();
        let proof = SubmitComputeProofData::new(
            NulsHash::digest(b"dynamic-join-challenge"),
            joining_address,
            90_000,
            1_000,
            1,
            canonical_gpu_claim_hash(&joining_gpu),
        );
        let mut proof_tx = submit_compute_proof_transaction(chain_id, proof.clone(), 1, 1);
        proof_tx.sign(&Ed25519Engine, &joining_owner).unwrap();
        let join_round = engine.round_for(1, 1).unwrap();
        let join_coinbase = engine
            .build_coinbase(1, 1, &join_round, 0)
            .unwrap()
            .unwrap();
        let join_block = test_block(1, vec![join_coinbase, register_tx, proof_tx]);
        engine.receive_block(1, &join_block).unwrap();

        let joining_miner = engine.miners().get_miner(&joining_address).unwrap();
        assert_eq!(joining_miner.status, MinerStatus::Active);
        assert_eq!(joining_miner.compute_score, proof.compute_score);
        assert_eq!(engine.miners().active_miner_count(), 3);
        assert_eq!(engine.safety_mode(), ConsensusSafetyMode::Normal);

        // The activated miner is part of both the candidate lottery and the
        // active-miner reward pool from the following block onward.
        let next_parent = join_block.hash();
        let candidates = engine.miners().weighted_active_miners();
        assert!(candidates
            .iter()
            .any(|miner| miner.miner_address == joining_address));
        let selected = engine.select_packer_for_parent(2, next_parent).unwrap();
        assert!(candidates
            .iter()
            .any(|miner| miner.miner_address == selected.miner_address));
        let local_packing_height = (2..=128)
            .find(|height| {
                engine.select_packer(*height).unwrap().packing_address
                    == registration.packing_address
            })
            .expect("an activated joining miner must receive a production slot");
        assert_eq!(
            engine
                .should_pack(1, local_packing_height, local_packing_height)
                .unwrap()
                .unwrap()
                .packing_address,
            registration.packing_address
        );
        let reward_round = engine.round_for(2, 2).unwrap();
        let reward_coinbase = engine
            .build_coinbase(1, 2, &reward_round, 0)
            .unwrap()
            .unwrap();
        assert!(reward_coinbase
            .coin_data
            .to
            .iter()
            .any(|output| output.address == registration.reward_address && output.amount > 0));

        let mut stop_one = stop_ai_miner_transaction(
            chain_id,
            StopAiMinerData {
                miner_address: owner_one.address(chain_id),
                deposit: config.miner_deposit_min,
            },
            2,
            2,
        );
        stop_one.sign(&Ed25519Engine, &owner_one).unwrap();
        let stop_one_block = test_block(2, vec![reward_coinbase, stop_one]);
        engine.receive_block(1, &stop_one_block).unwrap();
        assert_eq!(engine.miners().active_miner_count(), 2);
        assert_eq!(engine.safety_mode(), ConsensusSafetyMode::Degraded);
        assert_eq!(engine.effective_confirmation_depth(10), 20);

        let final_round = engine.round_for(3, 3).unwrap();
        let final_coinbase = engine
            .build_coinbase(1, 3, &final_round, 0)
            .unwrap()
            .unwrap();
        let mut stop_two = stop_ai_miner_transaction(
            chain_id,
            StopAiMinerData {
                miner_address: owner_two.address(chain_id),
                deposit: config.miner_deposit_min,
            },
            3,
            3,
        );
        stop_two.sign(&Ed25519Engine, &owner_two).unwrap();
        let stop_two_block = test_block(3, vec![final_coinbase, stop_two]);
        engine.receive_block(1, &stop_two_block).unwrap();
        assert_eq!(engine.miners().active_miner_count(), 1);
        assert_eq!(engine.safety_mode(), ConsensusSafetyMode::SafeHalt);
        assert_eq!(
            engine.get_system_tx_types(4),
            vec![nuls_core::protocol::tx_type::REGISTER_AI_MINER]
        );
    }

    #[test]
    fn deep_compute_proof_binds_gpu_claim_and_checkpoints() {
        let config = AipowConsensusConfig::default();
        let mut engine_config = optional_ai_engine_config();
        engine_config.aipow.as_mut().unwrap().min_viable_miners = 1;
        engine_config.aipow.as_mut().unwrap().safe_halt_miners = 1;
        let miner = miner(1, config.miner_deposit_min, 0);
        let proof = SubmitComputeProofData::new(
            NulsHash::digest(b"deep-challenge"),
            miner.miner_address,
            40_000,
            1_500,
            11,
            canonical_gpu_claim_hash(&miner.declared_gpu),
        );
        assert_eq!(
            proof.checkpoints.len(),
            usize::from(DEFAULT_COMPUTE_PROOF_CHECKPOINTS)
        );
        assert_eq!(proof.checkpoints[0].index, 0);
        assert_eq!(
            proof.checkpoints[0].state_hash,
            canonical_compute_proof_checkpoint_hash(
                &proof.challenge_id,
                &proof.miner_address,
                &proof.result_hash,
                0
            )
        );

        let chain_id = ChainId::new(1).unwrap();
        let mut engine = AipowEngine::new(engine_config.clone()).unwrap();
        engine.miners_mut().register_miner(miner.clone()).unwrap();
        let block = test_block(
            1,
            vec![submit_compute_proof_transaction(
                chain_id,
                proof.clone(),
                0,
                11,
            )],
        );
        engine.receive_block(1, &block).unwrap();
        assert_eq!(
            engine
                .miners()
                .get_miner(&proof.miner_address)
                .unwrap()
                .compute_score,
            proof.compute_score
        );

        let mut bad_gpu_claim = proof.clone();
        bad_gpu_claim.gpu_claim_hash = NulsHash::digest(b"wrong-gpu-claim");
        let mut bad_engine = AipowEngine::new(engine_config.clone()).unwrap();
        bad_engine
            .miners_mut()
            .register_miner(miner.clone())
            .unwrap();
        let err = bad_engine
            .receive_block(
                1,
                &test_block(
                    1,
                    vec![submit_compute_proof_transaction(
                        chain_id,
                        bad_gpu_claim,
                        0,
                        11,
                    )],
                ),
            )
            .unwrap_err();
        assert!(err.to_string().contains("gpu_claim_hash"), "{err}");

        let mut bad_checkpoint = proof.clone();
        bad_checkpoint.checkpoints[0].state_hash = NulsHash::digest(b"wrong-checkpoint");
        let mut bad_engine = AipowEngine::new(engine_config.clone()).unwrap();
        bad_engine
            .miners_mut()
            .register_miner(miner.clone())
            .unwrap();
        let err = bad_engine
            .receive_block(
                1,
                &test_block(
                    1,
                    vec![submit_compute_proof_transaction(
                        chain_id,
                        bad_checkpoint,
                        0,
                        11,
                    )],
                ),
            )
            .unwrap_err();
        assert!(err.to_string().contains("checkpoint"), "{err}");

        let mut bad_checkpoint_index = proof;
        bad_checkpoint_index.checkpoints[1].index = 3;
        let mut bad_engine = AipowEngine::new(engine_config).unwrap();
        bad_engine.miners_mut().register_miner(miner).unwrap();
        let err = bad_engine
            .receive_block(
                1,
                &test_block(
                    1,
                    vec![submit_compute_proof_transaction(
                        chain_id,
                        bad_checkpoint_index,
                        0,
                        11,
                    )],
                ),
            )
            .unwrap_err();
        assert!(err.to_string().contains("contiguous"), "{err}");
    }

    #[test]
    fn vrf_selection_attestation_roundtrips_and_binds_validator_choice() {
        let config = AipowConsensusConfig::default();
        let mut engine_config = optional_ai_engine_config();
        engine_config.aipow.as_mut().unwrap().min_viable_miners = 1;
        engine_config.aipow.as_mut().unwrap().safe_halt_miners = 1;
        let chain_id = ChainId::new(1).unwrap();

        let miner_one_key = key(1);
        let miner_two_key = key(2);
        let miner_three_key = key(3);
        let mut miner_one = AiMiner::new(
            address(1),
            miner_one_key.address(chain_id),
            address(81),
            config.miner_deposit_min,
            NulsHash::digest(b"vrf-miner-1"),
            1,
            GpuDeclaration::new("H100", 1, 80, 98_900, 50_000),
            "https://miner-1.example",
        );
        miner_one.status = MinerStatus::Active;
        miner_one.compute_score = 100;
        let mut miner_two = AiMiner::new(
            address(2),
            miner_two_key.address(chain_id),
            address(82),
            config.miner_deposit_min,
            NulsHash::digest(b"vrf-miner-2"),
            1,
            GpuDeclaration::new("H100", 1, 80, 98_900, 50_000),
            "https://miner-2.example",
        );
        miner_two.status = MinerStatus::Active;
        miner_two.compute_score = 200;
        let mut miner_three = AiMiner::new(
            address(3),
            miner_three_key.address(chain_id),
            address(83),
            config.miner_deposit_min,
            NulsHash::digest(b"vrf-miner-3"),
            1,
            GpuDeclaration::new("H100", 1, 80, 98_900, 50_000),
            "https://miner-3.example",
        );
        miner_three.status = MinerStatus::Active;
        miner_three.compute_score = 300;
        let mut engine = AipowEngine::new(engine_config).unwrap();
        engine
            .miners_mut()
            .register_miner(miner_one.clone())
            .unwrap();
        engine
            .miners_mut()
            .register_miner(miner_two.clone())
            .unwrap();
        engine
            .miners_mut()
            .register_miner(miner_three.clone())
            .unwrap();

        let mut proof = SubmitComputeProofData::new(
            NulsHash::digest(b"vrf-selection-challenge"),
            miner_one.miner_address,
            40_000,
            1_500,
            11,
            canonical_gpu_claim_hash(&miner_one.declared_gpu),
        );
        let active_miners = engine.miners().active_miners();
        let root = vrf_eligible_miners_root(&active_miners);
        let seed = canonical_vrf_selection_seed(&proof, &root);
        let selected_index = vrf_selection_index(&seed, active_miners.len()) as u16;
        let selected_key = match active_miners[usize::from(selected_index)].packing_address {
            address if address == miner_one.packing_address => miner_one_key,
            address if address == miner_two.packing_address => miner_two_key,
            address if address == miner_three.packing_address => miner_three_key,
            address => panic!("unexpected selected packing address {address:?}"),
        };
        let attestation =
            VrfSelectionAttestation::new(&selected_key, &proof, root, selected_index, seed);
        proof = proof.with_vrf_attestation(attestation.clone());

        let decoded = SubmitComputeProofData::decode_tx_data(&proof.to_bytes()).unwrap();
        assert_eq!(decoded, proof);
        engine.validate_compute_proof(&proof).unwrap();
        assert_eq!(attestation.validator_address.chain_id(), chain_id);

        let mut tampered_selection = proof.clone();
        tampered_selection
            .vrf_attestation
            .as_mut()
            .unwrap()
            .selected_index ^= 1;
        assert!(matches!(
            engine.validate_compute_proof(&tampered_selection),
            Err(AipowError::VrfSelectionValidatorMismatch)
        ));

        let mut tampered_signature = proof.clone();
        tampered_signature
            .vrf_attestation
            .as_mut()
            .unwrap()
            .signature = CryptoRegistry::new()
            .sign(&key(9), seed.as_bytes())
            .unwrap();
        assert!(matches!(
            engine.validate_compute_proof(&tampered_signature),
            Err(AipowError::VrfSelectionValidatorMismatch)
                | Err(AipowError::VrfSelectionSignatureInvalid)
        ));
    }

    #[test]
    fn canonical_compute_challenge_binds_proofs_to_parent_height_epoch_and_active_set() {
        let mut config = optional_ai_engine_config();
        config.aipow.as_mut().unwrap().require_canonical_challenge = true;
        let aipow = config.aipow_config();
        let mut engine = AipowEngine::new(config).unwrap();
        let miner = miner(1, aipow.miner_deposit_min, 10_000);
        engine.miners_mut().register_miner(miner.clone()).unwrap();

        let block = test_block(8, Vec::new());
        let challenge_id = canonical_compute_challenge_id(
            ChainId::new(1).unwrap(),
            block.header.height,
            block.header.parent_hash,
            aipow.epoch_for_height(block.header.height),
            vrf_eligible_miners_root(&engine.miners().active_miners()),
        );
        let proof = SubmitComputeProofData::new(
            challenge_id,
            miner.miner_address,
            40_000,
            1_500,
            11,
            canonical_gpu_claim_hash(&miner.declared_gpu),
        );
        engine
            .validate_compute_proof_challenge(1, &block, &proof)
            .unwrap();

        let mut tampered = proof;
        tampered.challenge_id = NulsHash::digest(b"miner-selected-challenge");
        assert!(matches!(
            engine.validate_compute_proof_challenge(1, &block, &tampered),
            Err(AipowError::InvalidTransactionPayload(message))
                if message.contains("candidate block context")
        ));
    }

    #[test]
    fn required_ai_service_missing_fails_module_init() {
        let mut engine = AipowEngine::new(engine_config()).unwrap();
        let err = engine.init(&ModuleContext::default()).unwrap_err();
        assert!(matches!(
            err,
            ModuleError::Lifecycle {
                module: ModuleId::Consensus,
                phase: "init",
                ..
            }
        ));
    }

    #[test]
    fn aipow_discovers_ai_service_without_affecting_gpu_mining_weight() {
        let config = AipowConsensusConfig::default();
        let services = ServiceRegistry::new();
        let ctx = ModuleContext::new(services);
        let mut ai_module = AiServiceModule::default();
        ai_module
            .model_registry()
            .register_model(&address(1), online_model(&address(1), "llama"))
            .unwrap();
        ai_module.init(&ctx).unwrap();

        let mut engine = AipowEngine::new(engine_config()).unwrap();
        engine
            .miners_mut()
            .register_miner(miner(1, config.miner_deposit_min, 10_000))
            .unwrap();
        engine.init(&ctx).unwrap();

        let miner = engine.miners().get_miner(&address(1)).unwrap();
        assert!(engine.ai_provider().is_some());
        assert_eq!(miner.effective_weight(), 100);
    }

    #[test]
    fn active_gpu_miners_remain_eligible_without_ai_service_status() {
        let config = AipowConsensusConfig::default();
        let mut engine = AipowEngine::new(optional_ai_engine_config()).unwrap();
        engine
            .miners_mut()
            .register_miner(miner(1, config.miner_deposit_min, 10_000))
            .unwrap();
        engine
            .miners_mut()
            .register_miner(miner(2, config.miner_deposit_min, 40_000))
            .unwrap();

        assert_eq!(engine.select_packer(0).unwrap().miner_address, address(2));
    }

    #[test]
    fn safety_modes_drive_safe_halt_and_degraded_behavior() {
        let config = AipowConsensusConfig::default();
        let mut engine = AipowEngine::new(optional_ai_engine_config()).unwrap();
        assert_eq!(engine.safety_mode(), ConsensusSafetyMode::SafeHalt);
        assert_eq!(
            engine.get_system_tx_types(0),
            vec![nuls_core::protocol::tx_type::REGISTER_AI_MINER]
        );

        for seed in 1..=2 {
            engine
                .miners_mut()
                .register_miner(miner(seed, config.miner_deposit_min, 100))
                .unwrap();
        }
        assert_eq!(engine.safety_mode(), ConsensusSafetyMode::Degraded);
        assert_eq!(engine.effective_confirmation_depth(10), 20);

        for seed in 3..=5 {
            engine
                .miners_mut()
                .register_miner(miner(seed, config.miner_deposit_min, 100))
                .unwrap();
        }
        assert_eq!(engine.safety_mode(), ConsensusSafetyMode::Normal);
        assert_eq!(engine.effective_confirmation_depth(10), 10);
    }

    #[test]
    fn epoch_manager_transitions_by_height_and_resets_compute_scores_on_block_receive() {
        let config = AipowConsensusConfig::default();
        let mut engine_config = engine_config();
        let aipow = engine_config.aipow.as_mut().unwrap();
        aipow.min_viable_miners = 1;
        aipow.safe_halt_miners = 1;
        aipow.require_work_proof = true;
        aipow.work_difficulty_bits = 4;
        aipow.work_score_per_proof = 100;
        aipow.work_retarget_enabled = true;
        aipow.work_target_proofs_per_epoch = 2;
        aipow.work_min_difficulty_bits = 2;
        aipow.work_max_difficulty_bits = 8;
        aipow.work_max_difficulty_step = 1;
        let mut engine = AipowEngine::new(engine_config).unwrap();
        engine
            .miners_mut()
            .register_miner(miner(1, config.miner_deposit_min, 100))
            .unwrap();
        engine
            .miners_mut()
            .add_compute_score(&address(1), 400)
            .unwrap();
        assert_eq!(
            engine
                .miners()
                .get_miner(&address(1))
                .unwrap()
                .compute_score,
            500
        );
        let selected = engine.select_packer(AIPOW_EPOCH_HEIGHT).unwrap();
        assert_eq!(selected.miner_address, address(1));
        assert_eq!(selected.compute_score, 500);

        let round = engine.round_for(AIPOW_EPOCH_HEIGHT, 1).unwrap();
        let system_transactions = engine
            .build_system_transactions(1, AIPOW_EPOCH_HEIGHT, &round)
            .unwrap();
        assert_eq!(system_transactions.len(), 1);
        assert_eq!(system_transactions[0].tx_type, TxType::EpochTransition);
        let transition =
            EpochTransitionData::decode_tx_data(&system_transactions[0].tx_data).unwrap();
        assert_eq!(transition.previous_work_difficulty_bits, 4);
        assert_eq!(transition.next_work_difficulty_bits, 5);
        let coinbase = engine
            .build_coinbase(1, AIPOW_EPOCH_HEIGHT, &round, 0)
            .unwrap()
            .unwrap();
        let missing_epoch_block = Block {
            header: BlockHeader {
                parent_hash: NulsHash::digest(b"parent"),
                merkle_hash: NulsHash::default(),
                state_root: NulsHash::default(),
                time: 1,
                height: AIPOW_EPOCH_HEIGHT,
                tx_count: 1,
                extension: engine
                    .build_block_extension(1, AIPOW_EPOCH_HEIGHT, 1)
                    .unwrap()
                    .to_block_extension(),
                signature: None,
            },
            transactions: vec![coinbase.clone()],
        };
        let mut missing_epoch_engine = engine.clone();
        assert!(missing_epoch_engine
            .receive_block(1, &missing_epoch_block)
            .unwrap_err()
            .to_string()
            .contains("required epoch transition"));

        let mut transactions = system_transactions;
        transactions.push(coinbase);
        let block = Block {
            header: BlockHeader {
                tx_count: transactions.len() as u32,
                ..missing_epoch_block.header
            },
            transactions,
        };
        engine.receive_block(1, &block).unwrap();

        assert_eq!(engine.epoch_manager().current_epoch().index, 1);
        assert_eq!(engine.epoch_manager().current_work_difficulty_bits(), 5);
        assert_eq!(
            engine
                .miners()
                .get_miner(&address(1))
                .unwrap()
                .compute_score,
            0
        );
        assert_eq!(
            engine
                .select_packer(AIPOW_EPOCH_HEIGHT + 1)
                .unwrap()
                .miner_address,
            address(1)
        );

        engine.rollback_block(1, &block).unwrap();
        assert_eq!(engine.epoch_manager().current_epoch().index, 0);
        assert_eq!(engine.epoch_manager().current_work_difficulty_bits(), 4);
        assert_eq!(
            engine
                .miners()
                .get_miner(&address(1))
                .unwrap()
                .compute_score,
            500
        );
    }

    #[test]
    fn engine_should_pack_only_for_selected_local_packer() {
        let config = AipowConsensusConfig::default();
        let mut engine_config = engine_config();
        engine_config.local_packing_address = Some(address(45));
        let mut engine = AipowEngine::new(engine_config).unwrap();
        for seed in 1..=5 {
            engine
                .miners_mut()
                .register_miner(miner(seed, config.miner_deposit_min, (seed as u64) * 100))
                .unwrap();
        }
        engine.start(&ModuleContext::default()).unwrap();

        let local_height = (1..=128)
            .find(|height| engine.select_packer(*height).unwrap().packing_address == address(45))
            .expect("the local miner must receive a deterministic weighted slot");
        let remote_height = (1..=128)
            .find(|height| engine.select_packer(*height).unwrap().packing_address != address(45))
            .expect("another miner must receive a deterministic weighted slot");

        let packing = engine.should_pack(1, local_height, 9).unwrap().unwrap();
        assert_eq!(packing.packing_address, address(45));
        assert_eq!(packing.round.member_count, 5);

        assert!(engine.should_pack(1, remote_height, 10).unwrap().is_none());
    }

    #[test]
    fn block_header_extension_verification_detects_wrong_slot() {
        let config = AipowConsensusConfig::default();
        let mut engine = AipowEngine::new(engine_config()).unwrap();
        for seed in 1..=5 {
            engine
                .miners_mut()
                .register_miner(miner(seed, config.miner_deposit_min, 100))
                .unwrap();
        }

        let parent_hash = NulsHash::digest(b"header-selection-parent");
        let data = engine
            .build_block_extension_for_parent(7, 111, parent_hash)
            .unwrap();
        assert_eq!(data.aipow_compute_score, 100);
        assert_eq!(
            data.aipow_service_multiplier_ppm,
            AIPOW_RESERVED_SERVICE_MULTIPLIER_PPM
        );
        let mut header = BlockHeader {
            parent_hash,
            merkle_hash: NulsHash::default(),
            state_root: NulsHash::default(),
            time: 111,
            height: 7,
            tx_count: 0,
            extension: data.to_block_extension(),
            signature: None,
        };
        engine.verify_block_header(1, &header).unwrap();
        let block = Block {
            header: header.clone(),
            transactions: Vec::new(),
        };
        assert_eq!(
            engine.fork_choice_weight(1, &block).unwrap(),
            ConsensusForkChoiceWeight::aipow_compute(100)
        );

        header.extension.slot_index_in_round += 1;
        assert!(matches!(
            engine.verify_block_header(1, &header).unwrap_err(),
            ConsensusError::BlockHeaderVerification(_)
        ));
    }

    #[test]
    fn block_proposer_signature_is_bound_to_selected_aipow_packer() {
        let chain_id = ChainId::new(1).unwrap();
        let signing_context =
            BlockSigningContext::new(chain_id, NulsHash::digest(b"test-genesis-commitment"));
        let selected_signer = key(201);
        let wrong_signer = key(202);
        let selected_packing_address = selected_signer.address(chain_id);
        let mut config = optional_ai_engine_config();
        let aipow = config.aipow.as_mut().unwrap();
        aipow.min_viable_miners = 1;
        aipow.safe_halt_miners = 1;
        let miner_deposit_min = aipow.miner_deposit_min;
        let mut engine = AipowEngine::new(config).unwrap();
        let mut selected_miner = miner(1, miner_deposit_min, 100);
        selected_miner.packing_address = selected_packing_address;
        engine.miners_mut().register_miner(selected_miner).unwrap();

        let extension = engine
            .build_block_extension(chain_id.get(), 1, 111)
            .unwrap()
            .to_block_extension();
        let mut header = BlockHeader {
            parent_hash: NulsHash::digest(b"parent"),
            merkle_hash: NulsHash::default(),
            state_root: NulsHash::default(),
            time: 111,
            height: 1,
            tx_count: 0,
            extension,
            signature: None,
        };

        assert!(engine
            .verify_block_proposer(&signing_context, &header)
            .is_err());
        header
            .sign_proposer(
                &signing_context,
                &nuls_crypto::Ed25519Engine,
                &selected_signer,
            )
            .unwrap();
        engine
            .verify_block_proposer(&signing_context, &header)
            .unwrap();

        header.signature = None;
        header
            .sign_proposer(&signing_context, &nuls_crypto::Ed25519Engine, &wrong_signer)
            .unwrap();
        assert!(engine
            .verify_block_proposer(&signing_context, &header)
            .is_err());
    }

    #[test]
    fn queued_fraud_and_vrf_slashes_are_packed_with_configured_ratios() {
        let config = AipowConsensusConfig::default();
        let mut engine_config = optional_ai_engine_config();
        let aipow = engine_config.aipow.as_mut().unwrap();
        aipow.min_viable_miners = 1;
        aipow.safe_halt_miners = 1;
        aipow.slash_burn_ratio = 40;
        aipow.fraudulent_proof_slash_ratio = 20;
        aipow.vrf_absent_slash_ratio = 5;
        let mut engine = AipowEngine::new(engine_config).unwrap();
        let fraud_miner = miner(1, config.miner_deposit_min, 1_000_000);
        let mut fraud_proof = SubmitComputeProofData::new(
            NulsHash::digest(b"fraud-challenge"),
            fraud_miner.miner_address,
            1_000_000,
            2_000,
            12,
            canonical_gpu_claim_hash(&fraud_miner.declared_gpu),
        );
        fraud_proof.checkpoints[0].state_hash = NulsHash::digest(b"fraudulent-checkpoint");
        let fraud_evidence = FraudulentComputeProofEvidence::new(12, fraud_proof.clone());
        engine.miners_mut().register_miner(fraud_miner).unwrap();
        engine
            .miners_mut()
            .register_miner(miner(2, config.miner_deposit_min, 500_000))
            .unwrap();

        engine
            .queue_fraudulent_compute_proof_evidence_slash(&fraud_evidence)
            .unwrap();
        engine
            .queue_fraudulent_compute_proof_evidence_slash(&fraud_evidence)
            .unwrap();
        assert_eq!(engine.pending_slash_count(), 1);
        engine.queue_vrf_absent_slash(&address(2), 12, 3).unwrap();
        assert_eq!(engine.pending_slash_count(), 2);

        let round = engine.round_for(12, 12).unwrap();
        let mut transactions = engine.build_system_transactions(1, 12, &round).unwrap();
        assert_eq!(transactions.len(), 2);
        assert!(transactions
            .iter()
            .all(|transaction| transaction.tx_type == TxType::SlashMiner));
        let fraud_slash = SlashMinerData::decode_tx_data(&transactions[0].tx_data).unwrap();
        let vrf_slash = SlashMinerData::decode_tx_data(&transactions[1].tx_data).unwrap();
        assert_eq!(fraud_slash.miner_address, address(1));
        assert_eq!(fraud_slash.reason_code, 7);
        assert_eq!(
            fraud_slash.evidence_hash,
            fraudulent_compute_proof_evidence_hash(&fraud_proof)
        );
        assert_eq!(fraud_slash.slash_ratio_percent, 20);
        assert_eq!(
            fraud_slash.slashed_amount,
            ratio_amount(config.miner_deposit_min, 20)
        );
        assert_eq!(
            fraud_slash.burned_amount,
            ratio_amount(fraud_slash.slashed_amount, 40)
        );
        assert_eq!(
            fraud_slash.governance_amount,
            fraud_slash
                .slashed_amount
                .saturating_sub(fraud_slash.burned_amount)
        );
        assert_eq!(vrf_slash.miner_address, address(2));
        assert_eq!(vrf_slash.reason_code, 10);
        assert_eq!(vrf_slash.slash_ratio_percent, 5);
        assert_eq!(
            vrf_slash.slashed_amount,
            ratio_amount(config.miner_deposit_min, 5)
        );
        assert_eq!(
            vrf_slash.burned_amount,
            ratio_amount(vrf_slash.slashed_amount, 40)
        );

        let coinbase = engine.build_coinbase(1, 12, &round, 0).unwrap().unwrap();
        transactions.push(coinbase);
        let block = test_block(12, transactions);
        engine.receive_block(1, &block).unwrap();
        assert_eq!(engine.pending_slash_count(), 0);
        let miner_one = engine.miners().get_miner(&address(1)).unwrap();
        assert_eq!(miner_one.status, MinerStatus::Active);
        assert_eq!(
            miner_one.deposit,
            config
                .miner_deposit_min
                .saturating_sub(ratio_amount(config.miner_deposit_min, 20))
        );
        let miner_two = engine.miners().get_miner(&address(2)).unwrap();
        assert_eq!(miner_two.status, MinerStatus::Active);
        assert_eq!(
            miner_two.deposit,
            config
                .miner_deposit_min
                .saturating_sub(ratio_amount(config.miner_deposit_min, 5))
        );

        engine.rollback_block(1, &block).unwrap();
        assert_eq!(engine.pending_slash_count(), 2);
        assert_eq!(
            engine.miners().get_miner(&address(1)).unwrap().deposit,
            config.miner_deposit_min
        );
        assert_eq!(
            engine.miners().get_miner(&address(2)).unwrap().deposit,
            config.miner_deposit_min
        );
    }

    #[test]
    fn vrf_absence_evidence_round_trips_and_queues_deterministic_slash() {
        let config = AipowConsensusConfig::default();
        let mut engine_config = optional_ai_engine_config();
        let aipow = engine_config.aipow.as_mut().unwrap();
        aipow.min_viable_miners = 1;
        aipow.safe_halt_miners = 1;
        aipow.vrf_absent_slash_ratio = 5;
        let mut engine = AipowEngine::new(engine_config).unwrap();
        engine
            .miners_mut()
            .register_miner(miner(3, config.miner_deposit_min, 10_000))
            .unwrap();

        let evidence = VrfAbsenceEvidence::new(21, address(3), 2);
        assert_eq!(
            evidence.evidence_hash,
            vrf_absence_evidence_hash(&address(3), 21, 2)
        );
        let envelope = AipowEvidence::from(evidence.clone());
        assert_eq!(
            AipowEvidence::decode_evidence(&envelope.to_bytes()).unwrap(),
            envelope
        );

        engine.queue_vrf_absence_evidence_slash(&evidence).unwrap();
        let round = engine.round_for(21, 21).unwrap();
        let slash_tx = engine
            .build_system_transactions(1, 21, &round)
            .unwrap()
            .into_iter()
            .find(|tx| tx.tx_type == TxType::SlashMiner)
            .unwrap();
        let slash = SlashMinerData::decode_tx_data(&slash_tx.tx_data).unwrap();
        assert_eq!(slash.miner_address, address(3));
        assert_eq!(slash.reason_code, 10);
        assert_eq!(slash.slash_ratio_percent, 5);
        assert_eq!(slash.evidence_hash, evidence.evidence_hash);
    }

    #[test]
    fn reports_suspend_and_slash_miners() {
        let config = AipowConsensusConfig::default();
        let mut engine = AipowEngine::new(engine_config()).unwrap();
        engine
            .miners_mut()
            .register_miner(miner(1, config.miner_deposit_min, 100))
            .unwrap();

        engine
            .report_yellow_card(
                1,
                &address(1),
                10,
                PenaltyReason::ComputeChallengeFailed { fail_count: 3 },
            )
            .unwrap();
        assert_eq!(
            engine.miners().get_miner(&address(1)).unwrap().status,
            MinerStatus::Suspended
        );

        let slash_tx = engine
            .report_red_card(1, &address(1), 11, PenaltyReason::FraudulentComputeProof)
            .unwrap();
        assert!(slash_tx.is_none());
        assert_eq!(engine.pending_slash_count(), 1);

        let round = engine.round_for(11, 11).unwrap();
        let system_transactions = engine.build_system_transactions(1, 11, &round).unwrap();
        assert_eq!(system_transactions.len(), 1);
        assert_eq!(system_transactions[0].tx_type, TxType::SlashMiner);
        let miner = engine.miners().get_miner(&address(1)).unwrap();
        assert_eq!(miner.status, MinerStatus::Suspended);
        assert_eq!(miner.deposit, config.miner_deposit_min);

        let block = test_block(11, system_transactions);
        engine.receive_block(1, &block).unwrap();
        assert_eq!(engine.pending_slash_count(), 0);
        let miner = engine.miners().get_miner(&address(1)).unwrap();
        assert_eq!(miner.status, MinerStatus::Stopped);
        assert_eq!(miner.deposit, 0);

        engine.rollback_block(1, &block).unwrap();
        assert_eq!(engine.pending_slash_count(), 1);
        let miner = engine.miners().get_miner(&address(1)).unwrap();
        assert_eq!(miner.status, MinerStatus::Suspended);
        assert_eq!(miner.deposit, config.miner_deposit_min);
    }

    #[test]
    fn concrete_engine_replaces_builtin_aipow_registry_entry() {
        let mut registry = ConsensusEngineRegistry::default();
        register_with_registry(&mut registry);
        let engine = registry.create_default().unwrap();

        assert_eq!(engine.consensus_type(), ConsensusType::Aipow);
        assert_eq!(
            engine.consensus_specific_tx_types(),
            AIPOW_CONSENSUS_TX_TYPES
        );
    }
    include!("mainnet_regression_tests.rs");
    include!("economics_regression_tests.rs");
}
