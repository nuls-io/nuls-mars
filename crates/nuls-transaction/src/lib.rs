//! Transaction construction, hashing, signing, routing, and basic validation.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};

use ark_bls12_381::{Bls12_381, Fr};
use ark_ff::PrimeField;
use ark_groth16::{Groth16, Proof, VerifyingKey};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use nuls_core::protocol::{
    tx_type, MAX_ACCESS_LIST_ITEMS, MAX_ACCESS_LIST_PAYLOAD_LEN, MAX_COIN_DATA_LEN,
    MAX_COIN_INPUTS, MAX_COIN_OUTPUTS, MAX_ENCRYPTED_NOTE_LEN, MAX_PAYMASTER_DATA_LEN,
    MAX_PRIVACY_PROOF_LEN, MAX_REMARK_LEN, MAX_SHIELDED_INPUTS, MAX_SHIELDED_OUTPUTS,
    MAX_SPONSOR_PAYLOAD_LEN, MAX_STATE_SLOT_LEN, MAX_TRANSACTION_SIGNATURES, MAX_TX_DATA_LEN,
    TX_SIGNING_DOMAIN,
};
use nuls_core::serialize::{write_var_bytes, write_var_u64, NulsDecode, NulsEncode, NulsReader};
use nuls_core::{
    Address, AddressType, Amount, ChainId, CoreError, CryptoSuite, NulsHash, NA_PER_NULS,
};
use nuls_crypto::{
    CryptoEngine, CryptoRegistry, KemCiphertext, KemPublicKey, KemSecretKey, KeyPair,
    SignatureBundle,
};
use rand_core::{OsRng, RngCore};
use rlp::{Rlp, RlpStream};
use secp256k1::ecdsa::{RecoverableSignature, RecoveryId};
use secp256k1::{Message, PublicKey, Secp256k1};
use sha3::{Digest, Keccak256, Sha3_512};
use thiserror::Error;

mod energy_delegation;
pub use energy_delegation::*;
mod privacy_circuit;
pub use privacy_circuit::*;
pub mod poc;
pub use poc::*;

pub type Result<T> = std::result::Result<T, TransactionError>;

pub const PRIVACY_PROOF_BINDING_V1: u8 = 1;
pub const PRIVACY_PROOF_GROTH16_BLS12_381_V1: u8 = 2;
pub const PRIVACY_PROOF_SPEND_OUTPUT_V1: u8 = 3;
/// The native asset id is fixed for the current single-asset privacy profile.
/// Multi-asset privacy transactions require a new circuit/profile that binds
/// the asset id as a public input.
pub const PRIVACY_NATIVE_ASSET_ID: u16 = 1;
/// Maximum number of signer addresses in a chain-level multisig account.
/// Keeping this bounded makes transaction admission and signature verification
/// deterministic even when a transaction is received from an untrusted peer.
pub const MAX_MULTISIG_SIGNERS: usize = 32;
pub const MULTISIG_VERSION_V1: u8 = 1;
const MULTISIG_REMARK_MAGIC: &[u8; 8] = b"NMSIGV1\0";
const MULTISIG_DESCRIPTOR_DOMAIN: &[u8] = b"NULS-MULTISIG-ACCOUNT-V1";
const MAX_MULTISIG_REMARK_PAYLOAD_LEN: usize =
    MAX_REMARK_LEN + MULTISIG_REMARK_MAGIC.len() + 1 + 1 + MAX_MULTISIG_SIGNERS * 72 + 16;
const PRIVACY_PUBLIC_INPUT_DOMAIN: &[u8] = b"NULS-PRIVACY-PUBLIC-INPUT-V1";
const PRIVACY_BINDING_PROOF_DOMAIN: &[u8] = b"NULS-PRIVACY-BINDING-PROOF-V1";
const PRIVACY_NOTE_V2_MAGIC: &[u8; 4] = b"NPN2";
const PRIVACY_NOTE_COMMITMENT_DOMAIN: &[u8] = b"NULS-PRIVACY-NOTE-COMMITMENT-V2";
const PRIVACY_NOTE_NULLIFIER_DOMAIN: &[u8] = b"NULS-PRIVACY-NOTE-NULLIFIER-V2";
const MAX_PRIVACY_VIEWING_KEY_LEN: usize = 4096;
const VIEWING_KEY_NOTE_MAGIC: &[u8; 4] = b"NVK1";
const VIEWING_KEY_NOTE_V2_MAGIC: &[u8; 4] = b"NVK2";
const VIEWING_KEY_NOTE_V3_MAGIC: &[u8; 4] = b"NVK3";
const VIEWING_KEY_HASH_DOMAIN: &[u8] = b"NULS-VIEWING-KEY-HASH-V1";
const VIEWING_KEY_NOTE_AEAD_DOMAIN: &[u8] = b"NULS-VIEWING-KEY-NOTE-AEAD-V2";
const VIEWING_KEY_NOTE_NONCE_LEN: usize = 12;
const MAX_ETHEREUM_RAW_TX_LEN: usize = 256 * 1024;
pub use nuls_core::protocol::EVM_BLOCK_GAS_LIMIT;
pub const EVM_BLOCK_GAS_TARGET: u64 = EVM_BLOCK_GAS_LIMIT / 2;
pub const EVM_DEFAULT_GAS_LIMIT: u64 = 1_000_000;
pub const EVM_DELETE_GAS_USED: u64 = 21_000;
pub const EVM_INITIAL_BASE_FEE_PER_GAS_NA: u64 = 100;
pub const EVM_BASE_FEE_CHANGE_DENOMINATOR: u64 = 8;
pub const BURN_FOR_ENERGY_DATA_V1: u8 = 1;
pub const AI_SERVICE_DATA_V1: u8 = 1;
pub const AI_SERVICE_DATA_V2: u8 = 2;
pub const AI_SERVICE_DATA_CURRENT: u8 = AI_SERVICE_DATA_V2;
pub const AI_BACKEND_MODE_SELF_HOSTED: u8 = 0;
pub const AI_BACKEND_MODE_RELAY: u8 = 1;
pub const MAX_AI_SERVICE_STRING_BYTES: usize = 4096;
pub const MAX_AI_SERVICE_CAPABILITIES: usize = 16;
pub const BURN_FOR_ENERGY_MIN_AMOUNT_NA_V1: Amount = NA_PER_NULS;
pub const BURN_ENERGY_BONUS_TIERS_V1: [(u64, u64); 4] = [
    (100, 1_100),
    (1_000, 1_200),
    (10_000, 1_300),
    (u64::MAX, 1_400),
];

/// Explicit policy for privacy proof admission.
///
/// The legacy binding proof is retained for compatibility and unit tests, but
/// it is not a proof of value conservation or spend authorization. Production
/// callers must use [`PrivacyProofPolicy::production`] (or pin an independently
/// reviewed Groth16 verification key) so an arbitrary transaction cannot choose
/// its own verifier policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrivacyProofPolicy {
    pub allow_binding_v1: bool,
    pub groth16_verifying_key_hash: Option<NulsHash>,
    pub spend_output_v1_verifying_key_hash: Option<NulsHash>,
}

impl PrivacyProofPolicy {
    pub const fn development_compatibility() -> Self {
        Self {
            allow_binding_v1: true,
            groth16_verifying_key_hash: None,
            spend_output_v1_verifying_key_hash: None,
        }
    }

    pub const fn production() -> Self {
        Self {
            allow_binding_v1: false,
            groth16_verifying_key_hash: None,
            spend_output_v1_verifying_key_hash: None,
        }
    }

    pub const fn production_with_groth16_verifying_key_hash(
        groth16_verifying_key_hash: NulsHash,
    ) -> Self {
        Self {
            allow_binding_v1: false,
            groth16_verifying_key_hash: Some(groth16_verifying_key_hash),
            spend_output_v1_verifying_key_hash: None,
        }
    }

    /// Strict proof validation for an explicitly isolated testnet fixture.
    /// The historical name is retained for API compatibility; the public
    /// deterministic VK does not authorize mainnet privacy activation.
    pub fn production_with_fixed_spend_output_v1() -> Self {
        Self {
            allow_binding_v1: false,
            groth16_verifying_key_hash: None,
            spend_output_v1_verifying_key_hash: Some(privacy_spend_output_v1_verifying_key_hash()),
        }
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TransactionError {
    #[error("PoC transaction is invalid: {0}")]
    InvalidPoc(String),
    #[error("transaction already signed")]
    AlreadySigned,
    #[error("transaction is missing a signature")]
    MissingSignature,
    #[error("signature public key does not match the sender address")]
    SenderSignatureMismatch,
    #[error("multisig authorization is invalid: {0}")]
    InvalidMultisig(String),
    #[error("crypto verification failed: {0}")]
    Crypto(String),
    #[error("transfer amount must be greater than zero")]
    ZeroAmount,
    #[error("coin input and output totals differ")]
    UnbalancedCoinData,
    #[error("invalid coin data: {0}")]
    InvalidCoinData(String),
    #[error("transaction chain id {transaction_chain_id} does not match address chain id {address_chain_id}")]
    AddressChainMismatch {
        transaction_chain_id: u16,
        address_chain_id: u16,
    },
    #[error("amount arithmetic overflow")]
    AmountOverflow,
    #[error("unknown transaction type: {0}")]
    UnknownTxType(u16),
    #[error("unknown sponsor type: {0}")]
    UnknownSponsorType(u8),
    #[error("invalid optional payload tag: {0}")]
    InvalidOptionalTag(u8),
    #[error("transaction type already registered: {0}")]
    DuplicateTxType(u16),
    #[error("transaction already exists in pool: {0:?}")]
    DuplicateTransaction(NulsHash),
    #[error("invalid transaction type: {0}")]
    InvalidTxType(u16),
    #[error("transaction pool max size must be greater than zero")]
    InvalidPoolSize,
    #[error("transaction pool max memory must be greater than zero")]
    InvalidPoolMemory,
    #[error("transaction exceeds the transaction pool memory limit of {limit} bytes")]
    TransactionPoolMemoryLimitExceeded { limit: u64 },
    #[error(
        "sponsor data is disabled until the sponsored-transaction authorization protocol is active"
    )]
    SponsorDataDisabled,
    #[error("coinbase transaction is invalid: {0}")]
    InvalidCoinbase(String),
    #[error("AIPOW consensus transaction is invalid: {0}")]
    InvalidAipowConsensus(String),
    #[error("contract transaction is invalid: {0}")]
    InvalidContract(String),
    #[error("privacy transaction is invalid: {0}")]
    InvalidPrivacy(String),
    #[error("AI service transaction is invalid: {0}")]
    InvalidAiService(String),
    #[error("system transaction cannot enter the transaction pool: {0}")]
    SystemTransactionNotPoolable(u16),
    #[error("decode failed: {0}")]
    Core(#[from] CoreError),
    #[error("trailing bytes after transaction decode")]
    TrailingBytes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ModuleId {
    Account,
    Ledger,
    Transaction,
    ConsensusAipow,
    ConsensusPoc,
    ConsensusPbft,
    Privacy,
    Contract,
    AiService,
    Application(u16),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VmType {
    Wasm,
    Evm,
    Svm,
    Move,
    Custom(u8),
}

impl VmType {
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Wasm => 1,
            Self::Evm => 2,
            Self::Svm => 3,
            Self::Move => 4,
            Self::Custom(id) => id,
        }
    }

    pub fn from_u8(value: u8) -> Self {
        match value {
            1 => Self::Wasm,
            2 => Self::Evm,
            3 => Self::Svm,
            4 => Self::Move,
            other => Self::Custom(other),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TxRoute {
    System(ModuleId),
    Consensus(ModuleId),
    Service(ModuleId),
    Privacy,
    Vm(VmType),
    Application(ModuleId),
}

pub trait TxTypeRegistry {
    fn register(&mut self, tx_type: u16, route: TxRoute) -> Result<()>;
    fn route(&self, tx_type: u16) -> Option<TxRoute>;
}

#[derive(Debug, Clone, Default)]
pub struct InMemoryTxTypeRegistry {
    routes: HashMap<u16, TxRoute>,
}

impl InMemoryTxTypeRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_canonical_types() -> Result<Self> {
        let mut registry = Self::new();
        registry.register_canonical_types()?;
        Ok(registry)
    }

    pub fn register_canonical_types(&mut self) -> Result<()> {
        for tx_type in [
            tx_type::COIN_BASE,
            tx_type::TRANSFER,
            tx_type::CROSS_CHAIN,
            tx_type::REGISTER_CHAIN_AND_ASSET,
            tx_type::DESTROY_CHAIN_AND_ASSET,
            tx_type::ADD_ASSET_TO_CHAIN,
            tx_type::REMOVE_ASSET_FROM_CHAIN,
            tx_type::VERIFIER_CHANGE,
            tx_type::VERIFIER_INIT,
            tx_type::LEDGER_ASSET_REG_TRANSFER,
            tx_type::REGISTER_PAYMASTER,
            tx_type::DEPOSIT_PAYMASTER_FUND,
            tx_type::WITHDRAW_PAYMASTER_FUND,
        ] {
            self.register(tx_type, TxRoute::System(ModuleId::Transaction))?;
        }

        for tx_type in [
            tx_type::REGISTER_AGENT,
            tx_type::DELEGATE,
            tx_type::CANCEL_DELEGATE,
            tx_type::YELLOW_CARD_PENALTY,
            tx_type::RED_CARD_PENALTY,
            tx_type::STOP_AGENT,
            tx_type::APPEND_AGENT_DEPOSIT,
            tx_type::REDUCE_AGENT_DEPOSIT,
        ] {
            self.register(tx_type, TxRoute::Consensus(ModuleId::ConsensusPoc))?;
        }

        for tx_type in [
            tx_type::CREATE_CONTRACT,
            tx_type::CALL_CONTRACT,
            tx_type::DELETE_CONTRACT,
            tx_type::CONTRACT_TRANSFER,
            tx_type::CONTRACT_RETURN_GAS,
            tx_type::CONTRACT_CREATE_AGENT,
            tx_type::CONTRACT_DELEGATE,
            tx_type::CONTRACT_CANCEL_DELEGATE,
            tx_type::CONTRACT_STOP_AGENT,
            tx_type::CONTRACT_TOKEN_CROSS_TRANSFER,
        ] {
            self.register(tx_type, TxRoute::Vm(VmType::Evm))?;
        }

        for tx_type in [
            tx_type::REGISTER_AI_MINER,
            tx_type::STOP_AI_MINER,
            tx_type::SUBMIT_COMPUTE_PROOF,
            tx_type::EPOCH_TRANSITION,
            tx_type::SLASH_MINER,
        ] {
            self.register(tx_type, TxRoute::Consensus(ModuleId::ConsensusAipow))?;
        }

        for tx_type in [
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
        ] {
            self.register(tx_type, TxRoute::Consensus(ModuleId::ConsensusPbft))?;
        }

        for tx_type in [
            tx_type::SHIELD_TRANSFER,
            tx_type::SHIELDED_TRANSFER,
            tx_type::UNSHIELD_TRANSFER,
            tx_type::SHIELDED_MULTI_ASSET,
        ] {
            self.register(tx_type, TxRoute::Privacy)?;
        }

        for tx_type in [
            tx_type::REGISTER_MODEL,
            tx_type::UNREGISTER_MODEL,
            tx_type::STAKE_FOR_ENERGY,
            tx_type::UNSTAKE_ENERGY,
            tx_type::BURN_FOR_ENERGY,
            tx_type::CLAIM_ENERGY,
            tx_type::ENERGY_CONSUMPTION,
            tx_type::DELEGATE_ENERGY,
            tx_type::RECLAIM_ENERGY_DELEGATION,
            tx_type::PLACE_RENTAL_ORDER,
            tx_type::CANCEL_RENTAL_ORDER,
            tx_type::MATCH_RENTAL_ORDER,
            tx_type::SETTLE_ENERGY_RENTAL,
            tx_type::SERVICE_EPOCH_TRANSITION,
        ] {
            self.register(tx_type, TxRoute::Service(ModuleId::AiService))?;
        }

        Ok(())
    }
}

impl TxTypeRegistry for InMemoryTxTypeRegistry {
    fn register(&mut self, tx_type: u16, route: TxRoute) -> Result<()> {
        if tx_type == 0 {
            return Err(TransactionError::InvalidTxType(tx_type));
        }
        if self.routes.contains_key(&tx_type) {
            return Err(TransactionError::DuplicateTxType(tx_type));
        }
        self.routes.insert(tx_type, route);
        Ok(())
    }

    fn route(&self, tx_type: u16) -> Option<TxRoute> {
        self.routes.get(&tx_type).copied()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum TxType {
    RegisterAgent = tx_type::REGISTER_AGENT,
    Delegate = tx_type::DELEGATE,
    CancelDelegate = tx_type::CANCEL_DELEGATE,
    YellowCard = tx_type::YELLOW_CARD_PENALTY,
    RedCard = tx_type::RED_CARD_PENALTY,
    StopAgent = tx_type::STOP_AGENT,
    AppendDeposit = tx_type::APPEND_AGENT_DEPOSIT,
    ReduceDeposit = tx_type::REDUCE_AGENT_DEPOSIT,
    CoinBase = tx_type::COIN_BASE,
    Transfer = tx_type::TRANSFER,
    CreateContract = tx_type::CREATE_CONTRACT,
    CallContract = tx_type::CALL_CONTRACT,
    DeleteContract = tx_type::DELETE_CONTRACT,
    RegisterAiMiner = tx_type::REGISTER_AI_MINER,
    StopAiMiner = tx_type::STOP_AI_MINER,
    SubmitComputeProof = tx_type::SUBMIT_COMPUTE_PROOF,
    EpochTransition = tx_type::EPOCH_TRANSITION,
    SlashMiner = tx_type::SLASH_MINER,
    ShieldTransfer = tx_type::SHIELD_TRANSFER,
    ShieldedTransfer = tx_type::SHIELDED_TRANSFER,
    UnshieldTransfer = tx_type::UNSHIELD_TRANSFER,
    RegisterModel = tx_type::REGISTER_MODEL,
    UnregisterModel = tx_type::UNREGISTER_MODEL,
    StakeForEnergy = tx_type::STAKE_FOR_ENERGY,
    UnstakeEnergy = tx_type::UNSTAKE_ENERGY,
    BurnForEnergy = tx_type::BURN_FOR_ENERGY,
    ClaimEnergy = tx_type::CLAIM_ENERGY,
    EnergyConsumption = tx_type::ENERGY_CONSUMPTION,
    DelegateEnergy = tx_type::DELEGATE_ENERGY,
    ReclaimEnergyDelegation = tx_type::RECLAIM_ENERGY_DELEGATION,
    PlaceRentalOrder = tx_type::PLACE_RENTAL_ORDER,
    CancelRentalOrder = tx_type::CANCEL_RENTAL_ORDER,
    MatchRentalOrder = tx_type::MATCH_RENTAL_ORDER,
    SettleEnergyRental = tx_type::SETTLE_ENERGY_RENTAL,
    ServiceEpochTransition = tx_type::SERVICE_EPOCH_TRANSITION,
}

impl TryFrom<u16> for TxType {
    type Error = TransactionError;

    fn try_from(value: u16) -> Result<Self> {
        match value {
            tx_type::REGISTER_AGENT => Ok(Self::RegisterAgent),
            tx_type::DELEGATE => Ok(Self::Delegate),
            tx_type::CANCEL_DELEGATE => Ok(Self::CancelDelegate),
            tx_type::YELLOW_CARD_PENALTY => Ok(Self::YellowCard),
            tx_type::RED_CARD_PENALTY => Ok(Self::RedCard),
            tx_type::STOP_AGENT => Ok(Self::StopAgent),
            tx_type::APPEND_AGENT_DEPOSIT => Ok(Self::AppendDeposit),
            tx_type::REDUCE_AGENT_DEPOSIT => Ok(Self::ReduceDeposit),
            tx_type::COIN_BASE => Ok(Self::CoinBase),
            tx_type::TRANSFER => Ok(Self::Transfer),
            tx_type::CREATE_CONTRACT => Ok(Self::CreateContract),
            tx_type::CALL_CONTRACT => Ok(Self::CallContract),
            tx_type::DELETE_CONTRACT => Ok(Self::DeleteContract),
            tx_type::REGISTER_AI_MINER => Ok(Self::RegisterAiMiner),
            tx_type::STOP_AI_MINER => Ok(Self::StopAiMiner),
            tx_type::SUBMIT_COMPUTE_PROOF => Ok(Self::SubmitComputeProof),
            tx_type::EPOCH_TRANSITION => Ok(Self::EpochTransition),
            tx_type::SLASH_MINER => Ok(Self::SlashMiner),
            tx_type::SHIELD_TRANSFER => Ok(Self::ShieldTransfer),
            tx_type::SHIELDED_TRANSFER => Ok(Self::ShieldedTransfer),
            tx_type::UNSHIELD_TRANSFER => Ok(Self::UnshieldTransfer),
            tx_type::REGISTER_MODEL => Ok(Self::RegisterModel),
            tx_type::UNREGISTER_MODEL => Ok(Self::UnregisterModel),
            tx_type::STAKE_FOR_ENERGY => Ok(Self::StakeForEnergy),
            tx_type::UNSTAKE_ENERGY => Ok(Self::UnstakeEnergy),
            tx_type::BURN_FOR_ENERGY => Ok(Self::BurnForEnergy),
            tx_type::CLAIM_ENERGY => Ok(Self::ClaimEnergy),
            tx_type::ENERGY_CONSUMPTION => Ok(Self::EnergyConsumption),
            tx_type::DELEGATE_ENERGY => Ok(Self::DelegateEnergy),
            tx_type::RECLAIM_ENERGY_DELEGATION => Ok(Self::ReclaimEnergyDelegation),
            tx_type::PLACE_RENTAL_ORDER => Ok(Self::PlaceRentalOrder),
            tx_type::CANCEL_RENTAL_ORDER => Ok(Self::CancelRentalOrder),
            tx_type::MATCH_RENTAL_ORDER => Ok(Self::MatchRentalOrder),
            tx_type::SETTLE_ENERGY_RENTAL => Ok(Self::SettleEnergyRental),
            tx_type::SERVICE_EPOCH_TRANSITION => Ok(Self::ServiceEpochTransition),
            other => Err(TransactionError::UnknownTxType(other)),
        }
    }
}

impl TxType {
    pub const fn is_ai_rental(self) -> bool {
        matches!(
            self,
            Self::ReclaimEnergyDelegation
                | Self::PlaceRentalOrder
                | Self::CancelRentalOrder
                | Self::MatchRentalOrder
                | Self::SettleEnergyRental
        )
    }

    pub const fn is_ai_service(self) -> bool {
        matches!(
            self,
            Self::RegisterModel
                | Self::UnregisterModel
                | Self::StakeForEnergy
                | Self::UnstakeEnergy
                | Self::BurnForEnergy
                | Self::ClaimEnergy
                | Self::EnergyConsumption
                | Self::DelegateEnergy
                | Self::ReclaimEnergyDelegation
                | Self::PlaceRentalOrder
                | Self::CancelRentalOrder
                | Self::MatchRentalOrder
                | Self::SettleEnergyRental
                | Self::ServiceEpochTransition
        )
    }
}

impl NulsEncode for TxType {
    fn encode(&self, out: &mut Vec<u8>) {
        (*self as u16).encode(out);
    }
}

/// Version-one payload for an irreversible native-asset burn that credits
/// deterministic AI service energy. The amount is repeated in coin data and
/// must match exactly so signatures bind both the economic and service views.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BurnForEnergyDataV1 {
    pub owner: Address,
    pub amount_na: Amount,
}

/// Canonical payloads for AI service transactions. These payloads are kept in
/// the transaction crate so signatures, hashing, relay, and block replay all
/// use the same wire representation; the AI service crate owns execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AiServiceTxDataV1 {
    RegisterModel {
        provider: Address,
        model_id: [u8; 32],
        model_name: String,
        model_family: String,
        model_size: String,
        capabilities: Vec<u8>,
        engine: String,
        /// 0 = self-hosted, 1 = relay. Older V1 payloads omit this trailing
        /// byte and decode as self-hosted for backward compatibility.
        backend_mode: u8,
        endpoint: String,
        avg_tokens_per_second: u32,
    },
    UnregisterModel {
        provider: Address,
        model_id: [u8; 32],
    },
    StakeForEnergy {
        owner: Address,
        amount_na: Amount,
    },
    UnstakeEnergy {
        owner: Address,
        amount_na: Amount,
    },
    BurnForEnergy(BurnForEnergyDataV1),
    ClaimEnergy {
        provider: Address,
        reward_id: NulsHash,
        energy_amount: u64,
    },
    EnergyConsumption {
        consumer: Address,
        amount: u64,
    },
    DelegateEnergy {
        delegator: Address,
        receiver: Address,
        amount: u64,
        lock_epochs: u16,
    },
    ReclaimEnergyDelegation {
        delegator: Address,
        delegation_hash: NulsHash,
    },
    PlaceRentalOrder {
        seller: Address,
        order_id: NulsHash,
        energy_amount: u64,
        price_per_energy: Amount,
        duration_epochs: u16,
    },
    CancelRentalOrder {
        seller: Address,
        order_id: NulsHash,
    },
    MatchRentalOrder {
        buyer: Address,
        order_id: NulsHash,
        energy_amount: u64,
        lock_epochs: u16,
    },
    SettleEnergyRental {
        rental_id: NulsHash,
    },
    ServiceEpochTransition {
        height: u64,
    },
}

impl AiServiceTxDataV1 {
    pub fn tx_type(&self) -> TxType {
        match self {
            Self::RegisterModel { .. } => TxType::RegisterModel,
            Self::UnregisterModel { .. } => TxType::UnregisterModel,
            Self::StakeForEnergy { .. } => TxType::StakeForEnergy,
            Self::UnstakeEnergy { .. } => TxType::UnstakeEnergy,
            Self::BurnForEnergy(_) => TxType::BurnForEnergy,
            Self::ClaimEnergy { .. } => TxType::ClaimEnergy,
            Self::EnergyConsumption { .. } => TxType::EnergyConsumption,
            Self::DelegateEnergy { .. } => TxType::DelegateEnergy,
            Self::ReclaimEnergyDelegation { .. } => TxType::ReclaimEnergyDelegation,
            Self::PlaceRentalOrder { .. } => TxType::PlaceRentalOrder,
            Self::CancelRentalOrder { .. } => TxType::CancelRentalOrder,
            Self::MatchRentalOrder { .. } => TxType::MatchRentalOrder,
            Self::SettleEnergyRental { .. } => TxType::SettleEnergyRental,
            Self::ServiceEpochTransition { .. } => TxType::ServiceEpochTransition,
        }
    }

    pub fn owner(&self) -> Option<Address> {
        match self {
            Self::RegisterModel { provider, .. }
            | Self::UnregisterModel { provider, .. }
            | Self::ClaimEnergy { provider, .. } => Some(*provider),
            Self::StakeForEnergy { owner, .. }
            | Self::UnstakeEnergy { owner, .. }
            | Self::BurnForEnergy(BurnForEnergyDataV1 { owner, .. }) => Some(*owner),
            Self::EnergyConsumption { consumer, .. } => Some(*consumer),
            Self::DelegateEnergy { delegator, .. }
            | Self::PlaceRentalOrder {
                seller: delegator, ..
            }
            | Self::ReclaimEnergyDelegation { delegator, .. }
            | Self::CancelRentalOrder {
                seller: delegator, ..
            } => Some(*delegator),
            Self::MatchRentalOrder { buyer, .. } => Some(*buyer),
            Self::SettleEnergyRental { .. } | Self::ServiceEpochTransition { .. } => None,
        }
    }

    pub fn decode_from_transaction(transaction: &Transaction) -> Result<Self> {
        let expected = transaction.tx_type;
        if !expected.is_ai_service() {
            return Err(TransactionError::InvalidAiService(
                "expected an AI service transaction".to_owned(),
            ));
        }
        let mut reader = NulsReader::new(&transaction.tx_data);
        let version = u8::decode(&mut reader)?;
        if version != AI_SERVICE_DATA_V1 && version != AI_SERVICE_DATA_V2 && version != 3 {
            return Err(TransactionError::InvalidAiService(format!(
                "unsupported AI service payload version {version}"
            )));
        }
        if expected.is_ai_rental() != (version == 3) {
            return Err(TransactionError::InvalidAiService(
                "funded rental transactions require application payload v3; legacy rental history requires a new genesis".into(),
            ));
        }
        let data = match expected {
            TxType::RegisterModel => {
                let provider = Address::decode(&mut reader)?;
                let model_id = reader.read_array()?;
                let model_name = decode_ai_string(&mut reader)?;
                let model_family = decode_ai_string(&mut reader)?;
                let model_size = decode_ai_string(&mut reader)?;
                let capabilities = decode_ai_capabilities(&mut reader)?;
                let engine = decode_ai_string(&mut reader)?;
                let endpoint = decode_ai_string(&mut reader)?;
                let avg_tokens_per_second = u32::decode(&mut reader)?;
                let backend_mode = if version == AI_SERVICE_DATA_V1 || reader.is_finished() {
                    AI_BACKEND_MODE_SELF_HOSTED
                } else {
                    u8::decode(&mut reader)?
                };
                Self::RegisterModel {
                    provider,
                    model_id,
                    model_name,
                    model_family,
                    model_size,
                    capabilities,
                    engine,
                    backend_mode,
                    endpoint,
                    avg_tokens_per_second,
                }
            }
            TxType::UnregisterModel => Self::UnregisterModel {
                provider: Address::decode(&mut reader)?,
                model_id: reader.read_array()?,
            },
            TxType::StakeForEnergy => Self::StakeForEnergy {
                owner: Address::decode(&mut reader)?,
                amount_na: Amount::decode(&mut reader)?,
            },
            TxType::UnstakeEnergy => Self::UnstakeEnergy {
                owner: Address::decode(&mut reader)?,
                amount_na: Amount::decode(&mut reader)?,
            },
            TxType::BurnForEnergy => Self::BurnForEnergy(BurnForEnergyDataV1 {
                owner: Address::decode(&mut reader)?,
                amount_na: Amount::decode(&mut reader)?,
            }),
            TxType::ClaimEnergy => Self::ClaimEnergy {
                provider: Address::decode(&mut reader)?,
                reward_id: NulsHash::decode(&mut reader)?,
                energy_amount: u64::decode(&mut reader)?,
            },
            TxType::EnergyConsumption => Self::EnergyConsumption {
                consumer: Address::decode(&mut reader)?,
                amount: u64::decode(&mut reader)?,
            },
            TxType::DelegateEnergy => Self::DelegateEnergy {
                delegator: Address::decode(&mut reader)?,
                receiver: Address::decode(&mut reader)?,
                amount: u64::decode(&mut reader)?,
                lock_epochs: u16::decode(&mut reader)?,
            },
            TxType::ReclaimEnergyDelegation => Self::ReclaimEnergyDelegation {
                delegator: Address::decode(&mut reader)?,
                delegation_hash: NulsHash::decode(&mut reader)?,
            },
            TxType::PlaceRentalOrder => Self::PlaceRentalOrder {
                seller: Address::decode(&mut reader)?,
                order_id: NulsHash::decode(&mut reader)?,
                energy_amount: u64::decode(&mut reader)?,
                price_per_energy: Amount::decode(&mut reader)?,
                duration_epochs: u16::decode(&mut reader)?,
            },
            TxType::CancelRentalOrder => Self::CancelRentalOrder {
                seller: Address::decode(&mut reader)?,
                order_id: NulsHash::decode(&mut reader)?,
            },
            TxType::MatchRentalOrder => Self::MatchRentalOrder {
                buyer: Address::decode(&mut reader)?,
                order_id: NulsHash::decode(&mut reader)?,
                energy_amount: u64::decode(&mut reader)?,
                lock_epochs: u16::decode(&mut reader)?,
            },
            TxType::SettleEnergyRental => Self::SettleEnergyRental {
                rental_id: NulsHash::decode(&mut reader)?,
            },
            TxType::ServiceEpochTransition => Self::ServiceEpochTransition {
                height: u64::decode(&mut reader)?,
            },
            _ => unreachable!("AI service type checked above"),
        };
        if !reader.is_finished() {
            return Err(TransactionError::TrailingBytes);
        }
        Ok(data)
    }
}

impl NulsEncode for AiServiceTxDataV1 {
    fn encode(&self, out: &mut Vec<u8>) {
        (if self.tx_type().is_ai_rental() {
            3u8
        } else {
            AI_SERVICE_DATA_CURRENT
        })
        .encode(out);
        match self {
            Self::RegisterModel {
                provider,
                model_id,
                model_name,
                model_family,
                model_size,
                capabilities,
                engine,
                backend_mode,
                endpoint,
                avg_tokens_per_second,
            } => {
                provider.encode(out);
                out.extend_from_slice(model_id);
                encode_ai_string(out, model_name);
                encode_ai_string(out, model_family);
                encode_ai_string(out, model_size);
                write_var_bytes(out, capabilities);
                encode_ai_string(out, engine);
                encode_ai_string(out, endpoint);
                avg_tokens_per_second.encode(out);
                backend_mode.encode(out);
            }
            Self::UnregisterModel { provider, model_id } => {
                provider.encode(out);
                out.extend_from_slice(model_id);
            }
            Self::StakeForEnergy { owner, amount_na }
            | Self::UnstakeEnergy { owner, amount_na } => {
                owner.encode(out);
                amount_na.encode(out);
            }
            Self::BurnForEnergy(BurnForEnergyDataV1 { owner, amount_na }) => {
                owner.encode(out);
                amount_na.encode(out);
            }
            Self::ClaimEnergy {
                provider,
                reward_id,
                energy_amount,
            } => {
                provider.encode(out);
                reward_id.encode(out);
                energy_amount.encode(out);
            }
            Self::EnergyConsumption { consumer, amount } => {
                consumer.encode(out);
                amount.encode(out);
            }
            Self::DelegateEnergy {
                delegator,
                receiver,
                amount,
                lock_epochs,
            } => {
                delegator.encode(out);
                receiver.encode(out);
                amount.encode(out);
                lock_epochs.encode(out);
            }
            Self::ReclaimEnergyDelegation {
                delegator,
                delegation_hash,
            } => {
                delegator.encode(out);
                delegation_hash.encode(out);
            }
            Self::PlaceRentalOrder {
                seller,
                order_id,
                energy_amount,
                price_per_energy,
                duration_epochs,
            } => {
                seller.encode(out);
                order_id.encode(out);
                energy_amount.encode(out);
                price_per_energy.encode(out);
                duration_epochs.encode(out);
            }
            Self::CancelRentalOrder { seller, order_id } => {
                seller.encode(out);
                order_id.encode(out);
            }
            Self::MatchRentalOrder {
                buyer,
                order_id,
                energy_amount,
                lock_epochs,
            } => {
                buyer.encode(out);
                order_id.encode(out);
                energy_amount.encode(out);
                lock_epochs.encode(out);
            }
            Self::SettleEnergyRental { rental_id } => rental_id.encode(out),
            Self::ServiceEpochTransition { height } => height.encode(out),
        }
    }
}

fn encode_ai_string(out: &mut Vec<u8>, value: &str) {
    write_var_bytes(out, value.as_bytes());
}

fn decode_ai_string(reader: &mut NulsReader<'_>) -> Result<String> {
    let bytes = reader.read_var_bytes(MAX_AI_SERVICE_STRING_BYTES)?;
    String::from_utf8(bytes).map_err(|_| {
        TransactionError::InvalidAiService("AI service string is not UTF-8".to_owned())
    })
}

fn decode_ai_capabilities(reader: &mut NulsReader<'_>) -> Result<Vec<u8>> {
    let bytes = reader.read_var_bytes(MAX_AI_SERVICE_CAPABILITIES)?;
    Ok(bytes)
}

impl BurnForEnergyDataV1 {
    pub fn decode_from_transaction(transaction: &Transaction) -> Result<Self> {
        if transaction.tx_type != TxType::BurnForEnergy {
            return Err(TransactionError::InvalidAiService(
                "expected BURN_FOR_ENERGY transaction".to_owned(),
            ));
        }
        let mut reader = NulsReader::new(&transaction.tx_data);
        let version = u8::decode(&mut reader)?;
        if version != BURN_FOR_ENERGY_DATA_V1 {
            return Err(TransactionError::InvalidAiService(format!(
                "unsupported burn-for-energy payload version {version}"
            )));
        }
        let data = Self {
            owner: Address::decode(&mut reader)?,
            amount_na: Amount::decode(&mut reader)?,
        };
        if !reader.is_finished() {
            return Err(TransactionError::TrailingBytes);
        }
        Ok(data)
    }
}

impl NulsEncode for BurnForEnergyDataV1 {
    fn encode(&self, out: &mut Vec<u8>) {
        BURN_FOR_ENERGY_DATA_V1.encode(out);
        self.owner.encode(out);
        self.amount_na.encode(out);
    }
}

/// Deterministic version-one burn conversion. Fractional NULS are burned but
/// do not receive energy; every intermediate operation is checked.
pub fn burn_energy_v1(amount_na: Amount) -> Result<u64> {
    if amount_na < BURN_FOR_ENERGY_MIN_AMOUNT_NA_V1 {
        return Err(TransactionError::InvalidAiService(format!(
            "burn amount must be at least {BURN_FOR_ENERGY_MIN_AMOUNT_NA_V1} NA"
        )));
    }
    let whole_nuls =
        u64::try_from(amount_na / NA_PER_NULS).map_err(|_| TransactionError::AmountOverflow)?;
    let mut remaining = whole_nuls;
    let mut total_energy = 0u64;
    let mut previous_threshold = 0u64;
    for (threshold, rate) in BURN_ENERGY_BONUS_TIERS_V1 {
        if remaining == 0 {
            break;
        }
        let tier_capacity = threshold
            .checked_sub(previous_threshold)
            .ok_or(TransactionError::AmountOverflow)?;
        let used_in_tier = remaining.min(tier_capacity);
        let tier_energy = used_in_tier
            .checked_mul(rate)
            .ok_or(TransactionError::AmountOverflow)?;
        total_energy = total_energy
            .checked_add(tier_energy)
            .ok_or(TransactionError::AmountOverflow)?;
        remaining -= used_in_tier;
        previous_threshold = threshold;
    }
    Ok(total_energy)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoinFrom {
    pub address: Address,
    pub amount: Amount,
}

impl NulsEncode for CoinFrom {
    fn encode(&self, out: &mut Vec<u8>) {
        self.address.encode(out);
        self.amount.encode(out);
    }
}

impl CoinFrom {
    fn decode(reader: &mut NulsReader<'_>) -> Result<Self> {
        Ok(Self {
            address: Address::decode(reader)?,
            amount: Amount::decode(reader)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoinTo {
    pub address: Address,
    pub amount: Amount,
}

impl NulsEncode for CoinTo {
    fn encode(&self, out: &mut Vec<u8>) {
        self.address.encode(out);
        self.amount.encode(out);
    }
}

impl CoinTo {
    fn decode(reader: &mut NulsReader<'_>) -> Result<Self> {
        Ok(Self {
            address: Address::decode(reader)?,
            amount: Amount::decode(reader)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoinData {
    pub from: Vec<CoinFrom>,
    pub to: Vec<CoinTo>,
}

impl CoinData {
    pub fn single_transfer(from: Address, to: Address, amount: Amount) -> Self {
        Self {
            from: vec![CoinFrom {
                address: from,
                amount,
            }],
            to: vec![CoinTo {
                address: to,
                amount,
            }],
        }
    }

    pub fn input_total(&self) -> Result<Amount> {
        self.from.iter().try_fold(0u128, |total, coin| {
            total
                .checked_add(coin.amount)
                .ok_or(TransactionError::AmountOverflow)
        })
    }

    pub fn output_total(&self) -> Result<Amount> {
        self.to.iter().try_fold(0u128, |total, coin| {
            total
                .checked_add(coin.amount)
                .ok_or(TransactionError::AmountOverflow)
        })
    }

    pub fn fee(&self) -> Result<Amount> {
        let input_total = self.input_total()?;
        let output_total = self.output_total()?;
        input_total
            .checked_sub(output_total)
            .ok_or(TransactionError::UnbalancedCoinData)
    }

    pub fn validate_inputs_cover_outputs(&self) -> Result<()> {
        self.fee().map(|_| ())
    }

    pub fn validate_balanced(&self) -> Result<()> {
        let input_total = self.from.iter().try_fold(0u128, |total, coin| {
            total
                .checked_add(coin.amount)
                .ok_or(TransactionError::AmountOverflow)
        })?;
        let output_total = self.to.iter().try_fold(0u128, |total, coin| {
            total
                .checked_add(coin.amount)
                .ok_or(TransactionError::AmountOverflow)
        })?;

        if input_total != output_total {
            return Err(TransactionError::UnbalancedCoinData);
        }
        Ok(())
    }

    fn decode(reader: &mut NulsReader<'_>) -> Result<Self> {
        let from_len = read_bounded_len(reader, MAX_COIN_INPUTS)?;
        let mut from = Vec::with_capacity(from_len);
        for _ in 0..from_len {
            from.push(CoinFrom::decode(reader)?);
        }

        let to_len = read_bounded_len(reader, MAX_COIN_OUTPUTS)?;
        let mut to = Vec::with_capacity(to_len);
        for _ in 0..to_len {
            to.push(CoinTo::decode(reader)?);
        }

        Ok(Self { from, to })
    }
}

impl NulsEncode for CoinData {
    fn encode(&self, out: &mut Vec<u8>) {
        write_var_u64(out, self.from.len() as u64);
        for coin in &self.from {
            coin.encode(out);
        }

        write_var_u64(out, self.to.len() as u64);
        for coin in &self.to {
            coin.encode(out);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateKey {
    pub address: Address,
    pub slot: Vec<u8>,
}

impl NulsEncode for StateKey {
    fn encode(&self, out: &mut Vec<u8>) {
        self.address.encode(out);
        write_var_bytes(out, &self.slot);
    }
}

impl StateKey {
    fn decode(reader: &mut NulsReader<'_>) -> Result<Self> {
        Ok(Self {
            address: Address::decode(reader)?,
            slot: reader.read_var_bytes(MAX_STATE_SLOT_LEN)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessList {
    pub reads: Vec<StateKey>,
    pub writes: Vec<StateKey>,
}

impl NulsEncode for AccessList {
    fn encode(&self, out: &mut Vec<u8>) {
        write_var_u64(out, self.reads.len() as u64);
        for key in &self.reads {
            key.encode(out);
        }

        write_var_u64(out, self.writes.len() as u64);
        for key in &self.writes {
            key.encode(out);
        }
    }
}

impl AccessList {
    fn decode(reader: &mut NulsReader<'_>) -> Result<Self> {
        let reads_len = read_bounded_len(reader, MAX_ACCESS_LIST_ITEMS)?;
        let mut reads = Vec::with_capacity(reads_len);
        for _ in 0..reads_len {
            reads.push(StateKey::decode(reader)?);
        }

        let writes_len = read_bounded_len(reader, MAX_ACCESS_LIST_ITEMS)?;
        let mut writes = Vec::with_capacity(writes_len);
        for _ in 0..writes_len {
            writes.push(StateKey::decode(reader)?);
        }

        Ok(Self { reads, writes })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SponsorType {
    Account = 0,
    Contract = 1,
}

impl TryFrom<u8> for SponsorType {
    type Error = TransactionError;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            0 => Ok(Self::Account),
            1 => Ok(Self::Contract),
            other => Err(TransactionError::UnknownSponsorType(other)),
        }
    }
}

impl NulsEncode for SponsorType {
    fn encode(&self, out: &mut Vec<u8>) {
        (*self as u8).encode(out);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SponsorData {
    pub sponsor_type: SponsorType,
    pub sponsor_address: Address,
    pub max_fee: Amount,
    pub valid_until_height: u64,
    pub sponsor_nonce: u64,
    pub paymaster_data: Vec<u8>,
    pub sponsor_signature: Option<SignatureBundle>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractCreateData {
    pub vm_type: VmType,
    pub bytecode: Vec<u8>,
    pub gas_limit: u64,
    pub value: Amount,
    pub max_fee_per_gas: u64,
    pub max_priority_fee_per_gas: u64,
    pub ethereum_raw_tx: Option<Vec<u8>>,
}

impl ContractCreateData {
    pub fn decode_from_transaction(transaction: &Transaction) -> Result<Self> {
        let mut reader = NulsReader::new(&transaction.tx_data);
        let data = Self::decode(&mut reader)?;
        if !reader.is_finished() {
            return Err(TransactionError::TrailingBytes);
        }
        Ok(data)
    }

    fn decode(reader: &mut NulsReader<'_>) -> Result<Self> {
        let vm_type = VmType::from_u8(u8::decode(reader)?);
        let bytecode = reader.read_var_bytes(MAX_TX_DATA_LEN)?;
        let ethereum_raw_tx = if reader.is_finished() {
            None
        } else {
            let bytes = reader.read_var_bytes(MAX_ETHEREUM_RAW_TX_LEN)?;
            (!bytes.is_empty()).then_some(bytes)
        };
        let gas_limit = if reader.is_finished() {
            0
        } else {
            u64::decode(reader)?
        };
        let value = if reader.is_finished() {
            0
        } else {
            Amount::decode(reader)?
        };
        let max_fee_per_gas = if reader.is_finished() {
            0
        } else {
            u64::decode(reader)?
        };
        let max_priority_fee_per_gas = if reader.is_finished() {
            0
        } else {
            u64::decode(reader)?
        };
        Ok(Self {
            vm_type,
            bytecode,
            gas_limit,
            value,
            max_fee_per_gas,
            max_priority_fee_per_gas,
            ethereum_raw_tx,
        })
    }
}

impl NulsEncode for ContractCreateData {
    fn encode(&self, out: &mut Vec<u8>) {
        self.vm_type.as_u8().encode(out);
        write_var_bytes(out, &self.bytecode);
        write_var_bytes(out, self.ethereum_raw_tx.as_deref().unwrap_or(&[]));
        self.gas_limit.encode(out);
        self.value.encode(out);
        self.max_fee_per_gas.encode(out);
        self.max_priority_fee_per_gas.encode(out);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractCallData {
    pub vm_type: VmType,
    pub contract_address: Address,
    pub input: Vec<u8>,
    pub gas_limit: u64,
    pub value: Amount,
    pub max_fee_per_gas: u64,
    pub max_priority_fee_per_gas: u64,
    pub ethereum_raw_tx: Option<Vec<u8>>,
}

impl ContractCallData {
    pub fn decode_from_transaction(transaction: &Transaction) -> Result<Self> {
        let mut reader = NulsReader::new(&transaction.tx_data);
        let data = Self::decode(&mut reader)?;
        if !reader.is_finished() {
            return Err(TransactionError::TrailingBytes);
        }
        Ok(data)
    }

    fn decode(reader: &mut NulsReader<'_>) -> Result<Self> {
        let vm_type = VmType::from_u8(u8::decode(reader)?);
        let contract_address = Address::decode(reader)?;
        let input = reader.read_var_bytes(MAX_TX_DATA_LEN)?;
        let ethereum_raw_tx = if reader.is_finished() {
            None
        } else {
            let bytes = reader.read_var_bytes(MAX_ETHEREUM_RAW_TX_LEN)?;
            (!bytes.is_empty()).then_some(bytes)
        };
        let gas_limit = if reader.is_finished() {
            0
        } else {
            u64::decode(reader)?
        };
        let value = if reader.is_finished() {
            0
        } else {
            Amount::decode(reader)?
        };
        let max_fee_per_gas = if reader.is_finished() {
            0
        } else {
            u64::decode(reader)?
        };
        let max_priority_fee_per_gas = if reader.is_finished() {
            0
        } else {
            u64::decode(reader)?
        };
        Ok(Self {
            vm_type,
            contract_address,
            input,
            gas_limit,
            value,
            max_fee_per_gas,
            max_priority_fee_per_gas,
            ethereum_raw_tx,
        })
    }
}

impl NulsEncode for ContractCallData {
    fn encode(&self, out: &mut Vec<u8>) {
        self.vm_type.as_u8().encode(out);
        self.contract_address.encode(out);
        write_var_bytes(out, &self.input);
        write_var_bytes(out, self.ethereum_raw_tx.as_deref().unwrap_or(&[]));
        self.gas_limit.encode(out);
        self.value.encode(out);
        self.max_fee_per_gas.encode(out);
        self.max_priority_fee_per_gas.encode(out);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractDeleteData {
    pub vm_type: VmType,
    pub contract_address: Address,
    pub gas_limit: u64,
    pub value: Amount,
    pub max_fee_per_gas: u64,
    pub max_priority_fee_per_gas: u64,
    pub ethereum_raw_tx: Option<Vec<u8>>,
}

impl ContractDeleteData {
    pub fn decode_from_transaction(transaction: &Transaction) -> Result<Self> {
        let mut reader = NulsReader::new(&transaction.tx_data);
        let data = Self::decode(&mut reader)?;
        if !reader.is_finished() {
            return Err(TransactionError::TrailingBytes);
        }
        Ok(data)
    }

    fn decode(reader: &mut NulsReader<'_>) -> Result<Self> {
        let vm_type = VmType::from_u8(u8::decode(reader)?);
        let contract_address = Address::decode(reader)?;
        let ethereum_raw_tx = if reader.is_finished() {
            None
        } else {
            let bytes = reader.read_var_bytes(MAX_ETHEREUM_RAW_TX_LEN)?;
            (!bytes.is_empty()).then_some(bytes)
        };
        let gas_limit = if reader.is_finished() {
            0
        } else {
            u64::decode(reader)?
        };
        let value = if reader.is_finished() {
            0
        } else {
            Amount::decode(reader)?
        };
        let max_fee_per_gas = if reader.is_finished() {
            0
        } else {
            u64::decode(reader)?
        };
        let max_priority_fee_per_gas = if reader.is_finished() {
            0
        } else {
            u64::decode(reader)?
        };
        Ok(Self {
            vm_type,
            contract_address,
            gas_limit,
            value,
            max_fee_per_gas,
            max_priority_fee_per_gas,
            ethereum_raw_tx,
        })
    }
}

impl NulsEncode for ContractDeleteData {
    fn encode(&self, out: &mut Vec<u8>) {
        self.vm_type.as_u8().encode(out);
        self.contract_address.encode(out);
        write_var_bytes(out, self.ethereum_raw_tx.as_deref().unwrap_or(&[]));
        self.gas_limit.encode(out);
        self.value.encode(out);
        self.max_fee_per_gas.encode(out);
        self.max_priority_fee_per_gas.encode(out);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum EthereumContractTxKind {
    Create,
    Call([u8; 20]),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DecodedEthereumContractTx {
    chain_id: u64,
    nonce: u64,
    kind: EthereumContractTxKind,
    input: Vec<u8>,
    gas_limit: u64,
    value: Amount,
    max_fee_per_gas: u64,
    max_priority_fee_per_gas: u64,
    signer: [u8; 20],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContractGasFeeCaps {
    pub gas_limit: u64,
    pub max_fee_per_gas: u64,
    pub max_priority_fee_per_gas: u64,
}

impl ContractGasFeeCaps {
    pub fn effective_gas_price(self, base_fee_per_gas: u64) -> Result<u64> {
        if self.max_fee_per_gas == 0 {
            return Ok(base_fee_per_gas);
        }
        if self.max_fee_per_gas < base_fee_per_gas {
            return Err(TransactionError::InvalidContract(format!(
                "max fee per gas {} is below block base fee {}",
                self.max_fee_per_gas, base_fee_per_gas
            )));
        }
        let priority = self
            .max_priority_fee_per_gas
            .min(self.max_fee_per_gas.saturating_sub(base_fee_per_gas));
        Ok(base_fee_per_gas.saturating_add(priority))
    }
}

pub fn next_evm_base_fee_per_gas(parent_base_fee: u64, parent_gas_used: u64) -> u64 {
    next_evm_base_fee_per_gas_with_policy(
        parent_base_fee,
        parent_gas_used,
        EVM_INITIAL_BASE_FEE_PER_GAS_NA,
        EVM_BASE_FEE_CHANGE_DENOMINATOR,
    )
}

/// Calculate the next EVM base fee using chain-selected economic parameters.
/// The legacy [`next_evm_base_fee_per_gas`] wrapper preserves the protocol
/// defaults for callers that do not have a chain configuration yet.
pub fn next_evm_base_fee_per_gas_with_policy(
    parent_base_fee: u64,
    parent_gas_used: u64,
    initial_base_fee_per_gas: u64,
    change_denominator: u64,
) -> u64 {
    let initial_base_fee_per_gas = initial_base_fee_per_gas.max(1);
    let change_denominator = change_denominator.max(1);
    let parent_base_fee = parent_base_fee.max(initial_base_fee_per_gas);
    if parent_gas_used == EVM_BLOCK_GAS_TARGET {
        return parent_base_fee;
    }
    if parent_gas_used > EVM_BLOCK_GAS_TARGET {
        let gas_delta = parent_gas_used.saturating_sub(EVM_BLOCK_GAS_TARGET);
        let delta = (u128::from(parent_base_fee) * u128::from(gas_delta)
            / u128::from(EVM_BLOCK_GAS_TARGET)
            / u128::from(change_denominator))
        .max(1)
        .min(u128::from(u64::MAX)) as u64;
        parent_base_fee.saturating_add(delta)
    } else {
        let gas_delta = EVM_BLOCK_GAS_TARGET.saturating_sub(parent_gas_used);
        let delta = (u128::from(parent_base_fee) * u128::from(gas_delta)
            / u128::from(EVM_BLOCK_GAS_TARGET)
            / u128::from(change_denominator))
        .min(u128::from(u64::MAX)) as u64;
        parent_base_fee
            .saturating_sub(delta)
            .max(initial_base_fee_per_gas)
    }
}

fn evm_external_address(chain_id: ChainId, evm_address: [u8; 20]) -> Address {
    let mut public_key_hash = [0u8; NulsHash::LENGTH];
    public_key_hash[NulsHash::LENGTH - 20..].copy_from_slice(&evm_address);
    Address::from_public_key_hash(
        chain_id,
        AddressType::External,
        CryptoSuite::PqHigh,
        public_key_hash,
    )
}

fn keccak256(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

fn ethereum_address_from_public_key(public_key: &PublicKey) -> [u8; 20] {
    let uncompressed = public_key.serialize_uncompressed();
    let hash = keccak256(&uncompressed[1..]);
    let mut address = [0u8; 20];
    address.copy_from_slice(&hash[12..]);
    address
}

fn decode_rlp_u64(rlp: &Rlp<'_>) -> Result<u64> {
    let bytes = rlp
        .data()
        .map_err(|err| TransactionError::InvalidContract(err.to_string()))?;
    if bytes.len() > 8 {
        return Err(TransactionError::InvalidContract(
            "ethereum u64 field exceeds 8 bytes".to_owned(),
        ));
    }
    let mut out = 0u64;
    for byte in bytes {
        out = out
            .checked_mul(256)
            .and_then(|value| value.checked_add(u64::from(*byte)))
            .ok_or(TransactionError::AmountOverflow)?;
    }
    Ok(out)
}

fn decode_rlp_u128(rlp: &Rlp<'_>) -> Result<u128> {
    let bytes = rlp
        .data()
        .map_err(|err| TransactionError::InvalidContract(err.to_string()))?;
    if bytes.len() > 16 {
        return Err(TransactionError::InvalidContract(
            "ethereum u128 field exceeds 16 bytes".to_owned(),
        ));
    }
    let mut out = 0u128;
    for byte in bytes {
        out = out
            .checked_mul(256)
            .and_then(|value| value.checked_add(u128::from(*byte)))
            .ok_or(TransactionError::AmountOverflow)?;
    }
    Ok(out)
}

fn decode_rlp_bytes(rlp: &Rlp<'_>, max_len: usize) -> Result<Vec<u8>> {
    let bytes = rlp
        .data()
        .map_err(|err| TransactionError::InvalidContract(err.to_string()))?;
    if bytes.len() > max_len {
        return Err(TransactionError::InvalidContract(format!(
            "ethereum field exceeds max length {max_len}"
        )));
    }
    Ok(bytes.to_vec())
}

fn decode_rlp_address(rlp: &Rlp<'_>) -> Result<Option<[u8; 20]>> {
    let bytes = rlp
        .data()
        .map_err(|err| TransactionError::InvalidContract(err.to_string()))?;
    if bytes.is_empty() {
        return Ok(None);
    }
    let bytes: [u8; 20] = bytes.try_into().map_err(|_| {
        TransactionError::InvalidContract("ethereum address must be 20 bytes".to_owned())
    })?;
    Ok(Some(bytes))
}

fn decode_signature_component(rlp: &Rlp<'_>) -> Result<[u8; 32]> {
    let bytes = rlp
        .data()
        .map_err(|err| TransactionError::InvalidContract(err.to_string()))?;
    if bytes.len() > 32 {
        return Err(TransactionError::InvalidContract(
            "ethereum signature scalar exceeds 32 bytes".to_owned(),
        ));
    }
    let mut out = [0u8; 32];
    out[32 - bytes.len()..].copy_from_slice(bytes);
    Ok(out)
}

fn recover_ethereum_signer(
    message_hash: [u8; 32],
    recid: i32,
    r: [u8; 32],
    s: [u8; 32],
) -> Result<[u8; 20]> {
    let mut compact = [0u8; 64];
    compact[..32].copy_from_slice(&r);
    compact[32..].copy_from_slice(&s);
    let recovery_id = RecoveryId::try_from(recid)
        .map_err(|err| TransactionError::InvalidContract(format!("invalid recovery id: {err}")))?;
    let signature = RecoverableSignature::from_compact(&compact, recovery_id).map_err(|err| {
        TransactionError::InvalidContract(format!("invalid recoverable signature: {err}"))
    })?;
    let secp = Secp256k1::new();
    let message = Message::from_digest(message_hash);
    let public_key = secp.recover_ecdsa(message, &signature).map_err(|err| {
        TransactionError::InvalidContract(format!("recover ethereum signer: {err}"))
    })?;
    Ok(ethereum_address_from_public_key(&public_key))
}

fn decode_ethereum_raw_contract_tx(raw_tx: &[u8]) -> Result<DecodedEthereumContractTx> {
    if raw_tx.is_empty() {
        return Err(TransactionError::InvalidContract(
            "ethereum raw tx must not be empty".to_owned(),
        ));
    }
    match raw_tx[0] {
        0x02 => decode_eip1559_raw_contract_tx(raw_tx),
        prefix if prefix >= 0xc0 => decode_legacy_raw_contract_tx(raw_tx),
        other => Err(TransactionError::InvalidContract(format!(
            "unsupported ethereum raw tx type 0x{other:02x}"
        ))),
    }
}

fn decode_legacy_raw_contract_tx(raw_tx: &[u8]) -> Result<DecodedEthereumContractTx> {
    let rlp = Rlp::new(raw_tx);
    if !rlp.is_list()
        || rlp
            .item_count()
            .map_err(|err| TransactionError::InvalidContract(err.to_string()))?
            != 9
    {
        return Err(TransactionError::InvalidContract(
            "legacy ethereum raw tx must be a 9-item list".to_owned(),
        ));
    }
    let nonce = decode_rlp_u64(
        &rlp.at(0)
            .map_err(|err| TransactionError::InvalidContract(err.to_string()))?,
    )?;
    let gas_price = decode_rlp_u64(
        &rlp.at(1)
            .map_err(|err| TransactionError::InvalidContract(err.to_string()))?,
    )?;
    let gas_limit = decode_rlp_u64(
        &rlp.at(2)
            .map_err(|err| TransactionError::InvalidContract(err.to_string()))?,
    )?;
    let to = decode_rlp_address(
        &rlp.at(3)
            .map_err(|err| TransactionError::InvalidContract(err.to_string()))?,
    )?;
    let value = decode_rlp_u128(
        &rlp.at(4)
            .map_err(|err| TransactionError::InvalidContract(err.to_string()))?,
    )?;
    let input = decode_rlp_bytes(
        &rlp.at(5)
            .map_err(|err| TransactionError::InvalidContract(err.to_string()))?,
        MAX_TX_DATA_LEN,
    )?;
    let v = decode_rlp_u64(
        &rlp.at(6)
            .map_err(|err| TransactionError::InvalidContract(err.to_string()))?,
    )?;
    if v < 35 {
        return Err(TransactionError::InvalidContract(
            "legacy raw tx must use EIP-155 replay protection".to_owned(),
        ));
    }
    let chain_id = (v - 35) / 2;
    let recid = ((v - 35) % 2) as i32;
    let r = decode_signature_component(
        &rlp.at(7)
            .map_err(|err| TransactionError::InvalidContract(err.to_string()))?,
    )?;
    let s = decode_signature_component(
        &rlp.at(8)
            .map_err(|err| TransactionError::InvalidContract(err.to_string()))?,
    )?;
    let mut sighash_stream = RlpStream::new_list(9);
    for index in 0..6 {
        let item = rlp
            .at(index)
            .map_err(|err| TransactionError::InvalidContract(err.to_string()))?;
        sighash_stream.append_raw(item.as_raw(), 1);
    }
    sighash_stream.append(&chain_id);
    sighash_stream.append(&0u8);
    sighash_stream.append(&0u8);
    let signer = recover_ethereum_signer(keccak256(&sighash_stream.out()), recid, r, s)?;
    let kind = match to {
        Some(address) => EthereumContractTxKind::Call(address),
        None => EthereumContractTxKind::Create,
    };
    Ok(DecodedEthereumContractTx {
        chain_id,
        nonce,
        kind,
        input,
        gas_limit,
        value,
        max_fee_per_gas: gas_price,
        max_priority_fee_per_gas: gas_price,
        signer,
    })
}

fn decode_eip1559_raw_contract_tx(raw_tx: &[u8]) -> Result<DecodedEthereumContractTx> {
    let payload = &raw_tx[1..];
    let rlp = Rlp::new(payload);
    if !rlp.is_list()
        || rlp
            .item_count()
            .map_err(|err| TransactionError::InvalidContract(err.to_string()))?
            != 12
    {
        return Err(TransactionError::InvalidContract(
            "eip1559 raw tx must be a 12-item list".to_owned(),
        ));
    }
    let chain_id = decode_rlp_u64(
        &rlp.at(0)
            .map_err(|err| TransactionError::InvalidContract(err.to_string()))?,
    )?;
    let nonce = decode_rlp_u64(
        &rlp.at(1)
            .map_err(|err| TransactionError::InvalidContract(err.to_string()))?,
    )?;
    let max_priority_fee_per_gas = decode_rlp_u64(
        &rlp.at(2)
            .map_err(|err| TransactionError::InvalidContract(err.to_string()))?,
    )?;
    let max_fee_per_gas = decode_rlp_u64(
        &rlp.at(3)
            .map_err(|err| TransactionError::InvalidContract(err.to_string()))?,
    )?;
    if max_priority_fee_per_gas > max_fee_per_gas {
        return Err(TransactionError::InvalidContract(
            "max priority fee per gas exceeds max fee per gas".to_owned(),
        ));
    }
    let gas_limit = decode_rlp_u64(
        &rlp.at(4)
            .map_err(|err| TransactionError::InvalidContract(err.to_string()))?,
    )?;
    let to = decode_rlp_address(
        &rlp.at(5)
            .map_err(|err| TransactionError::InvalidContract(err.to_string()))?,
    )?;
    let value = decode_rlp_u128(
        &rlp.at(6)
            .map_err(|err| TransactionError::InvalidContract(err.to_string()))?,
    )?;
    let input = decode_rlp_bytes(
        &rlp.at(7)
            .map_err(|err| TransactionError::InvalidContract(err.to_string()))?,
        MAX_TX_DATA_LEN,
    )?;
    let y_parity = decode_rlp_u64(
        &rlp.at(9)
            .map_err(|err| TransactionError::InvalidContract(err.to_string()))?,
    )? as i32;
    let r = decode_signature_component(
        &rlp.at(10)
            .map_err(|err| TransactionError::InvalidContract(err.to_string()))?,
    )?;
    let s = decode_signature_component(
        &rlp.at(11)
            .map_err(|err| TransactionError::InvalidContract(err.to_string()))?,
    )?;
    let mut sighash_stream = RlpStream::new_list(9);
    for index in 0..9 {
        let item = rlp
            .at(index)
            .map_err(|err| TransactionError::InvalidContract(err.to_string()))?;
        sighash_stream.append_raw(item.as_raw(), 1);
    }
    let mut sighash_input = vec![0x02];
    sighash_input.extend_from_slice(&sighash_stream.out());
    let signer = recover_ethereum_signer(keccak256(&sighash_input), y_parity, r, s)?;
    let kind = match to {
        Some(address) => EthereumContractTxKind::Call(address),
        None => EthereumContractTxKind::Create,
    };
    Ok(DecodedEthereumContractTx {
        chain_id,
        nonce,
        kind,
        input,
        gas_limit,
        value,
        max_fee_per_gas,
        max_priority_fee_per_gas,
        signer,
    })
}

impl SponsorData {
    pub fn signing_payload(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_without_signature(&mut out);
        out
    }

    fn encode_without_signature(&self, out: &mut Vec<u8>) {
        self.sponsor_type.encode(out);
        self.sponsor_address.encode(out);
        self.max_fee.encode(out);
        self.valid_until_height.encode(out);
        self.sponsor_nonce.encode(out);
        write_var_bytes(out, &self.paymaster_data);
    }

    fn decode_without_signature(reader: &mut NulsReader<'_>) -> Result<Self> {
        Ok(Self {
            sponsor_type: SponsorType::try_from(u8::decode(reader)?)?,
            sponsor_address: Address::decode(reader)?,
            max_fee: Amount::decode(reader)?,
            valid_until_height: u64::decode(reader)?,
            sponsor_nonce: u64::decode(reader)?,
            paymaster_data: reader.read_var_bytes(MAX_PAYMASTER_DATA_LEN)?,
            sponsor_signature: None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShieldedInput {
    pub nullifier: NulsHash,
    pub anchor: NulsHash,
}

impl NulsEncode for ShieldedInput {
    fn encode(&self, out: &mut Vec<u8>) {
        self.nullifier.encode(out);
        self.anchor.encode(out);
    }
}

impl ShieldedInput {
    fn decode(reader: &mut NulsReader<'_>) -> Result<Self> {
        Ok(Self {
            nullifier: NulsHash::decode(reader)?,
            anchor: NulsHash::decode(reader)?,
        })
    }

    pub fn from_note_for_spend_output_v1(
        note: &PrivacyNoteV2,
        spending_key: &[u8; 32],
        anchor: NulsHash,
    ) -> Result<Self> {
        Ok(Self {
            nullifier: privacy_circuit_nullifier(note, spending_key)?,
            anchor,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShieldedOutput {
    pub commitment: NulsHash,
    pub encrypted_note: Vec<u8>,
}

impl NulsEncode for ShieldedOutput {
    fn encode(&self, out: &mut Vec<u8>) {
        self.commitment.encode(out);
        write_var_bytes(out, &self.encrypted_note);
    }
}

impl ShieldedOutput {
    fn decode(reader: &mut NulsReader<'_>) -> Result<Self> {
        Ok(Self {
            commitment: NulsHash::decode(reader)?,
            encrypted_note: reader.read_var_bytes(MAX_ENCRYPTED_NOTE_LEN)?,
        })
    }

    pub fn from_note(
        registry: &CryptoRegistry,
        viewing_public_key: &KemPublicKey,
        note: &PrivacyNoteV2,
        aad: &[u8],
    ) -> Result<Self> {
        Ok(Self {
            commitment: note.commitment(),
            encrypted_note: note.encrypt(registry, viewing_public_key, aad)?,
        })
    }

    pub fn from_note_for_spend_output_v1(
        registry: &CryptoRegistry,
        viewing_public_key: &KemPublicKey,
        note: &PrivacyNoteV2,
        aad: &[u8],
    ) -> Result<Self> {
        Ok(Self {
            commitment: privacy_circuit_note_commitment(note)?,
            encrypted_note: note.encrypt(registry, viewing_public_key, aad)?,
        })
    }
}

/// Plaintext note contents authenticated by the note commitment and encrypted
/// into an `NVK2` envelope. The amount remains off-chain; the spend/output
/// circuit proves that it matches the commitment and value balance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivacyNoteV2 {
    pub amount: Amount,
    pub asset_chain_id: u16,
    pub asset_id: u16,
    pub recipient_viewing_key: Vec<u8>,
    /// Poseidon commitment to the spend secret. It is encrypted with the
    /// note and is included in the formal spend/output circuit; it is not a
    /// public transaction field.
    pub spending_key_commitment: NulsHash,
    pub randomness: [u8; 32],
}

impl NulsEncode for PrivacyNoteV2 {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(PRIVACY_NOTE_V2_MAGIC);
        self.amount.encode(out);
        self.asset_chain_id.encode(out);
        self.asset_id.encode(out);
        write_var_bytes(out, &self.recipient_viewing_key);
        self.spending_key_commitment.encode(out);
        out.extend_from_slice(&self.randomness);
    }
}

impl PrivacyNoteV2 {
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let Some(rest) = bytes.strip_prefix(PRIVACY_NOTE_V2_MAGIC) else {
            return Err(TransactionError::InvalidPrivacy(
                "note is not a NPN2 privacy note".to_owned(),
            ));
        };
        let mut reader = NulsReader::new(rest);
        let note = Self {
            amount: Amount::decode(&mut reader)?,
            asset_chain_id: u16::decode(&mut reader)?,
            asset_id: u16::decode(&mut reader)?,
            recipient_viewing_key: reader.read_var_bytes(MAX_PRIVACY_VIEWING_KEY_LEN)?,
            spending_key_commitment: NulsHash::decode(&mut reader)?,
            randomness: reader.read_array()?,
        };
        if !reader.is_finished() {
            return Err(TransactionError::TrailingBytes);
        }
        note.validate()?;
        Ok(note)
    }

    pub fn validate(&self) -> Result<()> {
        if self.amount == 0 {
            return Err(TransactionError::ZeroAmount);
        }
        if self.recipient_viewing_key.is_empty() {
            return Err(TransactionError::InvalidPrivacy(
                "privacy note recipient viewing key must not be empty".to_owned(),
            ));
        }
        if self.randomness == [0u8; 32] {
            return Err(TransactionError::InvalidPrivacy(
                "privacy note randomness must not be all zero".to_owned(),
            ));
        }
        if self.spending_key_commitment == NulsHash::default() {
            return Err(TransactionError::InvalidPrivacy(
                "privacy note spending-key commitment must not be empty".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn commitment(&self) -> NulsHash {
        let mut preimage = Vec::new();
        preimage.extend_from_slice(PRIVACY_NOTE_COMMITMENT_DOMAIN);
        self.encode(&mut preimage);
        NulsHash::digest(preimage)
    }

    pub fn nullifier(&self, spending_key: &[u8]) -> Result<NulsHash> {
        self.validate()?;
        if spending_key.is_empty() {
            return Err(TransactionError::InvalidPrivacy(
                "privacy note spending key must not be empty".to_owned(),
            ));
        }
        let mut preimage = Vec::new();
        preimage.extend_from_slice(PRIVACY_NOTE_NULLIFIER_DOMAIN);
        self.commitment().encode(&mut preimage);
        write_var_bytes(&mut preimage, spending_key);
        Ok(NulsHash::digest(preimage))
    }

    pub fn encrypt(
        &self,
        registry: &CryptoRegistry,
        viewing_public_key: &KemPublicKey,
        aad: &[u8],
    ) -> Result<Vec<u8>> {
        self.validate()?;
        if self.recipient_viewing_key != viewing_public_key.bytes {
            return Err(TransactionError::InvalidPrivacy(
                "note recipient does not match encryption public key".to_owned(),
            ));
        }
        Ok(ViewingKeyNoteEnvelopeV3::seal_for_viewing_key(
            registry,
            viewing_public_key,
            &self.to_bytes(),
            aad,
        )?
        .to_bytes())
    }

    pub fn decrypt(
        registry: &CryptoRegistry,
        viewing_public_key_bytes: &[u8],
        viewing_secret_key: &KemSecretKey,
        encrypted_note: &[u8],
        aad: &[u8],
    ) -> Result<Self> {
        let plaintext = if encrypted_note.starts_with(VIEWING_KEY_NOTE_V3_MAGIC) {
            ViewingKeyNoteEnvelopeV3::decode(encrypted_note)?.open_with_viewing_key(
                registry,
                viewing_secret_key,
                aad,
            )?
        } else {
            ViewingKeyNoteEnvelopeV2::decode(encrypted_note)?.open_with_viewing_key(
                registry,
                viewing_public_key_bytes,
                viewing_secret_key,
                aad,
            )?
        };
        let note = Self::decode(&plaintext)?;
        if note.recipient_viewing_key != viewing_public_key_bytes {
            return Err(TransactionError::InvalidPrivacy(
                "decrypted note recipient mismatch".to_owned(),
            ));
        }
        Ok(note)
    }
}

pub fn decode_privacy_note_v2(bytes: &[u8]) -> Option<PrivacyNoteV2> {
    PrivacyNoteV2::decode(bytes).ok()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivacyProof {
    pub verifier_id: u8,
    pub verifying_key: Option<Vec<u8>>,
    pub proof: Vec<u8>,
}

impl PrivacyProof {
    pub fn binding_v1(public_inputs_hash: NulsHash) -> Self {
        let mut preimage = Vec::new();
        preimage.extend_from_slice(PRIVACY_BINDING_PROOF_DOMAIN);
        public_inputs_hash.encode(&mut preimage);
        Self {
            verifier_id: PRIVACY_PROOF_BINDING_V1,
            verifying_key: None,
            proof: NulsHash::digest(preimage).as_bytes().to_vec(),
        }
    }

    pub fn groth16_bls12_381_v1(verifying_key: Vec<u8>, proof: Vec<u8>) -> Self {
        Self {
            verifier_id: PRIVACY_PROOF_GROTH16_BLS12_381_V1,
            verifying_key: Some(verifying_key),
            proof,
        }
    }

    fn verify(&self, public_inputs_hash: NulsHash) -> Result<()> {
        self.verify_with_policy(
            public_inputs_hash,
            &PrivacyProofPolicy::development_compatibility(),
        )
    }

    pub fn verify_with_policy(
        &self,
        public_inputs_hash: NulsHash,
        policy: &PrivacyProofPolicy,
    ) -> Result<()> {
        match self.verifier_id {
            PRIVACY_PROOF_BINDING_V1 => {
                if !policy.allow_binding_v1 {
                    return Err(TransactionError::InvalidPrivacy(
                        "privacy binding proof is not allowed by the active privacy policy"
                            .to_owned(),
                    ));
                }
                let expected = Self::binding_v1(public_inputs_hash);
                if self.proof != expected.proof {
                    return Err(TransactionError::InvalidPrivacy(
                        "privacy binding proof does not match public inputs".to_owned(),
                    ));
                }
                Ok(())
            }
            PRIVACY_PROOF_GROTH16_BLS12_381_V1 => {
                let verifying_key = self.verifying_key.as_ref().ok_or_else(|| {
                    TransactionError::InvalidPrivacy(
                        "Groth16 privacy proof is missing verification key bytes".to_owned(),
                    )
                })?;
                if let Some(expected_verifying_key_hash) = policy.groth16_verifying_key_hash {
                    if NulsHash::digest(verifying_key) != expected_verifying_key_hash {
                        return Err(TransactionError::InvalidPrivacy(
                            "Groth16 privacy verification key does not match the pinned policy hash"
                                .to_owned(),
                        ));
                    }
                } else if !policy.allow_binding_v1 {
                    return Err(TransactionError::InvalidPrivacy(
                        "Groth16 privacy verification key is not pinned by the active privacy policy"
                            .to_owned(),
                    ));
                }
                verify_groth16_bls12_381_privacy_proof(
                    verifying_key,
                    &self.proof,
                    public_inputs_hash,
                )
            }
            PRIVACY_PROOF_SPEND_OUTPUT_V1 => Err(TransactionError::InvalidPrivacy(
                "formal spend/output proof requires the transaction's structured public input vector"
                    .to_owned(),
            )),
            other => Err(TransactionError::InvalidPrivacy(format!(
                "unknown privacy proof verifier id {other}"
            ))),
        }
    }
}

impl NulsEncode for PrivacyProof {
    fn encode(&self, out: &mut Vec<u8>) {
        self.verifier_id.encode(out);
        if self.verifier_id == PRIVACY_PROOF_GROTH16_BLS12_381_V1 {
            write_var_bytes(out, self.verifying_key.as_deref().unwrap_or_default());
        }
        write_var_bytes(out, &self.proof);
    }
}

impl PrivacyProof {
    pub fn spend_output_v1(proof: Vec<u8>) -> Self {
        Self {
            verifier_id: PRIVACY_PROOF_SPEND_OUTPUT_V1,
            verifying_key: None,
            proof,
        }
    }

    pub fn verify_spend_output_v1_with_policy(
        &self,
        public_inputs: &[Fr],
        policy: &PrivacyProofPolicy,
    ) -> Result<()> {
        if self.verifier_id != PRIVACY_PROOF_SPEND_OUTPUT_V1 {
            return Err(TransactionError::InvalidPrivacy(
                "privacy proof is not a spend/output v1 proof".to_owned(),
            ));
        }
        let Some(expected_vk_hash) = policy.spend_output_v1_verifying_key_hash else {
            return Err(TransactionError::InvalidPrivacy(
                "formal spend/output verification key is not pinned by the active privacy policy"
                    .to_owned(),
            ));
        };
        if expected_vk_hash != privacy_spend_output_v1_verifying_key_hash() {
            return Err(TransactionError::InvalidPrivacy(
                "formal spend/output verification key policy does not match the checked-in VK"
                    .to_owned(),
            ));
        }
        verify_privacy_spend_output_v1_proof(&self.proof, public_inputs)
    }

    fn decode(reader: &mut NulsReader<'_>) -> Result<Self> {
        let verifier_id = u8::decode(reader)?;
        let verifying_key = if verifier_id == PRIVACY_PROOF_GROTH16_BLS12_381_V1 {
            Some(reader.read_var_bytes(MAX_PRIVACY_PROOF_LEN)?)
        } else {
            None
        };
        Ok(Self {
            verifier_id,
            verifying_key,
            proof: reader.read_var_bytes(MAX_PRIVACY_PROOF_LEN)?,
        })
    }
}

pub fn privacy_public_input_field(public_inputs_hash: NulsHash) -> Fr {
    Fr::from_le_bytes_mod_order(public_inputs_hash.as_bytes())
}

pub fn verify_groth16_bls12_381_privacy_proof(
    verifying_key_bytes: &[u8],
    proof_bytes: &[u8],
    public_inputs_hash: NulsHash,
) -> Result<()> {
    let mut verifying_key_reader = verifying_key_bytes;
    let verifying_key =
        VerifyingKey::<Bls12_381>::deserialize_compressed(&mut verifying_key_reader).map_err(
            |err| TransactionError::InvalidPrivacy(format!("decode Groth16 verifying key: {err}")),
        )?;
    if !verifying_key_reader.is_empty() {
        return Err(TransactionError::InvalidPrivacy(
            "Groth16 verifying key contains trailing bytes".to_owned(),
        ));
    }
    let mut canonical_verifying_key = Vec::new();
    verifying_key
        .serialize_compressed(&mut canonical_verifying_key)
        .map_err(|err| {
            TransactionError::InvalidPrivacy(format!(
                "encode canonical Groth16 verifying key: {err}"
            ))
        })?;
    if canonical_verifying_key.as_slice() != verifying_key_bytes {
        return Err(TransactionError::InvalidPrivacy(
            "Groth16 verifying key is not canonical compressed encoding".to_owned(),
        ));
    }

    let mut proof_reader = proof_bytes;
    let proof = Proof::<Bls12_381>::deserialize_compressed(&mut proof_reader)
        .map_err(|err| TransactionError::InvalidPrivacy(format!("decode Groth16 proof: {err}")))?;
    if !proof_reader.is_empty() {
        return Err(TransactionError::InvalidPrivacy(
            "Groth16 proof contains trailing bytes".to_owned(),
        ));
    }
    let mut canonical_proof = Vec::new();
    proof
        .serialize_compressed(&mut canonical_proof)
        .map_err(|err| {
            TransactionError::InvalidPrivacy(format!("encode canonical Groth16 proof: {err}"))
        })?;
    if canonical_proof.as_slice() != proof_bytes {
        return Err(TransactionError::InvalidPrivacy(
            "Groth16 proof is not canonical compressed encoding".to_owned(),
        ));
    }
    let prepared_vk = ark_groth16::prepare_verifying_key(&verifying_key);
    let public_input = privacy_public_input_field(public_inputs_hash);
    Groth16::<Bls12_381>::verify_proof(&prepared_vk, &proof, &[public_input])
        .map_err(|err| TransactionError::InvalidPrivacy(format!("verify Groth16 proof: {err}")))?
        .then_some(())
        .ok_or_else(|| TransactionError::InvalidPrivacy("Groth16 proof rejected".to_owned()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewingKeyNoteEnvelope {
    pub viewing_key_hash: NulsHash,
    pub ciphertext: Vec<u8>,
}

impl NulsEncode for ViewingKeyNoteEnvelope {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(VIEWING_KEY_NOTE_MAGIC);
        self.viewing_key_hash.encode(out);
        write_var_bytes(out, &self.ciphertext);
    }
}

impl ViewingKeyNoteEnvelope {
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let Some(rest) = bytes.strip_prefix(VIEWING_KEY_NOTE_MAGIC) else {
            return Err(TransactionError::InvalidPrivacy(
                "encrypted note is not a viewing-key note envelope".to_owned(),
            ));
        };
        let mut reader = NulsReader::new(rest);
        let envelope = Self {
            viewing_key_hash: NulsHash::decode(&mut reader)?,
            ciphertext: reader.read_var_bytes(MAX_ENCRYPTED_NOTE_LEN)?,
        };
        if !reader.is_finished() {
            return Err(TransactionError::TrailingBytes);
        }
        Ok(envelope)
    }

    pub fn matches_viewing_key(&self, viewing_key: &[u8]) -> bool {
        self.viewing_key_hash == viewing_key_hash(viewing_key)
    }
}

pub fn viewing_key_hash(viewing_key: &[u8]) -> NulsHash {
    let mut preimage = Vec::new();
    preimage.extend_from_slice(VIEWING_KEY_HASH_DOMAIN);
    write_var_bytes(&mut preimage, viewing_key);
    NulsHash::digest(preimage)
}

pub fn encode_viewing_key_note(viewing_key: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let envelope = ViewingKeyNoteEnvelope {
        viewing_key_hash: viewing_key_hash(viewing_key),
        ciphertext: ciphertext.to_vec(),
    };
    envelope.to_bytes()
}

pub fn decode_viewing_key_note(bytes: &[u8]) -> Option<ViewingKeyNoteEnvelope> {
    ViewingKeyNoteEnvelope::decode(bytes).ok()
}

/// Versioned authenticated note envelope using ML-KEM for recipient key
/// encapsulation and ChaCha20-Poly1305 for note confidentiality/integrity.
///
/// This is deliberately separate from the legacy `NVK1` scan envelope. A
/// caller must opt into this format explicitly; merely matching a viewing-key
/// hash never counts as decryption or authentication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewingKeyNoteEnvelopeV2 {
    pub viewing_key_hash: NulsHash,
    pub kem_ciphertext: KemCiphertext,
    pub nonce: [u8; VIEWING_KEY_NOTE_NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

impl NulsEncode for ViewingKeyNoteEnvelopeV2 {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(VIEWING_KEY_NOTE_V2_MAGIC);
        self.viewing_key_hash.encode(out);
        self.kem_ciphertext.encode(out);
        out.extend_from_slice(&self.nonce);
        write_var_bytes(out, &self.ciphertext);
    }
}

impl ViewingKeyNoteEnvelopeV2 {
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let Some(rest) = bytes.strip_prefix(VIEWING_KEY_NOTE_V2_MAGIC) else {
            return Err(TransactionError::InvalidPrivacy(
                "encrypted note is not an NVK2 viewing-key note envelope".to_owned(),
            ));
        };
        let mut reader = NulsReader::new(rest);
        let envelope = Self {
            viewing_key_hash: NulsHash::decode(&mut reader)?,
            kem_ciphertext: KemCiphertext::decode(&mut reader)
                .map_err(|err| TransactionError::InvalidPrivacy(err.to_string()))?,
            nonce: reader.read_array::<VIEWING_KEY_NOTE_NONCE_LEN>()?,
            ciphertext: reader.read_var_bytes(MAX_ENCRYPTED_NOTE_LEN)?,
        };
        if !reader.is_finished() {
            return Err(TransactionError::TrailingBytes);
        }
        if envelope.ciphertext.len() < 16 {
            return Err(TransactionError::InvalidPrivacy(
                "NVK2 encrypted note is missing its authentication tag".to_owned(),
            ));
        }
        Ok(envelope)
    }

    pub fn matches_viewing_key(&self, viewing_key: &[u8]) -> bool {
        self.viewing_key_hash == viewing_key_hash(viewing_key)
    }

    pub fn seal_for_viewing_key(
        registry: &CryptoRegistry,
        viewing_public_key: &KemPublicKey,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Self> {
        if plaintext.len() > MAX_ENCRYPTED_NOTE_LEN.saturating_sub(16) {
            return Err(TransactionError::InvalidPrivacy(
                "viewing-key note plaintext exceeds the protocol limit".to_owned(),
            ));
        }
        let (shared_secret, kem_ciphertext) = registry
            .kem_encapsulate(viewing_public_key)
            .map_err(|err| TransactionError::InvalidPrivacy(err.to_string()))?;
        let mut nonce = [0u8; VIEWING_KEY_NOTE_NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);
        let mut envelope = Self {
            viewing_key_hash: viewing_key_hash(&viewing_public_key.bytes),
            kem_ciphertext,
            nonce,
            ciphertext: Vec::new(),
        };
        let aead_aad = envelope.aead_aad(aad);
        let key = viewing_key_note_aead_key(shared_secret.as_bytes(), &aead_aad);
        let cipher = ChaCha20Poly1305::new((&key).into());
        envelope.ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&envelope.nonce),
                Payload {
                    msg: plaintext,
                    aad: &aead_aad,
                },
            )
            .map_err(|_| {
                TransactionError::InvalidPrivacy("failed to encrypt viewing-key note".to_owned())
            })?;
        Ok(envelope)
    }

    pub fn open_with_viewing_key(
        &self,
        registry: &CryptoRegistry,
        viewing_public_key_bytes: &[u8],
        viewing_secret_key: &KemSecretKey,
        aad: &[u8],
    ) -> Result<Vec<u8>> {
        if self.viewing_key_hash != viewing_key_hash(viewing_public_key_bytes) {
            return Err(TransactionError::InvalidPrivacy(
                "viewing-key note is addressed to a different viewing key".to_owned(),
            ));
        }
        if self.ciphertext.len() < 16 {
            return Err(TransactionError::InvalidPrivacy(
                "NVK2 encrypted note is missing its authentication tag".to_owned(),
            ));
        }
        let shared_secret = registry
            .kem_decapsulate(&self.kem_ciphertext, viewing_secret_key)
            .map_err(|err| TransactionError::InvalidPrivacy(err.to_string()))?;
        let aead_aad = self.aead_aad(aad);
        let key = viewing_key_note_aead_key(shared_secret.as_bytes(), &aead_aad);
        let cipher = ChaCha20Poly1305::new((&key).into());
        cipher
            .decrypt(
                Nonce::from_slice(&self.nonce),
                Payload {
                    msg: &self.ciphertext,
                    aad: &aead_aad,
                },
            )
            .map_err(|_| {
                TransactionError::InvalidPrivacy(
                    "viewing-key note authentication failed".to_owned(),
                )
            })
    }

    fn aead_aad(&self, aad: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(VIEWING_KEY_NOTE_AEAD_DOMAIN);
        self.viewing_key_hash.encode(&mut out);
        self.kem_ciphertext.encode(&mut out);
        out.extend_from_slice(&self.nonce);
        write_var_bytes(&mut out, aad);
        out
    }
}

pub fn decode_viewing_key_note_v2(bytes: &[u8]) -> Option<ViewingKeyNoteEnvelopeV2> {
    ViewingKeyNoteEnvelopeV2::decode(bytes).ok()
}

/// Anonymous-recipient envelope. Unlike NVK2, the public wire data contains no
/// stable recipient hash. Recognition requires local KEM decapsulation; a
/// viewing secret must never be sent to an untrusted remote scanning endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewingKeyNoteEnvelopeV3 {
    pub kem_ciphertext: KemCiphertext,
    pub nonce: [u8; VIEWING_KEY_NOTE_NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

impl NulsEncode for ViewingKeyNoteEnvelopeV3 {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(VIEWING_KEY_NOTE_V3_MAGIC);
        self.kem_ciphertext.encode(out);
        out.extend_from_slice(&self.nonce);
        write_var_bytes(out, &self.ciphertext);
    }
}

impl ViewingKeyNoteEnvelopeV3 {
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let rest = bytes
            .strip_prefix(VIEWING_KEY_NOTE_V3_MAGIC)
            .ok_or_else(|| {
                TransactionError::InvalidPrivacy("encrypted note is not NVK3".to_owned())
            })?;
        let mut reader = NulsReader::new(rest);
        let envelope = Self {
            kem_ciphertext: KemCiphertext::decode(&mut reader)
                .map_err(|e| TransactionError::InvalidPrivacy(e.to_string()))?,
            nonce: reader.read_array()?,
            ciphertext: reader.read_var_bytes(MAX_ENCRYPTED_NOTE_LEN)?,
        };
        if !reader.is_finished() || envelope.ciphertext.len() < 16 {
            return Err(TransactionError::InvalidPrivacy(
                "malformed NVK3 envelope".to_owned(),
            ));
        }
        Ok(envelope)
    }

    fn authenticated_data(&self, aad: &[u8]) -> Vec<u8> {
        let mut bytes = b"NULS-VIEWING-KEY-NOTE-AEAD-V3".to_vec();
        self.kem_ciphertext.encode(&mut bytes);
        bytes.extend_from_slice(&self.nonce);
        write_var_bytes(&mut bytes, aad);
        bytes
    }

    pub fn seal_for_viewing_key(
        registry: &CryptoRegistry,
        public: &KemPublicKey,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Self> {
        if plaintext.len() > MAX_ENCRYPTED_NOTE_LEN.saturating_sub(16) {
            return Err(TransactionError::InvalidPrivacy(
                "NVK3 plaintext exceeds limit".to_owned(),
            ));
        }
        let (secret, kem_ciphertext) = registry
            .kem_encapsulate(public)
            .map_err(|e| TransactionError::Crypto(e.to_string()))?;
        let mut envelope = Self {
            kem_ciphertext,
            nonce: [0u8; 12],
            ciphertext: Vec::new(),
        };
        OsRng.fill_bytes(&mut envelope.nonce);
        let auth = envelope.authenticated_data(aad);
        let key = viewing_key_note_aead_key(secret.as_bytes(), &auth);
        envelope.ciphertext = ChaCha20Poly1305::new((&key).into())
            .encrypt(
                Nonce::from_slice(&envelope.nonce),
                Payload {
                    msg: plaintext,
                    aad: &auth,
                },
            )
            .map_err(|_| TransactionError::InvalidPrivacy("NVK3 encryption failed".to_owned()))?;
        if envelope.to_bytes().len() > MAX_ENCRYPTED_NOTE_LEN {
            return Err(TransactionError::InvalidPrivacy(
                "encoded NVK3 envelope exceeds protocol limit".to_owned(),
            ));
        }
        Ok(envelope)
    }

    pub fn open_with_viewing_key(
        &self,
        registry: &CryptoRegistry,
        secret: &KemSecretKey,
        aad: &[u8],
    ) -> Result<Vec<u8>> {
        let shared = registry
            .kem_decapsulate(&self.kem_ciphertext, secret)
            .map_err(|e| TransactionError::Crypto(e.to_string()))?;
        let auth = self.authenticated_data(aad);
        let key = viewing_key_note_aead_key(shared.as_bytes(), &auth);
        ChaCha20Poly1305::new((&key).into())
            .decrypt(
                Nonce::from_slice(&self.nonce),
                Payload {
                    msg: &self.ciphertext,
                    aad: &auth,
                },
            )
            .map_err(|_| TransactionError::InvalidPrivacy("NVK3 authentication failed".to_owned()))
    }
}

pub fn decode_viewing_key_note_v3(bytes: &[u8]) -> Option<ViewingKeyNoteEnvelopeV3> {
    ViewingKeyNoteEnvelopeV3::decode(bytes).ok()
}

fn viewing_key_note_aead_key(shared_secret: &[u8], aad: &[u8]) -> [u8; 32] {
    let mut hasher = Sha3_512::new();
    hasher.update(VIEWING_KEY_NOTE_AEAD_DOMAIN);
    hasher.update(shared_secret);
    hasher.update(aad);
    let digest = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&digest[..32]);
    key
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivacyTransferData {
    pub inputs: Vec<ShieldedInput>,
    pub outputs: Vec<ShieldedOutput>,
    pub transparent_input: Amount,
    pub transparent_output: Amount,
    pub fee: Amount,
    pub proof: PrivacyProof,
}

impl PrivacyTransferData {
    pub fn new_with_binding_proof(
        tx_type: TxType,
        chain_id: ChainId,
        nonce: u64,
        timestamp: u64,
        remark: &[u8],
        coin_data: &CoinData,
        mut data_without_proof: Self,
    ) -> Self {
        let public_inputs_hash = Self::public_inputs_hash_for_parts(
            tx_type,
            chain_id,
            nonce,
            timestamp,
            remark,
            coin_data,
            &data_without_proof,
        );
        data_without_proof.proof = PrivacyProof::binding_v1(public_inputs_hash);
        data_without_proof
    }

    pub fn public_inputs_hash(&self, transaction: &Transaction) -> NulsHash {
        Self::public_inputs_hash_for_parts(
            transaction.tx_type,
            transaction.chain_id,
            transaction.nonce,
            transaction.timestamp,
            &transaction.remark,
            &transaction.coin_data,
            self,
        )
    }

    fn public_inputs_hash_for_parts(
        tx_type: TxType,
        chain_id: ChainId,
        nonce: u64,
        timestamp: u64,
        remark: &[u8],
        coin_data: &CoinData,
        data: &Self,
    ) -> NulsHash {
        let mut preimage = Vec::new();
        preimage.extend_from_slice(PRIVACY_PUBLIC_INPUT_DOMAIN);
        tx_type.encode(&mut preimage);
        chain_id.encode(&mut preimage);
        nonce.encode(&mut preimage);
        timestamp.encode(&mut preimage);
        write_var_bytes(&mut preimage, remark);
        coin_data.encode(&mut preimage);
        data.encode_without_proof(&mut preimage);
        NulsHash::digest(preimage)
    }

    pub fn verify_proof(&self, transaction: &Transaction) -> Result<()> {
        self.proof.verify(self.public_inputs_hash(transaction))
    }

    pub fn validate_value_balance_witness(
        &self,
        tx_type: TxType,
        witness: &PrivacyValueBalanceWitness,
    ) -> Result<()> {
        if witness.input_amounts.len() != self.inputs.len()
            || witness.output_amounts.len() != self.outputs.len()
            || witness.transparent_input != self.transparent_input
            || witness.transparent_output != self.transparent_output
            || witness.fee != self.fee
        {
            return Err(TransactionError::InvalidPrivacy(
                "value witness does not match the transaction's public value fields".to_owned(),
            ));
        }
        witness.validate_for_transaction(tx_type)
    }

    fn encode_without_proof(&self, out: &mut Vec<u8>) {
        write_var_u64(out, self.inputs.len() as u64);
        for input in &self.inputs {
            input.encode(out);
        }
        write_var_u64(out, self.outputs.len() as u64);
        for output in &self.outputs {
            output.encode(out);
        }
        self.transparent_input.encode(out);
        self.transparent_output.encode(out);
        self.fee.encode(out);
    }

    pub fn decode_from_transaction(transaction: &Transaction) -> Result<Self> {
        let mut reader = NulsReader::new(&transaction.tx_data);
        let data = Self::decode(&mut reader)?;
        if !reader.is_finished() {
            return Err(TransactionError::TrailingBytes);
        }
        Ok(data)
    }

    fn decode(reader: &mut NulsReader<'_>) -> Result<Self> {
        let input_len = read_bounded_len(reader, MAX_SHIELDED_INPUTS)?;
        let mut inputs = Vec::with_capacity(input_len);
        for _ in 0..input_len {
            inputs.push(ShieldedInput::decode(reader)?);
        }

        let output_len = read_bounded_len(reader, MAX_SHIELDED_OUTPUTS)?;
        let mut outputs = Vec::with_capacity(output_len);
        for _ in 0..output_len {
            outputs.push(ShieldedOutput::decode(reader)?);
        }

        Ok(Self {
            inputs,
            outputs,
            transparent_input: Amount::decode(reader)?,
            transparent_output: Amount::decode(reader)?,
            fee: Amount::decode(reader)?,
            proof: PrivacyProof::decode(reader)?,
        })
    }
}

impl NulsEncode for PrivacyTransferData {
    fn encode(&self, out: &mut Vec<u8>) {
        self.encode_without_proof(out);
        self.proof.encode(out);
    }
}

/// Private-side value witness used by the spend/output proving layer.
///
/// The node cannot derive these amounts from encrypted notes. This validator
/// is therefore intentionally explicit and client/prover-facing. The legacy
/// binding proof remains unsound and is rejected by production ledger policy;
/// the formal spend/output circuit binds this witness to note commitments,
/// nullifiers, the Merkle anchor and the transaction's public value fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivacyValueBalanceWitness {
    pub input_amounts: Vec<Amount>,
    pub output_amounts: Vec<Amount>,
    pub transparent_input: Amount,
    pub transparent_output: Amount,
    pub fee: Amount,
}

impl PrivacyValueBalanceWitness {
    pub fn validate_for_transaction(&self, tx_type: TxType) -> Result<()> {
        let input_total = checked_privacy_amount_sum(&self.input_amounts)?;
        let output_total = checked_privacy_amount_sum(&self.output_amounts)?;
        if self
            .input_amounts
            .iter()
            .chain(self.output_amounts.iter())
            .any(|amount| *amount == 0)
        {
            return Err(TransactionError::ZeroAmount);
        }

        match tx_type {
            TxType::ShieldTransfer => {
                if !self.input_amounts.is_empty() || self.transparent_output != 0 {
                    return Err(TransactionError::InvalidPrivacy(
                        "shield value witness has invalid shielded or transparent inputs"
                            .to_owned(),
                    ));
                }
                if self.transparent_input != output_total {
                    return Err(TransactionError::InvalidPrivacy(
                        "shield value witness does not conserve transparent and shielded value"
                            .to_owned(),
                    ));
                }
            }
            TxType::ShieldedTransfer => {
                if self.transparent_input != 0 || self.transparent_output != 0 {
                    return Err(TransactionError::InvalidPrivacy(
                        "shielded value witness must not contain transparent value".to_owned(),
                    ));
                }
                let expected = output_total
                    .checked_add(self.fee)
                    .ok_or(TransactionError::AmountOverflow)?;
                if input_total != expected {
                    return Err(TransactionError::InvalidPrivacy(
                        "shielded value witness does not conserve value".to_owned(),
                    ));
                }
            }
            TxType::UnshieldTransfer => {
                if self.transparent_input != 0 {
                    return Err(TransactionError::InvalidPrivacy(
                        "unshield value witness has invalid transparent value".to_owned(),
                    ));
                }
                let expected = self
                    .output_amounts
                    .iter()
                    .try_fold(self.transparent_output, |total, amount| {
                        total
                            .checked_add(*amount)
                            .ok_or(TransactionError::AmountOverflow)
                    })?
                    .checked_add(self.fee)
                    .ok_or(TransactionError::AmountOverflow)?;
                if input_total != expected {
                    return Err(TransactionError::InvalidPrivacy(
                        "unshield value witness does not conserve value".to_owned(),
                    ));
                }
            }
            _ => {
                return Err(TransactionError::InvalidPrivacy(
                    "value witness is only valid for privacy transactions".to_owned(),
                ));
            }
        }
        Ok(())
    }
}

fn checked_privacy_amount_sum(amounts: &[Amount]) -> Result<Amount> {
    amounts.iter().try_fold(0u128, |total, amount| {
        total
            .checked_add(*amount)
            .ok_or(TransactionError::AmountOverflow)
    })
}

/// Immutable signer-set descriptor for a chain-level M-of-N account.
///
/// The descriptor is carried in a reserved, signed transaction-remark
/// envelope (see [`Transaction::set_multisig_data`]).  The account address is
/// the hash of this canonical descriptor, so a descriptor can never be
/// changed without changing the account address.  The ledger persists the
/// descriptor on the first successful spend and checks it on every later
/// spend; this is the protocol's lazy-registration path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultiSigAccountDataV1 {
    pub threshold: u8,
    pub signers: Vec<Address>,
}

impl MultiSigAccountDataV1 {
    pub fn validate(&self, chain_id: ChainId) -> Result<()> {
        if self.threshold == 0 {
            return Err(TransactionError::InvalidMultisig(
                "threshold must be greater than zero".to_owned(),
            ));
        }
        if self.signers.is_empty() || self.signers.len() > MAX_MULTISIG_SIGNERS {
            return Err(TransactionError::InvalidMultisig(format!(
                "signer count must be in 1..={MAX_MULTISIG_SIGNERS}"
            )));
        }
        if usize::from(self.threshold) > self.signers.len() {
            return Err(TransactionError::InvalidMultisig(
                "threshold cannot exceed signer count".to_owned(),
            ));
        }
        let mut previous: Option<[u8; 72]> = None;
        for signer in &self.signers {
            if signer.chain_id() != chain_id {
                return Err(TransactionError::AddressChainMismatch {
                    transaction_chain_id: chain_id.get(),
                    address_chain_id: signer.chain_id().get(),
                });
            }
            if signer.address_type() != AddressType::External {
                return Err(TransactionError::InvalidMultisig(
                    "multisig signers must be external addresses".to_owned(),
                ));
            }
            let signer_bytes = *signer.as_bytes();
            if previous.is_some_and(|value| value >= signer_bytes) {
                return Err(TransactionError::InvalidMultisig(
                    "signers must be unique and canonically sorted".to_owned(),
                ));
            }
            previous = Some(signer_bytes);
        }
        Ok(())
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(MULTISIG_DESCRIPTOR_DOMAIN);
        MULTISIG_VERSION_V1.encode(&mut out);
        self.threshold.encode(&mut out);
        write_var_u64(&mut out, self.signers.len() as u64);
        for signer in &self.signers {
            signer.encode(&mut out);
        }
        out
    }

    pub fn account_address(&self, chain_id: ChainId) -> Result<Address> {
        self.validate(chain_id)?;
        Ok(Address::from_public_key_hash(
            chain_id,
            AddressType::MultiSig,
            CryptoSuite::PqHigh,
            NulsHash::digest(self.canonical_bytes()).into_bytes(),
        ))
    }

    pub fn encode_descriptor(&self, out: &mut Vec<u8>) {
        MULTISIG_VERSION_V1.encode(out);
        self.threshold.encode(out);
        write_var_u64(out, self.signers.len() as u64);
        for signer in &self.signers {
            signer.encode(out);
        }
    }

    pub fn encoded_descriptor(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_descriptor(&mut out);
        out
    }

    pub fn decode_descriptor(bytes: &[u8]) -> Result<Self> {
        let mut reader = NulsReader::new(bytes);
        let version = u8::decode(&mut reader)?;
        if version != MULTISIG_VERSION_V1 {
            return Err(TransactionError::InvalidMultisig(format!(
                "unsupported multisig descriptor version {version}"
            )));
        }
        let threshold = u8::decode(&mut reader)?;
        let count = reader.read_var_u64()? as usize;
        if count == 0 || count > MAX_MULTISIG_SIGNERS {
            return Err(TransactionError::InvalidMultisig(
                "invalid signer count in descriptor".to_owned(),
            ));
        }
        let mut signers = Vec::with_capacity(count);
        for _ in 0..count {
            signers.push(Address::decode(&mut reader)?);
        }
        if !reader.is_finished() {
            return Err(TransactionError::InvalidMultisig(
                "trailing bytes in multisig descriptor".to_owned(),
            ));
        }
        Ok(Self { threshold, signers })
    }
}

fn encode_multisig_remark(original_remark: &[u8], data: &MultiSigAccountDataV1) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(MULTISIG_REMARK_MAGIC);
    let descriptor = data.encoded_descriptor();
    write_var_bytes(&mut out, &descriptor);
    write_var_bytes(&mut out, original_remark);
    out
}

fn decode_multisig_remark(remark: &[u8]) -> Result<Option<(MultiSigAccountDataV1, Vec<u8>)>> {
    if !remark.starts_with(MULTISIG_REMARK_MAGIC) {
        return Ok(None);
    }
    let mut reader = NulsReader::new(&remark[MULTISIG_REMARK_MAGIC.len()..]);
    let descriptor_bytes = reader.read_var_bytes(MAX_MULTISIG_SIGNERS * 72 + 16)?;
    let original_remark = reader.read_var_bytes(MAX_REMARK_LEN)?;
    if !reader.is_finished() {
        return Err(TransactionError::InvalidMultisig(
            "trailing bytes in multisig transaction envelope".to_owned(),
        ));
    }
    Ok(Some((
        MultiSigAccountDataV1::decode_descriptor(&descriptor_bytes)?,
        original_remark,
    )))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transaction {
    pub chain_id: ChainId,
    pub tx_type: TxType,
    pub nonce: u64,
    pub timestamp: u64,
    pub remark: Vec<u8>,
    pub tx_data: Vec<u8>,
    pub coin_data: CoinData,
    pub access_list: Option<AccessList>,
    pub sponsor_data: Option<SponsorData>,
    pub signatures: Vec<SignatureBundle>,
}

impl Transaction {
    pub fn coinbase(
        chain_id: ChainId,
        recipient: Address,
        amount: Amount,
        height: u64,
        timestamp: u64,
    ) -> Self {
        Self::coinbase_with_outputs(
            chain_id,
            vec![CoinTo {
                address: recipient,
                amount,
            }],
            height,
            timestamp,
        )
    }

    pub fn coinbase_with_outputs(
        chain_id: ChainId,
        outputs: Vec<CoinTo>,
        height: u64,
        timestamp: u64,
    ) -> Self {
        Self::coinbase_with_outputs_and_unlock_height(chain_id, outputs, height, height, timestamp)
    }

    pub fn coinbase_with_outputs_and_unlock_height(
        chain_id: ChainId,
        outputs: Vec<CoinTo>,
        height: u64,
        unlock_height: u64,
        timestamp: u64,
    ) -> Self {
        let mut tx_data = Vec::new();
        height.encode(&mut tx_data);
        unlock_height.encode(&mut tx_data);
        Self {
            chain_id,
            tx_type: TxType::CoinBase,
            nonce: height,
            timestamp,
            remark: Vec::new(),
            tx_data,
            coin_data: CoinData {
                from: Vec::new(),
                to: outputs,
            },
            access_list: None,
            sponsor_data: None,
            signatures: Vec::new(),
        }
    }

    pub fn transfer(
        chain_id: ChainId,
        from: Address,
        to: Address,
        amount: Amount,
        nonce: u64,
        timestamp: u64,
    ) -> Self {
        Self {
            chain_id,
            tx_type: TxType::Transfer,
            nonce,
            timestamp,
            remark: Vec::new(),
            tx_data: Vec::new(),
            coin_data: CoinData::single_transfer(from, to, amount),
            access_list: None,
            sponsor_data: None,
            signatures: Vec::new(),
        }
    }

    pub fn burn_for_energy_v1(
        chain_id: ChainId,
        owner: Address,
        amount_na: Amount,
        nonce: u64,
        timestamp: u64,
    ) -> Self {
        let mut transaction = Self {
            chain_id,
            tx_type: TxType::BurnForEnergy,
            nonce,
            timestamp,
            remark: Vec::new(),
            tx_data: Vec::new(),
            coin_data: CoinData {
                from: vec![CoinFrom {
                    address: owner,
                    amount: amount_na,
                }],
                to: Vec::new(),
            },
            access_list: None,
            sponsor_data: None,
            signatures: Vec::new(),
        };
        BurnForEnergyDataV1 { owner, amount_na }.encode(&mut transaction.tx_data);
        transaction
    }

    /// Builds a canonical AI service transaction envelope. User mutations get
    /// one owner input (zero-valued for non-staking operations); system
    /// mutations are signatureless and carry no coin data.
    pub fn ai_service_v1(
        chain_id: ChainId,
        payload: AiServiceTxDataV1,
        nonce: u64,
        timestamp: u64,
    ) -> Self {
        let owner = payload.owner();
        let input_amount = match &payload {
            AiServiceTxDataV1::StakeForEnergy { amount_na, .. }
            | AiServiceTxDataV1::BurnForEnergy(BurnForEnergyDataV1 { amount_na, .. }) => *amount_na,
            _ => 0,
        };
        let coin_data = owner
            .map(|address| CoinData {
                from: vec![CoinFrom {
                    address,
                    amount: input_amount,
                }],
                to: Vec::new(),
            })
            .unwrap_or_else(|| CoinData {
                from: Vec::new(),
                to: Vec::new(),
            });
        let mut tx_data = Vec::new();
        payload.encode(&mut tx_data);
        Self {
            chain_id,
            tx_type: payload.tx_type(),
            nonce,
            timestamp,
            remark: Vec::new(),
            tx_data,
            coin_data,
            access_list: None,
            sponsor_data: None,
            signatures: Vec::new(),
        }
    }

    fn contract_keeper_coin_data(sender: Address) -> CoinData {
        CoinData {
            from: vec![CoinFrom {
                address: sender,
                amount: 1,
            }],
            to: vec![CoinTo {
                address: sender,
                amount: 1,
            }],
        }
    }

    pub fn create_contract(
        chain_id: ChainId,
        sender: Address,
        vm_type: VmType,
        bytecode: Vec<u8>,
        nonce: u64,
        timestamp: u64,
    ) -> Self {
        Self::create_contract_with_gas(
            chain_id,
            sender,
            vm_type,
            bytecode,
            nonce,
            timestamp,
            EVM_DEFAULT_GAS_LIMIT,
        )
    }

    pub fn create_contract_with_gas(
        chain_id: ChainId,
        sender: Address,
        vm_type: VmType,
        bytecode: Vec<u8>,
        nonce: u64,
        timestamp: u64,
        gas_limit: u64,
    ) -> Self {
        let mut transaction = Self {
            chain_id,
            tx_type: TxType::CreateContract,
            nonce,
            timestamp,
            remark: Vec::new(),
            tx_data: Vec::new(),
            coin_data: Self::contract_keeper_coin_data(sender),
            access_list: None,
            sponsor_data: None,
            signatures: Vec::new(),
        };
        ContractCreateData {
            vm_type,
            bytecode,
            gas_limit,
            value: 0,
            max_fee_per_gas: 0,
            max_priority_fee_per_gas: 0,
            ethereum_raw_tx: None,
        }
        .encode(&mut transaction.tx_data);
        transaction
    }

    pub fn call_contract(
        chain_id: ChainId,
        sender: Address,
        vm_type: VmType,
        contract_address: Address,
        input: Vec<u8>,
        nonce: u64,
        timestamp: u64,
    ) -> Self {
        Self::call_contract_with_gas(
            chain_id,
            sender,
            vm_type,
            contract_address,
            input,
            nonce,
            timestamp,
            EVM_DEFAULT_GAS_LIMIT,
        )
    }

    pub fn call_contract_with_gas(
        chain_id: ChainId,
        sender: Address,
        vm_type: VmType,
        contract_address: Address,
        input: Vec<u8>,
        nonce: u64,
        timestamp: u64,
        gas_limit: u64,
    ) -> Self {
        let mut transaction = Self {
            chain_id,
            tx_type: TxType::CallContract,
            nonce,
            timestamp,
            remark: Vec::new(),
            tx_data: Vec::new(),
            coin_data: Self::contract_keeper_coin_data(sender),
            access_list: None,
            sponsor_data: None,
            signatures: Vec::new(),
        };
        ContractCallData {
            vm_type,
            contract_address,
            input,
            gas_limit,
            value: 0,
            max_fee_per_gas: 0,
            max_priority_fee_per_gas: 0,
            ethereum_raw_tx: None,
        }
        .encode(&mut transaction.tx_data);
        transaction
    }

    pub fn delete_contract(
        chain_id: ChainId,
        sender: Address,
        vm_type: VmType,
        contract_address: Address,
        nonce: u64,
        timestamp: u64,
    ) -> Self {
        let mut transaction = Self {
            chain_id,
            tx_type: TxType::DeleteContract,
            nonce,
            timestamp,
            remark: Vec::new(),
            tx_data: Vec::new(),
            coin_data: Self::contract_keeper_coin_data(sender),
            access_list: None,
            sponsor_data: None,
            signatures: Vec::new(),
        };
        ContractDeleteData {
            vm_type,
            contract_address,
            gas_limit: EVM_DEFAULT_GAS_LIMIT,
            value: 0,
            max_fee_per_gas: 0,
            max_priority_fee_per_gas: 0,
            ethereum_raw_tx: None,
        }
        .encode(&mut transaction.tx_data);
        transaction
    }

    pub fn from_ethereum_raw_evm_transaction(
        chain_id: ChainId,
        raw_tx: &[u8],
        timestamp: u64,
    ) -> Result<Self> {
        let decoded = decode_ethereum_raw_contract_tx(raw_tx)?;
        if decoded.chain_id != u64::from(chain_id.get()) {
            return Err(TransactionError::InvalidContract(format!(
                "ethereum raw tx chain id {} does not match {}",
                decoded.chain_id,
                chain_id.get()
            )));
        }
        let sender = evm_external_address(chain_id, decoded.signer);
        match decoded.kind {
            EthereumContractTxKind::Create => {
                let mut transaction = Self {
                    chain_id,
                    tx_type: TxType::CreateContract,
                    nonce: decoded.nonce,
                    timestamp,
                    remark: Vec::new(),
                    tx_data: Vec::new(),
                    coin_data: Self::contract_keeper_coin_data(sender),
                    access_list: None,
                    sponsor_data: None,
                    signatures: Vec::new(),
                };
                ContractCreateData {
                    vm_type: VmType::Evm,
                    bytecode: decoded.input,
                    gas_limit: decoded.gas_limit,
                    value: decoded.value,
                    max_fee_per_gas: decoded.max_fee_per_gas,
                    max_priority_fee_per_gas: decoded.max_priority_fee_per_gas,
                    ethereum_raw_tx: Some(raw_tx.to_vec()),
                }
                .encode(&mut transaction.tx_data);
                Ok(transaction)
            }
            EthereumContractTxKind::Call(address) => {
                let contract_address = Address::from_public_key_hash(
                    chain_id,
                    AddressType::Contract,
                    CryptoSuite::PqHigh,
                    {
                        let mut bytes = [0u8; NulsHash::LENGTH];
                        bytes[NulsHash::LENGTH - 20..].copy_from_slice(&address);
                        bytes
                    },
                );
                let mut transaction = Self {
                    chain_id,
                    tx_type: TxType::CallContract,
                    nonce: decoded.nonce,
                    timestamp,
                    remark: Vec::new(),
                    tx_data: Vec::new(),
                    coin_data: Self::contract_keeper_coin_data(sender),
                    access_list: None,
                    sponsor_data: None,
                    signatures: Vec::new(),
                };
                ContractCallData {
                    vm_type: VmType::Evm,
                    contract_address,
                    input: decoded.input,
                    gas_limit: decoded.gas_limit,
                    value: decoded.value,
                    max_fee_per_gas: decoded.max_fee_per_gas,
                    max_priority_fee_per_gas: decoded.max_priority_fee_per_gas,
                    ethereum_raw_tx: Some(raw_tx.to_vec()),
                }
                .encode(&mut transaction.tx_data);
                Ok(transaction)
            }
        }
    }

    pub fn shield_transfer(
        chain_id: ChainId,
        from: Address,
        transparent_input: Amount,
        fee: Amount,
        output: ShieldedOutput,
        nonce: u64,
        timestamp: u64,
    ) -> Result<Self> {
        let input_amount = transparent_input
            .checked_add(fee)
            .ok_or(TransactionError::AmountOverflow)?;
        let mut transaction = Self {
            chain_id,
            tx_type: TxType::ShieldTransfer,
            nonce,
            timestamp,
            remark: Vec::new(),
            tx_data: Vec::new(),
            coin_data: CoinData {
                from: vec![CoinFrom {
                    address: from,
                    amount: input_amount,
                }],
                to: Vec::new(),
            },
            access_list: None,
            sponsor_data: None,
            signatures: Vec::new(),
        };
        let data = PrivacyTransferData::new_with_binding_proof(
            transaction.tx_type,
            transaction.chain_id,
            transaction.nonce,
            transaction.timestamp,
            &transaction.remark,
            &transaction.coin_data,
            PrivacyTransferData {
                inputs: Vec::new(),
                outputs: vec![output],
                transparent_input,
                transparent_output: 0,
                fee,
                proof: PrivacyProof {
                    verifier_id: PRIVACY_PROOF_BINDING_V1,
                    verifying_key: None,
                    proof: Vec::new(),
                },
            },
        );
        data.encode(&mut transaction.tx_data);
        Ok(transaction)
    }

    pub fn shielded_transfer(
        chain_id: ChainId,
        inputs: Vec<ShieldedInput>,
        outputs: Vec<ShieldedOutput>,
        fee: Amount,
        nonce: u64,
        timestamp: u64,
    ) -> Self {
        let mut transaction = Self {
            chain_id,
            tx_type: TxType::ShieldedTransfer,
            nonce,
            timestamp,
            remark: Vec::new(),
            tx_data: Vec::new(),
            coin_data: CoinData {
                from: Vec::new(),
                to: Vec::new(),
            },
            access_list: None,
            sponsor_data: None,
            signatures: Vec::new(),
        };
        let data = PrivacyTransferData::new_with_binding_proof(
            transaction.tx_type,
            transaction.chain_id,
            transaction.nonce,
            transaction.timestamp,
            &transaction.remark,
            &transaction.coin_data,
            PrivacyTransferData {
                inputs,
                outputs,
                transparent_input: 0,
                transparent_output: 0,
                fee,
                proof: PrivacyProof {
                    verifier_id: PRIVACY_PROOF_BINDING_V1,
                    verifying_key: None,
                    proof: Vec::new(),
                },
            },
        );
        data.encode(&mut transaction.tx_data);
        transaction
    }

    pub fn unshield_transfer(
        chain_id: ChainId,
        inputs: Vec<ShieldedInput>,
        outputs: Vec<ShieldedOutput>,
        transparent_outputs: Vec<CoinTo>,
        fee: Amount,
        nonce: u64,
        timestamp: u64,
    ) -> Result<Self> {
        let transparent_output = transparent_outputs
            .iter()
            .try_fold(0u128, |total, output| {
                total
                    .checked_add(output.amount)
                    .ok_or(TransactionError::AmountOverflow)
            })?;
        let mut transaction = Self {
            chain_id,
            tx_type: TxType::UnshieldTransfer,
            nonce,
            timestamp,
            remark: Vec::new(),
            tx_data: Vec::new(),
            coin_data: CoinData {
                from: Vec::new(),
                to: transparent_outputs,
            },
            access_list: None,
            sponsor_data: None,
            signatures: Vec::new(),
        };
        let data = PrivacyTransferData::new_with_binding_proof(
            transaction.tx_type,
            transaction.chain_id,
            transaction.nonce,
            transaction.timestamp,
            &transaction.remark,
            &transaction.coin_data,
            PrivacyTransferData {
                inputs,
                outputs,
                transparent_input: 0,
                transparent_output,
                fee,
                proof: PrivacyProof {
                    verifier_id: PRIVACY_PROOF_BINDING_V1,
                    verifying_key: None,
                    proof: Vec::new(),
                },
            },
        );
        data.encode(&mut transaction.tx_data);
        Ok(transaction)
    }

    pub fn hash(&self) -> NulsHash {
        NulsHash::digest(self.serialize_for_hash())
    }

    /// Attach the immutable M-of-N descriptor to a transaction sent by a
    /// multisig account.  The descriptor is included in the transaction hash
    /// through the reserved remark envelope, so every signer signs the exact
    /// account policy being used.
    pub fn set_multisig_data(&mut self, data: MultiSigAccountDataV1) -> Result<()> {
        data.validate(self.chain_id)?;
        let sender = self.primary_sender()?;
        if sender.address_type() != AddressType::MultiSig {
            return Err(TransactionError::InvalidMultisig(
                "multisig authorization requires a MultiSig sender address".to_owned(),
            ));
        }
        if data.account_address(self.chain_id)? != sender {
            return Err(TransactionError::InvalidMultisig(
                "descriptor does not derive the transaction sender address".to_owned(),
            ));
        }
        let original_remark = decode_multisig_remark(&self.remark)?
            .map(|(_, remark)| remark)
            .unwrap_or_else(|| self.remark.clone());
        self.remark = encode_multisig_remark(&original_remark, &data);
        Ok(())
    }

    pub fn multisig_data(&self) -> Result<Option<MultiSigAccountDataV1>> {
        Ok(decode_multisig_remark(&self.remark)?.map(|(data, _)| data))
    }

    pub fn is_multisig_sender(&self) -> bool {
        self.coin_data
            .from
            .first()
            .is_some_and(|coin| coin.address.address_type() == AddressType::MultiSig)
    }

    pub fn signing_preimage(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(TX_SIGNING_DOMAIN.len() + NulsHash::LENGTH);
        out.extend_from_slice(TX_SIGNING_DOMAIN);
        out.extend_from_slice(self.hash().as_bytes());
        out
    }

    pub fn serialize_for_hash(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_without_signatures(&mut out);
        out
    }

    pub fn to_unsigned_bytes(&self) -> Vec<u8> {
        self.serialize_for_hash()
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.to_unsigned_bytes();
        if let Some(sponsor_data) = &self.sponsor_data {
            encode_optional_signature(&mut out, sponsor_data.sponsor_signature.as_ref());
        }

        write_var_u64(&mut out, self.signatures.len() as u64);
        for signature in &self.signatures {
            signature.encode(&mut out);
        }
        out
    }

    pub fn serialized_size(&self) -> usize {
        self.to_bytes().len()
    }

    pub fn from_unsigned_bytes(bytes: &[u8]) -> Result<Self> {
        let mut reader = NulsReader::new(bytes);
        let transaction = Self::decode_without_signatures(&mut reader)?;
        if !reader.is_finished() {
            return Err(TransactionError::TrailingBytes);
        }
        Ok(transaction)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut reader = NulsReader::new(bytes);
        let mut transaction = Self::decode_without_signatures(&mut reader)?;

        if let Some(sponsor_data) = transaction.sponsor_data.as_mut() {
            sponsor_data.sponsor_signature = decode_optional_signature(&mut reader)?;
        }

        let signatures_len = read_bounded_len(&mut reader, MAX_TRANSACTION_SIGNATURES)?;
        transaction.signatures.reserve(signatures_len);
        for _ in 0..signatures_len {
            transaction.signatures.push(
                SignatureBundle::decode(&mut reader)
                    .map_err(|err| TransactionError::Crypto(err.to_string()))?,
            );
        }

        if !reader.is_finished() {
            return Err(TransactionError::TrailingBytes);
        }
        Ok(transaction)
    }

    pub fn sign(&mut self, engine: &impl CryptoEngine, keypair: &KeyPair) -> Result<NulsHash> {
        if !self.signatures.is_empty() {
            return Err(TransactionError::AlreadySigned);
        }
        self.validate_basic()?;
        if self.is_multisig_sender() {
            return Err(TransactionError::InvalidMultisig(
                "use sign_multisig for a MultiSig sender".to_owned(),
            ));
        }
        let hash = self.hash();
        let signing_preimage = self.signing_preimage();
        let signature = engine
            .sign(keypair, &signing_preimage)
            .map_err(|err| TransactionError::Crypto(err.to_string()))?;
        self.signatures.push(signature);
        Ok(hash)
    }

    /// Append one signer approval to a multisig transaction.  Approvals are
    /// kept in signer-address order, making the wire representation unique
    /// and preventing duplicate-signature malleability.
    pub fn sign_multisig(
        &mut self,
        engine: &impl CryptoEngine,
        keypair: &KeyPair,
    ) -> Result<NulsHash> {
        self.validate_basic()?;
        if !self.is_multisig_sender() {
            return Err(TransactionError::InvalidMultisig(
                "sign_multisig requires a MultiSig sender address".to_owned(),
            ));
        }
        let data = self.multisig_data()?.ok_or_else(|| {
            TransactionError::InvalidMultisig("missing multisig descriptor".to_owned())
        })?;
        let signer_address = keypair.address(self.chain_id);
        if !data.signers.contains(&signer_address) {
            return Err(TransactionError::InvalidMultisig(
                "key is not one of the configured multisig signers".to_owned(),
            ));
        }
        if self.signatures.iter().any(|signature| {
            Address::from_public_key(
                self.chain_id,
                AddressType::External,
                signature.suite,
                &signature.public_key,
            ) == signer_address
        }) {
            return Err(TransactionError::InvalidMultisig(
                "signer has already approved this transaction".to_owned(),
            ));
        }
        if self.signatures.len() >= MAX_TRANSACTION_SIGNATURES {
            return Err(TransactionError::InvalidMultisig(
                "too many multisig signatures".to_owned(),
            ));
        }
        let hash = self.hash();
        let signature = engine
            .sign(keypair, &self.signing_preimage())
            .map_err(|err| TransactionError::Crypto(err.to_string()))?;
        self.signatures.push(signature);
        self.signatures.sort_by_key(|signature| {
            Address::from_public_key(
                self.chain_id,
                AddressType::External,
                signature.suite,
                &signature.public_key,
            )
            .into_bytes()
        });
        Ok(hash)
    }

    pub fn verify_signature(&self, engine: &impl CryptoEngine) -> Result<()> {
        self.validate_basic()?;
        let signature = self.primary_signature()?;
        self.verify_sender_matches_signature(signature)?;

        let signing_preimage = self.signing_preimage();
        engine
            .verify(&signing_preimage, signature)
            .map_err(|err| TransactionError::Crypto(err.to_string()))
    }

    pub fn verify_signature_with_registry(&self, registry: &CryptoRegistry) -> Result<()> {
        self.validate_basic()?;
        let signature = self.primary_signature()?;
        self.verify_sender_matches_signature(signature)?;

        let signing_preimage = self.signing_preimage();
        registry
            .verify(&signing_preimage, signature)
            .map_err(|err| TransactionError::Crypto(err.to_string()))
    }

    pub fn verify_authorization_with_registry(&self, registry: &CryptoRegistry) -> Result<()> {
        self.verify_authorization_with_registry_and_privacy_policy(
            registry,
            &PrivacyProofPolicy::development_compatibility(),
        )
    }

    pub fn verify_authorization_with_registry_and_privacy_policy(
        &self,
        registry: &CryptoRegistry,
        privacy_policy: &PrivacyProofPolicy,
    ) -> Result<()> {
        self.validate_basic()?;
        if self.is_multisig_sender() {
            return self.verify_multisig_authorization_with_registry(registry);
        }
        match self.tx_type {
            TxType::RegisterAgent
            | TxType::Delegate
            | TxType::CancelDelegate
            | TxType::StopAgent
            | TxType::AppendDeposit
            | TxType::ReduceDeposit => self.verify_signature_with_registry(registry),
            TxType::YellowCard
            | TxType::RedCard
            | TxType::SettleEnergyRental
            | TxType::ServiceEpochTransition => Ok(()),
            TxType::ShieldTransfer => {
                self.verify_signature_with_registry(registry)?;
                self.verify_privacy_proof_with_policy(privacy_policy)
            }
            TxType::ShieldedTransfer | TxType::UnshieldTransfer => {
                self.verify_privacy_proof_with_policy(privacy_policy)
            }
            TxType::CreateContract | TxType::CallContract | TxType::DeleteContract => {
                self.verify_contract_authorization_with_registry(registry)
            }
            TxType::CoinBase
            | TxType::Transfer
            | TxType::BurnForEnergy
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
            | TxType::RegisterAiMiner
            | TxType::StopAiMiner
            | TxType::SubmitComputeProof
            | TxType::EpochTransition
            | TxType::SlashMiner => self.verify_signature_with_registry(registry),
        }
    }

    pub fn verify_multisig_authorization_with_registry(
        &self,
        registry: &CryptoRegistry,
    ) -> Result<()> {
        self.validate_basic()?;
        if !self.is_multisig_sender() {
            return Err(TransactionError::InvalidMultisig(
                "multisig authorization requires a MultiSig sender".to_owned(),
            ));
        }
        if !matches!(
            self.tx_type,
            TxType::Transfer
                | TxType::CreateContract
                | TxType::CallContract
                | TxType::DeleteContract
        ) {
            return Err(TransactionError::InvalidMultisig(
                "this transaction type is not enabled for multisig accounts".to_owned(),
            ));
        }
        if self.ethereum_raw_tx_hash()?.is_some() {
            return Err(TransactionError::InvalidMultisig(
                "Ethereum raw contract transactions cannot use M-of-N authorization".to_owned(),
            ));
        }
        let data = self.multisig_data()?.ok_or_else(|| {
            TransactionError::InvalidMultisig("missing multisig descriptor".to_owned())
        })?;
        let sender = self.primary_sender()?;
        if data.account_address(self.chain_id)? != sender {
            return Err(TransactionError::InvalidMultisig(
                "descriptor does not derive the transaction sender address".to_owned(),
            ));
        }
        if self.signatures.len() < usize::from(data.threshold) {
            return Err(TransactionError::InvalidMultisig(format!(
                "requires {} signatures, got {}",
                data.threshold,
                self.signatures.len()
            )));
        }

        let signing_preimage = self.signing_preimage();
        let mut previous_signer: Option<[u8; 72]> = None;
        for signature in &self.signatures {
            let signer = Address::from_public_key(
                self.chain_id,
                AddressType::External,
                signature.suite,
                &signature.public_key,
            );
            if !data.signers.contains(&signer) {
                return Err(TransactionError::InvalidMultisig(
                    "signature is not from a configured signer".to_owned(),
                ));
            }
            let signer_bytes = *signer.as_bytes();
            if previous_signer.is_some_and(|value| value >= signer_bytes) {
                return Err(TransactionError::InvalidMultisig(
                    "multisig signatures must be unique and canonically sorted".to_owned(),
                ));
            }
            previous_signer = Some(signer_bytes);
            registry
                .verify(&signing_preimage, signature)
                .map_err(|err| TransactionError::Crypto(err.to_string()))?;
        }
        Ok(())
    }

    fn verify_contract_authorization_with_registry(&self, registry: &CryptoRegistry) -> Result<()> {
        if !self.signatures.is_empty() {
            return self.verify_signature_with_registry(registry);
        }
        match self.tx_type {
            TxType::CreateContract => {
                let payload = ContractCreateData::decode_from_transaction(self)?;
                let Some(raw_tx) = payload.ethereum_raw_tx else {
                    return Err(TransactionError::MissingSignature);
                };
                let decoded = decode_ethereum_raw_contract_tx(&raw_tx)?;
                self.verify_decoded_ethereum_contract_tx(&decoded, None, &payload.bytecode)
            }
            TxType::CallContract => {
                let payload = ContractCallData::decode_from_transaction(self)?;
                let Some(raw_tx) = payload.ethereum_raw_tx else {
                    return Err(TransactionError::MissingSignature);
                };
                let decoded = decode_ethereum_raw_contract_tx(&raw_tx)?;
                self.verify_decoded_ethereum_contract_tx(
                    &decoded,
                    Some(&payload.contract_address),
                    &payload.input,
                )
            }
            TxType::DeleteContract => Err(TransactionError::InvalidContract(
                "ethereum raw tx delete contract is not supported".to_owned(),
            )),
            _ => self.verify_signature_with_registry(registry),
        }
    }

    fn verify_decoded_ethereum_contract_tx(
        &self,
        decoded: &DecodedEthereumContractTx,
        contract_address: Option<&Address>,
        expected_input: &[u8],
    ) -> Result<()> {
        if decoded.chain_id != u64::from(self.chain_id.get()) {
            return Err(TransactionError::InvalidContract(format!(
                "ethereum raw tx chain id {} does not match {}",
                decoded.chain_id,
                self.chain_id.get()
            )));
        }
        if decoded.nonce != self.nonce {
            return Err(TransactionError::InvalidContract(format!(
                "ethereum raw tx nonce {} does not match {}",
                decoded.nonce, self.nonce
            )));
        }
        if decoded.input != expected_input {
            return Err(TransactionError::InvalidContract(
                "ethereum raw tx input does not match embedded contract payload".to_owned(),
            ));
        }
        if self.contract_gas_limit()? != Some(decoded.gas_limit) {
            return Err(TransactionError::InvalidContract(format!(
                "ethereum raw tx gas limit {} does not match embedded gas limit {:?}",
                decoded.gas_limit,
                self.contract_gas_limit()?
            )));
        }
        let embedded_value = self.contract_value()?.unwrap_or(0);
        if embedded_value != decoded.value {
            return Err(TransactionError::InvalidContract(format!(
                "ethereum raw tx value {} does not match embedded value {}",
                decoded.value, embedded_value
            )));
        }
        let embedded_fee_caps = self.contract_gas_fee_caps()?.ok_or_else(|| {
            TransactionError::InvalidContract("missing embedded contract gas fee caps".to_owned())
        })?;
        if embedded_fee_caps.max_fee_per_gas != decoded.max_fee_per_gas
            || embedded_fee_caps.max_priority_fee_per_gas != decoded.max_priority_fee_per_gas
        {
            return Err(TransactionError::InvalidContract(
                "ethereum raw tx fee caps do not match embedded contract payload".to_owned(),
            ));
        }
        let expected_sender = evm_external_address(self.chain_id, decoded.signer);
        if expected_sender != self.primary_sender()? {
            return Err(TransactionError::SenderSignatureMismatch);
        }
        match (&decoded.kind, contract_address, self.tx_type) {
            (EthereumContractTxKind::Create, None, TxType::CreateContract) => Ok(()),
            (EthereumContractTxKind::Call(actual_to), Some(expected_to), TxType::CallContract) => {
                let expected_hash = expected_to.public_key_hash();
                if expected_hash[12..] != actual_to[..] {
                    return Err(TransactionError::InvalidContract(
                        "ethereum raw tx target does not match embedded contract address"
                            .to_owned(),
                    ));
                }
                Ok(())
            }
            _ => Err(TransactionError::InvalidContract(
                "ethereum raw tx kind does not match contract transaction type".to_owned(),
            )),
        }
    }

    pub fn verify_signature_for_address_with_registry(
        &self,
        address: &Address,
        registry: &CryptoRegistry,
    ) -> Result<()> {
        self.validate_basic()?;
        let signature = self.primary_signature()?;
        self.verify_address_matches_signature(address, signature)?;

        let signing_preimage = self.signing_preimage();
        registry
            .verify(&signing_preimage, signature)
            .map_err(|err| TransactionError::Crypto(err.to_string()))
    }

    pub fn primary_sender(&self) -> Result<Address> {
        self.coin_data
            .from
            .first()
            .map(|coin| coin.address)
            .ok_or(TransactionError::UnbalancedCoinData)
    }

    pub fn primary_recipient(&self) -> Result<Address> {
        self.coin_data
            .to
            .first()
            .map(|coin| coin.address)
            .ok_or(TransactionError::UnbalancedCoinData)
    }

    pub fn transfer_amount(&self) -> Result<Amount> {
        self.coin_data
            .to
            .first()
            .map(|coin| coin.amount)
            .ok_or(TransactionError::UnbalancedCoinData)
    }

    pub fn transfer_input_amount(&self) -> Result<Amount> {
        self.coin_data
            .from
            .first()
            .map(|coin| coin.amount)
            .ok_or(TransactionError::UnbalancedCoinData)
    }

    pub fn ethereum_raw_tx_hash(&self) -> Result<Option<NulsHash>> {
        let raw_tx = match self.tx_type {
            TxType::CreateContract => {
                ContractCreateData::decode_from_transaction(self)?.ethereum_raw_tx
            }
            TxType::CallContract => {
                ContractCallData::decode_from_transaction(self)?.ethereum_raw_tx
            }
            TxType::DeleteContract => {
                ContractDeleteData::decode_from_transaction(self)?.ethereum_raw_tx
            }
            _ => None,
        };
        Ok(raw_tx.map(|raw_tx| NulsHash::digest(raw_tx)))
    }

    pub fn contract_gas_limit(&self) -> Result<Option<u64>> {
        let gas_limit = match self.tx_type {
            TxType::CreateContract => ContractCreateData::decode_from_transaction(self)?.gas_limit,
            TxType::CallContract => ContractCallData::decode_from_transaction(self)?.gas_limit,
            TxType::DeleteContract => ContractDeleteData::decode_from_transaction(self)?.gas_limit,
            _ => return Ok(None),
        };
        Ok((gas_limit > 0).then_some(gas_limit))
    }

    pub fn contract_value(&self) -> Result<Option<Amount>> {
        let value = match self.tx_type {
            TxType::CreateContract => ContractCreateData::decode_from_transaction(self)?.value,
            TxType::CallContract => ContractCallData::decode_from_transaction(self)?.value,
            TxType::DeleteContract => ContractDeleteData::decode_from_transaction(self)?.value,
            _ => return Ok(None),
        };
        Ok((value > 0).then_some(value))
    }

    pub fn contract_gas_fee_caps(&self) -> Result<Option<ContractGasFeeCaps>> {
        let caps = match self.tx_type {
            TxType::CreateContract => {
                let payload = ContractCreateData::decode_from_transaction(self)?;
                ContractGasFeeCaps {
                    gas_limit: payload.gas_limit,
                    max_fee_per_gas: payload.max_fee_per_gas,
                    max_priority_fee_per_gas: payload.max_priority_fee_per_gas,
                }
            }
            TxType::CallContract => {
                let payload = ContractCallData::decode_from_transaction(self)?;
                ContractGasFeeCaps {
                    gas_limit: payload.gas_limit,
                    max_fee_per_gas: payload.max_fee_per_gas,
                    max_priority_fee_per_gas: payload.max_priority_fee_per_gas,
                }
            }
            TxType::DeleteContract => {
                let payload = ContractDeleteData::decode_from_transaction(self)?;
                ContractGasFeeCaps {
                    gas_limit: payload.gas_limit,
                    max_fee_per_gas: payload.max_fee_per_gas,
                    max_priority_fee_per_gas: payload.max_priority_fee_per_gas,
                }
            }
            _ => return Ok(None),
        };
        Ok(Some(caps))
    }

    pub fn fee(&self) -> Result<Amount> {
        match self.tx_type {
            TxType::RegisterAgent
            | TxType::Delegate
            | TxType::CancelDelegate
            | TxType::StopAgent
            | TxType::AppendDeposit
            | TxType::ReduceDeposit
            | TxType::YellowCard
            | TxType::RedCard => Ok(0),
            TxType::Transfer => self.coin_data.fee(),
            TxType::CreateContract | TxType::CallContract | TxType::DeleteContract => {
                self.coin_data.fee()
            }
            TxType::ShieldTransfer | TxType::ShieldedTransfer | TxType::UnshieldTransfer => {
                PrivacyTransferData::decode_from_transaction(self).map(|data| data.fee)
            }
            TxType::CoinBase
            | TxType::BurnForEnergy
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
            | TxType::ServiceEpochTransition
            | TxType::RegisterAiMiner
            | TxType::StopAiMiner
            | TxType::SubmitComputeProof
            | TxType::EpochTransition
            | TxType::SlashMiner => Ok(0),
        }
    }

    pub fn coinbase_height(&self) -> Result<u64> {
        self.decode_coinbase_height_fields()
            .map(|(height, _)| height)
    }

    pub fn coinbase_unlock_height(&self) -> Result<u64> {
        self.decode_coinbase_height_fields()
            .map(|(_, unlock_height)| unlock_height)
    }

    pub fn is_coinbase(&self) -> bool {
        self.tx_type == TxType::CoinBase
    }

    pub fn is_system_generated(&self) -> bool {
        matches!(
            self.tx_type,
            TxType::CoinBase
                | TxType::YellowCard
                | TxType::RedCard
                | TxType::EpochTransition
                | TxType::SlashMiner
                | TxType::SettleEnergyRental
                | TxType::ServiceEpochTransition
        )
    }

    pub fn is_aipow_consensus(&self) -> bool {
        matches!(
            self.tx_type,
            TxType::RegisterAiMiner
                | TxType::StopAiMiner
                | TxType::SubmitComputeProof
                | TxType::EpochTransition
                | TxType::SlashMiner
        )
    }

    pub fn is_contract_transaction(&self) -> bool {
        matches!(
            self.tx_type,
            TxType::CreateContract | TxType::CallContract | TxType::DeleteContract
        )
    }

    pub fn is_privacy_transaction(&self) -> bool {
        matches!(
            self.tx_type,
            TxType::ShieldTransfer | TxType::ShieldedTransfer | TxType::UnshieldTransfer
        )
    }

    pub fn is_ai_service_transaction(&self) -> bool {
        self.tx_type.is_ai_service()
    }

    pub fn burn_for_energy_data(&self) -> Result<BurnForEnergyDataV1> {
        BurnForEnergyDataV1::decode_from_transaction(self)
    }

    pub fn privacy_transfer_data(&self) -> Result<PrivacyTransferData> {
        PrivacyTransferData::decode_from_transaction(self)
    }

    pub fn verify_privacy_proof(&self) -> Result<()> {
        let data = self.privacy_transfer_data()?;
        data.verify_proof(self)
    }

    pub fn verify_privacy_proof_with_policy(&self, policy: &PrivacyProofPolicy) -> Result<()> {
        let data = self.privacy_transfer_data()?;
        if data.proof.verifier_id == PRIVACY_PROOF_SPEND_OUTPUT_V1 {
            let public_inputs = privacy_spend_output_v1_public_inputs_for_transaction(self, &data)?;
            data.proof
                .verify_spend_output_v1_with_policy(&public_inputs, policy)
        } else {
            data.proof
                .verify_with_policy(data.public_inputs_hash(self), policy)
        }
    }

    pub fn validate_basic(&self) -> Result<()> {
        // Sponsor metadata was admitted before the protocol had a transaction
        // binding, replay protection, expiry enforcement, and fee settlement
        // authority. Keep the wire format decodable for historical tooling,
        // but fail closed on every transaction admission path until that
        // complete protocol is activated by a versioned consensus upgrade.
        if self.sponsor_data.is_some() {
            return Err(TransactionError::SponsorDataDisabled);
        }
        self.validate_lengths()?;
        self.validate_address_chains()?;
        self.validate_multisig_envelope()?;
        match self.tx_type {
            TxType::RegisterAgent
            | TxType::Delegate
            | TxType::CancelDelegate
            | TxType::StopAgent
            | TxType::AppendDeposit
            | TxType::ReduceDeposit
            | TxType::YellowCard
            | TxType::RedCard => self.validate_poc(),
            TxType::CoinBase => self.validate_coinbase(),
            TxType::Transfer => self.validate_transfer(),
            TxType::BurnForEnergy => self.validate_burn_for_energy(),
            TxType::RegisterModel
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
            | TxType::ServiceEpochTransition => self.validate_ai_service_transaction(),
            TxType::CreateContract | TxType::CallContract | TxType::DeleteContract => {
                self.validate_contract_transaction()
            }
            TxType::ShieldTransfer | TxType::ShieldedTransfer | TxType::UnshieldTransfer => {
                self.validate_privacy_transfer()
            }
            TxType::RegisterAiMiner | TxType::StopAiMiner | TxType::SubmitComputeProof => {
                self.validate_aipow_consensus()
            }
            TxType::EpochTransition | TxType::SlashMiner => self.validate_aipow_system(),
        }
    }

    fn validate_transfer(&self) -> Result<()> {
        if self.coin_data.from.len() != 1 || self.coin_data.to.len() != 1 {
            return Err(TransactionError::InvalidCoinData(
                "transfer currently supports exactly one input and one output".to_owned(),
            ));
        }
        let amount = self.transfer_amount()?;
        if amount == 0 {
            return Err(TransactionError::ZeroAmount);
        }
        let input_amount = self.transfer_input_amount()?;
        if input_amount == 0 {
            return Err(TransactionError::ZeroAmount);
        }
        self.coin_data.validate_inputs_cover_outputs()
    }

    fn validate_burn_for_energy(&self) -> Result<()> {
        let data = self.burn_for_energy_data()?;
        if data.owner.chain_id() != self.chain_id {
            return Err(TransactionError::AddressChainMismatch {
                transaction_chain_id: self.chain_id.get(),
                address_chain_id: data.owner.chain_id().get(),
            });
        }
        if data.owner.address_type() != AddressType::External {
            return Err(TransactionError::InvalidAiService(
                "burn owner must be an external address".to_owned(),
            ));
        }
        if self.coin_data.from.len() != 1 || !self.coin_data.to.is_empty() {
            return Err(TransactionError::InvalidAiService(
                "burn-for-energy must contain exactly one input and no outputs".to_owned(),
            ));
        }
        let input = &self.coin_data.from[0];
        if input.address != data.owner {
            return Err(TransactionError::InvalidAiService(
                "burn owner must match the coin input address".to_owned(),
            ));
        }
        if input.amount != data.amount_na {
            return Err(TransactionError::InvalidAiService(
                "burn amount must match the coin input amount".to_owned(),
            ));
        }
        if self.access_list.is_some() {
            return Err(TransactionError::InvalidAiService(
                "burn-for-energy must not contain an access list".to_owned(),
            ));
        }
        if self.sponsor_data.is_some() {
            return Err(TransactionError::InvalidAiService(
                "burn-for-energy must not contain sponsor data".to_owned(),
            ));
        }
        if self.signatures.len() > 1 {
            return Err(TransactionError::InvalidAiService(
                "burn-for-energy must contain at most one signature".to_owned(),
            ));
        }
        burn_energy_v1(data.amount_na).map(|_| ())
    }

    fn validate_ai_service_transaction(&self) -> Result<()> {
        let data = AiServiceTxDataV1::decode_from_transaction(self)?;
        if self.access_list.is_some() {
            return Err(TransactionError::InvalidAiService(
                "AI service transaction must not contain an access list".to_owned(),
            ));
        }
        if self.sponsor_data.is_some() {
            return Err(TransactionError::InvalidAiService(
                "AI service transaction must not contain sponsor data".to_owned(),
            ));
        }

        match data {
            AiServiceTxDataV1::SettleEnergyRental { rental_id } => {
                if rental_id == NulsHash::default() {
                    return Err(TransactionError::InvalidAiService(
                        "rental_id must not be empty".to_owned(),
                    ));
                }
                if self.nonce != 0
                    || !self.remark.is_empty()
                    || !self.signatures.is_empty()
                    || !self.coin_data.from.is_empty()
                    || !self.coin_data.to.is_empty()
                {
                    return Err(TransactionError::InvalidAiService(
                        "rental settlement must be a signatureless system transaction".to_owned(),
                    ));
                }
                Ok(())
            }
            AiServiceTxDataV1::ServiceEpochTransition { .. } => {
                if self.nonce != 0
                    || !self.remark.is_empty()
                    || !self.signatures.is_empty()
                    || !self.coin_data.from.is_empty()
                    || !self.coin_data.to.is_empty()
                {
                    return Err(TransactionError::InvalidAiService(
                        "service epoch transition must be a signatureless system transaction"
                            .to_owned(),
                    ));
                }
                Ok(())
            }
            payload => {
                let owner = payload.owner().ok_or_else(|| {
                    TransactionError::InvalidAiService(
                        "AI service transaction is missing an owner".to_owned(),
                    )
                })?;
                if owner.chain_id() != self.chain_id {
                    return Err(TransactionError::AddressChainMismatch {
                        transaction_chain_id: self.chain_id.get(),
                        address_chain_id: owner.chain_id().get(),
                    });
                }
                if owner.address_type() != AddressType::External {
                    return Err(TransactionError::InvalidAiService(
                        "AI service owner must be an external address".to_owned(),
                    ));
                }
                if self.signatures.len() > 1 {
                    return Err(TransactionError::InvalidAiService(
                        "AI service transaction must contain at most one signature".to_owned(),
                    ));
                }
                if self.coin_data.from.len() != 1 || !self.coin_data.to.is_empty() {
                    return Err(TransactionError::InvalidAiService(
                        "AI service transaction must contain one input and no outputs".to_owned(),
                    ));
                }
                let input = &self.coin_data.from[0];
                if input.address != owner {
                    return Err(TransactionError::InvalidAiService(
                        "AI service owner must match the coin input address".to_owned(),
                    ));
                }

                match payload {
                    AiServiceTxDataV1::RegisterModel {
                        model_id,
                        model_name,
                        model_family,
                        model_size,
                        capabilities,
                        engine,
                        backend_mode,
                        endpoint,
                        avg_tokens_per_second,
                        ..
                    } => {
                        if model_id == [0; 32]
                            || model_name.is_empty()
                            || model_family.is_empty()
                            || model_size.is_empty()
                            || engine.is_empty()
                            || endpoint.is_empty()
                        {
                            return Err(TransactionError::InvalidAiService(
                                "model metadata strings must not be empty".to_owned(),
                            ));
                        }
                        if backend_mode != AI_BACKEND_MODE_SELF_HOSTED
                            && backend_mode != AI_BACKEND_MODE_RELAY
                        {
                            return Err(TransactionError::InvalidAiService(
                                "unknown AI backend mode".to_owned(),
                            ));
                        }
                        if capabilities.len() > MAX_AI_SERVICE_CAPABILITIES
                            || avg_tokens_per_second == 0
                        {
                            return Err(TransactionError::InvalidAiService(
                                "model capabilities or throughput is out of bounds".to_owned(),
                            ));
                        }
                        if input.amount != 0 {
                            return Err(TransactionError::InvalidAiService(
                                "model registration must not move native assets".to_owned(),
                            ));
                        }
                    }
                    AiServiceTxDataV1::UnregisterModel { model_id, .. } => {
                        if model_id == [0; 32] || input.amount != 0 {
                            return Err(TransactionError::InvalidAiService(
                                "invalid model id or native asset movement".to_owned(),
                            ));
                        }
                    }
                    AiServiceTxDataV1::StakeForEnergy { amount_na, .. } => {
                        if amount_na == 0 || input.amount != amount_na {
                            return Err(TransactionError::InvalidAiService(
                                "stake amount must match the native input".to_owned(),
                            ));
                        }
                    }
                    AiServiceTxDataV1::UnstakeEnergy { amount_na, .. } => {
                        if amount_na == 0 || input.amount != 0 {
                            return Err(TransactionError::InvalidAiService(
                                "unstake must not consume a native input".to_owned(),
                            ));
                        }
                    }
                    AiServiceTxDataV1::BurnForEnergy(_) => unreachable!(),
                    AiServiceTxDataV1::ClaimEnergy {
                        reward_id,
                        energy_amount,
                        ..
                    } => {
                        if reward_id == NulsHash::default()
                            || energy_amount == 0
                            || input.amount != 0
                        {
                            return Err(TransactionError::InvalidAiService(
                                "invalid energy reward or native asset movement".to_owned(),
                            ));
                        }
                    }
                    AiServiceTxDataV1::EnergyConsumption { amount, .. } => {
                        if amount == 0 || input.amount != 0 {
                            return Err(TransactionError::InvalidAiService(
                                "energy consumption amount must be positive".to_owned(),
                            ));
                        }
                    }
                    AiServiceTxDataV1::DelegateEnergy {
                        receiver, amount, ..
                    } => {
                        if receiver == owner || amount == 0 || input.amount != 0 {
                            return Err(TransactionError::InvalidAiService(
                                "invalid energy delegation".to_owned(),
                            ));
                        }
                        if receiver.chain_id() != self.chain_id
                            || receiver.address_type() != AddressType::External
                        {
                            return Err(TransactionError::InvalidAiService(
                                "delegation receiver must be an external address on this chain"
                                    .to_owned(),
                            ));
                        }
                    }
                    AiServiceTxDataV1::ReclaimEnergyDelegation {
                        delegation_hash, ..
                    } => {
                        if delegation_hash == NulsHash::default() || input.amount != 0 {
                            return Err(TransactionError::InvalidAiService(
                                "invalid delegation reclaim".into(),
                            ));
                        }
                    }
                    AiServiceTxDataV1::PlaceRentalOrder {
                        order_id,
                        energy_amount,
                        price_per_energy,
                        duration_epochs,
                        ..
                    } => {
                        if order_id == NulsHash::default()
                            || energy_amount == 0
                            || price_per_energy == 0
                            || duration_epochs == 0
                            || input.amount != 0
                        {
                            return Err(TransactionError::InvalidAiService(
                                "invalid rental order or native asset movement".to_owned(),
                            ));
                        }
                    }
                    AiServiceTxDataV1::CancelRentalOrder { order_id, .. } => {
                        if order_id == NulsHash::default() || input.amount != 0 {
                            return Err(TransactionError::InvalidAiService(
                                "invalid rental order id or native asset movement".to_owned(),
                            ));
                        }
                    }
                    AiServiceTxDataV1::MatchRentalOrder {
                        order_id,
                        energy_amount,
                        lock_epochs,
                        ..
                    } => {
                        if order_id == NulsHash::default()
                            || energy_amount == 0
                            || lock_epochs == 0
                            || input.amount == 0
                        {
                            return Err(TransactionError::InvalidAiService(
                                "invalid rental match or native asset movement".to_owned(),
                            ));
                        }
                    }
                    AiServiceTxDataV1::SettleEnergyRental { .. }
                    | AiServiceTxDataV1::ServiceEpochTransition { .. } => unreachable!(),
                }
                Ok(())
            }
        }
    }

    fn validate_contract_transaction(&self) -> Result<()> {
        if self.coin_data.from.len() != 1 || self.coin_data.to.len() != 1 {
            return Err(TransactionError::InvalidContract(
                "contract transaction currently supports exactly one input and one output"
                    .to_owned(),
            ));
        }
        let sender = self.primary_sender()?;
        let refund = self.primary_recipient()?;
        if sender != refund {
            return Err(TransactionError::InvalidContract(
                "contract transaction output must return to the sender address".to_owned(),
            ));
        }
        let input_amount = self.transfer_input_amount()?;
        let output_amount = self.transfer_amount()?;
        if input_amount == 0 || output_amount == 0 {
            return Err(TransactionError::ZeroAmount);
        }
        self.coin_data.validate_inputs_cover_outputs()?;
        match self.tx_type {
            TxType::CreateContract => {
                let data = ContractCreateData::decode_from_transaction(self)?;
                if data.bytecode.is_empty() {
                    return Err(TransactionError::InvalidContract(
                        "create contract bytecode must not be empty".to_owned(),
                    ));
                }
                Ok(())
            }
            TxType::CallContract => {
                let data = ContractCallData::decode_from_transaction(self)?;
                if data.contract_address.address_type() != nuls_core::AddressType::Contract {
                    return Err(TransactionError::InvalidContract(
                        "call contract target must use contract address type".to_owned(),
                    ));
                }
                Ok(())
            }
            TxType::DeleteContract => {
                let data = ContractDeleteData::decode_from_transaction(self)?;
                if data.contract_address.address_type() != nuls_core::AddressType::Contract {
                    return Err(TransactionError::InvalidContract(
                        "delete contract target must use contract address type".to_owned(),
                    ));
                }
                Ok(())
            }
            _ => Err(TransactionError::InvalidContract(
                "unexpected non-contract transaction".to_owned(),
            )),
        }
    }

    fn validate_coinbase(&self) -> Result<()> {
        let (height, unlock_height) = self.decode_coinbase_height_fields()?;
        if unlock_height < height {
            return Err(TransactionError::InvalidCoinbase(
                "coinbase unlock height must be greater than or equal to height".to_owned(),
            ));
        }
        if !self.coin_data.from.is_empty() {
            return Err(TransactionError::InvalidCoinbase(
                "coinbase must not contain inputs".to_owned(),
            ));
        }
        if self.coin_data.to.is_empty() {
            return Err(TransactionError::InvalidCoinbase(
                "coinbase must contain at least one output".to_owned(),
            ));
        }
        if !self.signatures.is_empty() {
            return Err(TransactionError::InvalidCoinbase(
                "coinbase must not contain signatures".to_owned(),
            ));
        }
        if self.access_list.is_some() {
            return Err(TransactionError::InvalidCoinbase(
                "coinbase must not contain an access list".to_owned(),
            ));
        }
        if self.sponsor_data.is_some() {
            return Err(TransactionError::InvalidCoinbase(
                "coinbase must not contain sponsor data".to_owned(),
            ));
        }
        for output in &self.coin_data.to {
            if output.amount == 0 {
                return Err(TransactionError::ZeroAmount);
            }
        }
        Ok(())
    }

    fn validate_privacy_transfer(&self) -> Result<()> {
        if self.access_list.is_some() {
            return Err(TransactionError::InvalidPrivacy(
                "privacy transaction must not contain an access list".to_owned(),
            ));
        }
        if self.sponsor_data.is_some() {
            return Err(TransactionError::InvalidPrivacy(
                "privacy transaction must not contain sponsor data".to_owned(),
            ));
        }
        let data = self.privacy_transfer_data()?;
        Self::validate_unique_privacy_public_inputs(&data)?;
        for output in &data.outputs {
            if output.encrypted_note.is_empty() {
                return Err(TransactionError::InvalidPrivacy(
                    "shielded output encrypted note must not be empty".to_owned(),
                ));
            }
        }

        match self.tx_type {
            TxType::ShieldTransfer => {
                if !data.inputs.is_empty() {
                    return Err(TransactionError::InvalidPrivacy(
                        "shield transfer must not contain shielded inputs".to_owned(),
                    ));
                }
                if data.outputs.is_empty() {
                    return Err(TransactionError::InvalidPrivacy(
                        "shield transfer must contain at least one shielded output".to_owned(),
                    ));
                }
                if data.transparent_input == 0 {
                    return Err(TransactionError::ZeroAmount);
                }
                if data.transparent_output != 0 {
                    return Err(TransactionError::InvalidPrivacy(
                        "shield transfer must not contain transparent outputs".to_owned(),
                    ));
                }
                if self.coin_data.from.len() != 1 || !self.coin_data.to.is_empty() {
                    return Err(TransactionError::InvalidPrivacy(
                        "shield transfer must contain one transparent input and no transparent outputs"
                            .to_owned(),
                    ));
                }
                let expected_input = data
                    .transparent_input
                    .checked_add(data.fee)
                    .ok_or(TransactionError::AmountOverflow)?;
                if self.coin_data.input_total()? != expected_input {
                    return Err(TransactionError::InvalidPrivacy(
                        "shield transfer transparent input must equal shielded value plus fee"
                            .to_owned(),
                    ));
                }
                Ok(())
            }
            TxType::ShieldedTransfer => {
                if !self.signatures.is_empty() {
                    return Err(TransactionError::InvalidPrivacy(
                        "shielded transfer must not contain transparent signatures".to_owned(),
                    ));
                }
                if data.inputs.is_empty() || data.outputs.is_empty() {
                    return Err(TransactionError::InvalidPrivacy(
                        "shielded transfer must contain shielded inputs and outputs".to_owned(),
                    ));
                }
                if data.transparent_input != 0 || data.transparent_output != 0 {
                    return Err(TransactionError::InvalidPrivacy(
                        "shielded transfer must not expose transparent value".to_owned(),
                    ));
                }
                if !self.coin_data.from.is_empty() || !self.coin_data.to.is_empty() {
                    return Err(TransactionError::InvalidPrivacy(
                        "shielded transfer must not contain transparent coin data".to_owned(),
                    ));
                }
                Ok(())
            }
            TxType::UnshieldTransfer => {
                if !self.signatures.is_empty() {
                    return Err(TransactionError::InvalidPrivacy(
                        "unshield transfer must not contain transparent signatures".to_owned(),
                    ));
                }
                if data.inputs.is_empty() {
                    return Err(TransactionError::InvalidPrivacy(
                        "unshield transfer must contain at least one shielded input".to_owned(),
                    ));
                }
                if data.transparent_input != 0 {
                    return Err(TransactionError::InvalidPrivacy(
                        "unshield transfer must not contain transparent inputs".to_owned(),
                    ));
                }
                if data.transparent_output == 0 {
                    return Err(TransactionError::ZeroAmount);
                }
                if !self.coin_data.from.is_empty() || self.coin_data.to.is_empty() {
                    return Err(TransactionError::InvalidPrivacy(
                        "unshield transfer must contain transparent outputs and no transparent inputs"
                            .to_owned(),
                    ));
                }
                if self.coin_data.output_total()? != data.transparent_output {
                    return Err(TransactionError::InvalidPrivacy(
                        "unshield transparent outputs must equal declared transparent output"
                            .to_owned(),
                    ));
                }
                Ok(())
            }
            TxType::CoinBase
            | TxType::Transfer
            | TxType::BurnForEnergy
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
            | TxType::ServiceEpochTransition
            | TxType::CreateContract
            | TxType::CallContract
            | TxType::DeleteContract
            | TxType::RegisterAiMiner
            | TxType::StopAiMiner
            | TxType::SubmitComputeProof
            | TxType::EpochTransition
            | TxType::SlashMiner
            | TxType::RegisterAgent
            | TxType::Delegate
            | TxType::CancelDelegate
            | TxType::StopAgent
            | TxType::AppendDeposit
            | TxType::ReduceDeposit
            | TxType::YellowCard
            | TxType::RedCard => Err(TransactionError::InvalidPrivacy(
                "unexpected non-privacy transaction".to_owned(),
            )),
        }
    }

    fn validate_unique_privacy_public_inputs(data: &PrivacyTransferData) -> Result<()> {
        let mut nullifiers = HashSet::with_capacity(data.inputs.len());
        for input in &data.inputs {
            if input.nullifier == NulsHash::default() {
                return Err(TransactionError::InvalidPrivacy(
                    "privacy nullifier must not be empty".to_owned(),
                ));
            }
            if input.anchor == NulsHash::default() {
                return Err(TransactionError::InvalidPrivacy(
                    "privacy Merkle anchor must not be empty".to_owned(),
                ));
            }
            if !nullifiers.insert(input.nullifier) {
                return Err(TransactionError::InvalidPrivacy(
                    "duplicate nullifier in privacy transaction".to_owned(),
                ));
            }
        }

        let mut commitments = HashSet::with_capacity(data.outputs.len());
        for output in &data.outputs {
            if output.commitment == NulsHash::default() {
                return Err(TransactionError::InvalidPrivacy(
                    "shielded output commitment must not be empty".to_owned(),
                ));
            }
            if !commitments.insert(output.commitment) {
                return Err(TransactionError::InvalidPrivacy(
                    "duplicate shielded output commitment in privacy transaction".to_owned(),
                ));
            }
        }
        Ok(())
    }

    fn decode_coinbase_height_fields(&self) -> Result<(u64, u64)> {
        let mut reader = NulsReader::new(&self.tx_data);
        let height = u64::decode(&mut reader)?;
        let unlock_height = if reader.is_finished() {
            height
        } else {
            u64::decode(&mut reader)?
        };
        if !reader.is_finished() {
            return Err(TransactionError::InvalidCoinbase(
                "trailing bytes after coinbase height fields".to_owned(),
            ));
        }
        Ok((height, unlock_height))
    }

    fn validate_aipow_consensus(&self) -> Result<()> {
        if self.tx_data.is_empty() {
            return Err(TransactionError::InvalidAipowConsensus(
                "tx_data must contain the AIPOW payload".to_owned(),
            ));
        }
        if self.coin_data.from.len() != 1 {
            return Err(TransactionError::InvalidAipowConsensus(
                "transaction must contain exactly one signer input".to_owned(),
            ));
        }
        if self.access_list.is_some() {
            return Err(TransactionError::InvalidAipowConsensus(
                "transaction must not contain an access list".to_owned(),
            ));
        }
        if self.sponsor_data.is_some() {
            return Err(TransactionError::InvalidAipowConsensus(
                "transaction must not contain sponsor data".to_owned(),
            ));
        }
        self.coin_data.validate_balanced()
    }

    fn validate_aipow_system(&self) -> Result<()> {
        if self.tx_data.is_empty() {
            return Err(TransactionError::InvalidAipowConsensus(
                "tx_data must contain the AIPOW system payload".to_owned(),
            ));
        }
        if !self.signatures.is_empty() {
            return Err(TransactionError::InvalidAipowConsensus(
                "AIPOW system transaction must not contain signatures".to_owned(),
            ));
        }
        if self.access_list.is_some() {
            return Err(TransactionError::InvalidAipowConsensus(
                "AIPOW system transaction must not contain an access list".to_owned(),
            ));
        }
        if self.sponsor_data.is_some() {
            return Err(TransactionError::InvalidAipowConsensus(
                "AIPOW system transaction must not contain sponsor data".to_owned(),
            ));
        }
        match self.tx_type {
            TxType::EpochTransition => {
                if !self.coin_data.from.is_empty() || !self.coin_data.to.is_empty() {
                    return Err(TransactionError::InvalidAipowConsensus(
                        "epoch transition must not contain coin data".to_owned(),
                    ));
                }
                Ok(())
            }
            TxType::SlashMiner => self.coin_data.validate_inputs_cover_outputs(),
            _ => Err(TransactionError::InvalidAipowConsensus(
                "unexpected non-system AIPOW transaction".to_owned(),
            )),
        }
    }

    fn encode_without_signatures(&self, out: &mut Vec<u8>) {
        self.tx_type.encode(out);
        self.chain_id.encode(out);
        self.timestamp.encode(out);
        self.nonce.encode(out);
        write_var_bytes(out, &self.remark);
        write_var_bytes(out, &self.tx_data);

        let mut coin_data = Vec::new();
        self.coin_data.encode(&mut coin_data);
        write_var_bytes(out, &coin_data);

        encode_optional_access_list(out, self.access_list.as_ref());

        match &self.sponsor_data {
            Some(sponsor_data) => write_var_bytes(out, &sponsor_data.signing_payload()),
            None => write_var_bytes(out, &[]),
        }
    }

    fn decode_without_signatures(reader: &mut NulsReader<'_>) -> Result<Self> {
        let tx_type = TxType::try_from(u16::decode(reader)?)?;
        let chain_id = ChainId::decode(reader)?;
        let timestamp = u64::decode(reader)?;
        let nonce = u64::decode(reader)?;
        let remark = reader.read_var_bytes(MAX_MULTISIG_REMARK_PAYLOAD_LEN)?;
        let tx_data = reader.read_var_bytes(MAX_TX_DATA_LEN)?;

        let coin_data_bytes = reader.read_var_bytes(MAX_COIN_DATA_LEN)?;
        let coin_data = decode_nested(&coin_data_bytes, CoinData::decode)?;

        let access_list = decode_optional_access_list(reader)?;

        let sponsor_payload = reader.read_var_bytes(MAX_SPONSOR_PAYLOAD_LEN)?;
        let sponsor_data = if sponsor_payload.is_empty() {
            None
        } else {
            Some(decode_nested(
                &sponsor_payload,
                SponsorData::decode_without_signature,
            )?)
        };

        Ok(Self {
            chain_id,
            tx_type,
            nonce,
            timestamp,
            remark,
            tx_data,
            coin_data,
            access_list,
            sponsor_data,
            signatures: Vec::new(),
        })
    }

    fn primary_signature(&self) -> Result<&SignatureBundle> {
        self.signatures
            .first()
            .ok_or(TransactionError::MissingSignature)
    }

    fn verify_sender_matches_signature(&self, signature: &SignatureBundle) -> Result<()> {
        let expected_sender = self.primary_sender()?;
        self.verify_address_matches_signature(&expected_sender, signature)
    }

    fn verify_address_matches_signature(
        &self,
        expected_address: &Address,
        signature: &SignatureBundle,
    ) -> Result<()> {
        let actual_sender = Address::from_public_key(
            self.chain_id,
            expected_address.address_type(),
            signature.suite,
            &signature.public_key,
        );
        if actual_sender != *expected_address {
            return Err(TransactionError::SenderSignatureMismatch);
        }
        Ok(())
    }

    fn validate_lengths(&self) -> Result<()> {
        let max_remark_len = if self.remark.starts_with(MULTISIG_REMARK_MAGIC) {
            MAX_MULTISIG_REMARK_PAYLOAD_LEN
        } else {
            MAX_REMARK_LEN
        };
        check_len(self.remark.len(), max_remark_len)?;
        check_len(self.tx_data.len(), MAX_TX_DATA_LEN)?;
        check_len(self.coin_data.from.len(), MAX_COIN_INPUTS)?;
        check_len(self.coin_data.to.len(), MAX_COIN_OUTPUTS)?;
        check_len(self.signatures.len(), MAX_TRANSACTION_SIGNATURES)?;

        if let Some(access_list) = &self.access_list {
            check_len(access_list.reads.len(), MAX_ACCESS_LIST_ITEMS)?;
            check_len(access_list.writes.len(), MAX_ACCESS_LIST_ITEMS)?;
            for key in access_list.reads.iter().chain(access_list.writes.iter()) {
                check_len(key.slot.len(), MAX_STATE_SLOT_LEN)?;
            }
        }

        if let Some(sponsor_data) = &self.sponsor_data {
            check_len(sponsor_data.paymaster_data.len(), MAX_PAYMASTER_DATA_LEN)?;
        }

        Ok(())
    }

    fn validate_multisig_envelope(&self) -> Result<()> {
        let data = self.multisig_data()?;
        let sender = self.coin_data.from.first().map(|coin| coin.address);
        match (sender, data) {
            (Some(sender), Some(data)) if sender.address_type() == AddressType::MultiSig => {
                if self.is_privacy_transaction() {
                    return Err(TransactionError::InvalidMultisig(
                        "privacy transactions do not support multisig authorization".to_owned(),
                    ));
                }
                data.validate(self.chain_id)?;
                if data.account_address(self.chain_id)? != sender {
                    return Err(TransactionError::InvalidMultisig(
                        "descriptor does not derive the transaction sender address".to_owned(),
                    ));
                }
                Ok(())
            }
            (Some(sender), Some(_)) => Err(TransactionError::InvalidMultisig(format!(
                "multisig descriptor is not allowed for {:?} sender",
                sender.address_type()
            ))),
            (Some(sender), None) if sender.address_type() == AddressType::MultiSig => {
                Err(TransactionError::InvalidMultisig(
                    "multisig sender is missing its descriptor".to_owned(),
                ))
            }
            (None, Some(_)) => Err(TransactionError::InvalidMultisig(
                "multisig descriptor requires a sender".to_owned(),
            )),
            _ => Ok(()),
        }
    }

    fn validate_address_chains(&self) -> Result<()> {
        let transaction_chain_id = self.chain_id.get();
        let coin_addresses = self
            .coin_data
            .from
            .iter()
            .map(|coin| coin.address)
            .chain(self.coin_data.to.iter().map(|coin| coin.address));

        let access_addresses = self
            .access_list
            .iter()
            .flat_map(|access_list| access_list.reads.iter().chain(access_list.writes.iter()))
            .map(|key| key.address);

        let sponsor_addresses = self
            .sponsor_data
            .iter()
            .map(|sponsor_data| sponsor_data.sponsor_address);

        for address_chain_id in coin_addresses
            .chain(access_addresses)
            .chain(sponsor_addresses)
            .map(|address| address.chain_id().get())
        {
            if address_chain_id != transaction_chain_id {
                return Err(TransactionError::AddressChainMismatch {
                    transaction_chain_id,
                    address_chain_id,
                });
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxPoolKey {
    pub effective_priority_fee: u64,
    pub time_received: u64,
    pub tx_hash: NulsHash,
}

impl TxPoolKey {
    pub fn new(effective_priority_fee: u64, time_received: u64, tx_hash: NulsHash) -> Self {
        Self {
            effective_priority_fee,
            time_received,
            tx_hash,
        }
    }
}

impl Ord for TxPoolKey {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .effective_priority_fee
            .cmp(&self.effective_priority_fee)
            .then_with(|| self.time_received.cmp(&other.time_received))
            .then_with(|| self.tx_hash.as_bytes().cmp(other.tx_hash.as_bytes()))
    }
}

impl PartialOrd for TxPoolKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolStatus {
    pub pending_count: usize,
    pub max_size: usize,
    pub memory_usage: u64,
    pub max_memory_bytes: u64,
    pub max_paymaster_txs_per_block: usize,
}

#[derive(Debug, Clone)]
pub struct TransactionPool {
    pending: BTreeMap<TxPoolKey, Transaction>,
    tx_index: HashMap<NulsHash, TxPoolKey>,
    max_size: usize,
    memory_usage: u64,
    max_memory_bytes: u64,
    next_time_received: u64,
    max_paymaster_txs_per_block: usize,
}

impl TransactionPool {
    pub const DEFAULT_MAX_SIZE: usize = 10_000;
    /// Admission is bounded by bytes as well as count.  A 10,000 transaction
    /// count cap alone still permits several gigabytes of payload because a
    /// single transaction may legally carry a large bounded data field.
    pub const DEFAULT_MAX_MEMORY_BYTES: u64 = 256 * 1024 * 1024;
    pub const DEFAULT_MAX_PAYMASTER_TXS_PER_BLOCK: usize = 128;

    pub fn new(max_size: usize) -> Result<Self> {
        Self::with_limits(max_size, Self::DEFAULT_MAX_MEMORY_BYTES)
    }

    pub fn with_limits(max_size: usize, max_memory_bytes: u64) -> Result<Self> {
        if max_size == 0 {
            return Err(TransactionError::InvalidPoolSize);
        }
        if max_memory_bytes == 0 {
            return Err(TransactionError::InvalidPoolMemory);
        }
        Ok(Self {
            pending: BTreeMap::new(),
            tx_index: HashMap::new(),
            max_size,
            memory_usage: 0,
            max_memory_bytes,
            next_time_received: 0,
            max_paymaster_txs_per_block: Self::DEFAULT_MAX_PAYMASTER_TXS_PER_BLOCK,
        })
    }

    pub fn with_paymaster_limit(
        max_size: usize,
        max_paymaster_txs_per_block: usize,
    ) -> Result<Self> {
        let mut pool = Self::new(max_size)?;
        pool.max_paymaster_txs_per_block = max_paymaster_txs_per_block;
        Ok(pool)
    }

    pub fn with_limits_and_paymaster(
        max_size: usize,
        max_memory_bytes: u64,
        max_paymaster_txs_per_block: usize,
    ) -> Result<Self> {
        let mut pool = Self::with_limits(max_size, max_memory_bytes)?;
        pool.max_paymaster_txs_per_block = max_paymaster_txs_per_block;
        Ok(pool)
    }

    pub fn add(&mut self, transaction: Transaction) -> Result<()> {
        let time_received = self.next_time_received;
        self.next_time_received = self.next_time_received.saturating_add(1);
        self.add_with_priority(transaction, 0, time_received)
    }

    pub fn add_with_priority(
        &mut self,
        transaction: Transaction,
        effective_priority_fee: u64,
        time_received: u64,
    ) -> Result<()> {
        transaction.validate_basic()?;
        if transaction.is_system_generated() {
            return Err(TransactionError::SystemTransactionNotPoolable(
                transaction.tx_type as u16,
            ));
        }
        let tx_hash = transaction.hash();
        if self.tx_index.contains_key(&tx_hash) {
            return Err(TransactionError::DuplicateTransaction(tx_hash));
        }

        let serialized_size = transaction.serialized_size() as u64;
        if serialized_size > self.max_memory_bytes {
            return Err(TransactionError::TransactionPoolMemoryLimitExceeded {
                limit: self.max_memory_bytes,
            });
        }

        let key = TxPoolKey::new(effective_priority_fee, time_received, tx_hash);
        self.memory_usage = self.memory_usage.saturating_add(serialized_size);
        self.tx_index.insert(tx_hash, key.clone());
        self.pending.insert(key, transaction);
        self.evict_until_within_limit();
        Ok(())
    }

    pub fn get_packable(
        &mut self,
        max_total_bytes: u64,
        current_height: u64,
        _current_time: u64,
    ) -> Vec<Transaction> {
        let mut result = Vec::new();
        let mut total_size = 0u64;
        let mut expired = Vec::new();
        let mut paymaster_counts = HashMap::<Address, usize>::new();

        for (key, transaction) in &self.pending {
            let tx_size = transaction.serialized_size() as u64;
            if total_size.saturating_add(tx_size) > max_total_bytes {
                continue;
            }

            if let Some(sponsor_data) = &transaction.sponsor_data {
                if sponsor_data.valid_until_height > 0
                    && current_height > sponsor_data.valid_until_height
                {
                    expired.push(key.clone());
                    continue;
                }

                if sponsor_data.sponsor_type == SponsorType::Contract {
                    let count = paymaster_counts
                        .entry(sponsor_data.sponsor_address)
                        .or_insert(0);
                    if *count >= self.max_paymaster_txs_per_block {
                        continue;
                    }
                    *count += 1;
                }
            }

            total_size += tx_size;
            result.push(transaction.clone());
        }

        for key in expired {
            self.remove_by_key(&key);
        }

        result
    }

    pub fn remove_by_hash(&mut self, hash: &NulsHash) -> Option<Transaction> {
        let key = self.tx_index.get(hash).cloned()?;
        self.remove_by_key(&key)
    }

    pub fn contains(&self, hash: &NulsHash) -> bool {
        self.tx_index.contains_key(hash)
    }

    pub fn get(&self, hash: &NulsHash) -> Option<Vec<u8>> {
        self.tx_index
            .get(hash)
            .and_then(|key| self.pending.get(key))
            .map(Transaction::to_bytes)
    }

    /// Iterate pending transaction identifiers without serializing or copying payloads.
    pub fn pending_transaction_hashes(&self) -> impl Iterator<Item = NulsHash> + '_ {
        self.tx_index.keys().copied()
    }

    pub fn pending_transaction_data(&self) -> Vec<(NulsHash, Vec<u8>)> {
        self.pending
            .values()
            .map(|transaction| (transaction.hash(), transaction.to_bytes()))
            .collect()
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    pub fn status(&self) -> PoolStatus {
        PoolStatus {
            pending_count: self.pending.len(),
            max_size: self.max_size,
            memory_usage: self.memory_usage,
            max_memory_bytes: self.max_memory_bytes,
            max_paymaster_txs_per_block: self.max_paymaster_txs_per_block,
        }
    }

    fn evict_until_within_limit(&mut self) {
        while self.pending.len() > self.max_size || self.memory_usage > self.max_memory_bytes {
            let Some((key, transaction)) = self.pending.pop_last() else {
                return;
            };
            self.tx_index.remove(&key.tx_hash);
            self.memory_usage = self
                .memory_usage
                .saturating_sub(transaction.serialized_size() as u64);
        }
    }

    fn remove_by_key(&mut self, key: &TxPoolKey) -> Option<Transaction> {
        let transaction = self.pending.remove(key)?;
        self.tx_index.remove(&key.tx_hash);
        self.memory_usage = self
            .memory_usage
            .saturating_sub(transaction.serialized_size() as u64);
        Some(transaction)
    }
}

impl Default for TransactionPool {
    fn default() -> Self {
        Self::new(Self::DEFAULT_MAX_SIZE).expect("default transaction pool size is non-zero")
    }
}

fn check_len(actual: usize, max: usize) -> Result<()> {
    if actual > max {
        return Err(TransactionError::Core(CoreError::LengthLimitExceeded {
            actual,
            max,
        }));
    }
    Ok(())
}

fn read_bounded_len(reader: &mut NulsReader<'_>, max: usize) -> Result<usize> {
    let len = reader.read_var_u64()? as usize;
    check_len(len, max)?;
    Ok(len)
}

fn decode_nested<T>(
    bytes: &[u8],
    decode: impl FnOnce(&mut NulsReader<'_>) -> Result<T>,
) -> Result<T> {
    let mut reader = NulsReader::new(bytes);
    let value = decode(&mut reader)?;
    if !reader.is_finished() {
        return Err(TransactionError::TrailingBytes);
    }
    Ok(value)
}

fn encode_optional_access_list(out: &mut Vec<u8>, access_list: Option<&AccessList>) {
    match access_list {
        Some(access_list) => {
            1u8.encode(out);
            let mut payload = Vec::new();
            access_list.encode(&mut payload);
            write_var_bytes(out, &payload);
        }
        None => 0u8.encode(out),
    }
}

fn decode_optional_access_list(reader: &mut NulsReader<'_>) -> Result<Option<AccessList>> {
    match u8::decode(reader)? {
        0 => Ok(None),
        1 => {
            let payload = reader.read_var_bytes(MAX_ACCESS_LIST_PAYLOAD_LEN)?;
            Ok(Some(decode_nested(&payload, AccessList::decode)?))
        }
        other => Err(TransactionError::InvalidOptionalTag(other)),
    }
}

fn encode_optional_signature(out: &mut Vec<u8>, signature: Option<&SignatureBundle>) {
    match signature {
        Some(signature) => {
            1u8.encode(out);
            signature.encode(out);
        }
        None => 0u8.encode(out),
    }
}

fn decode_optional_signature(reader: &mut NulsReader<'_>) -> Result<Option<SignatureBundle>> {
    match u8::decode(reader)? {
        0 => Ok(None),
        1 => SignatureBundle::decode(reader)
            .map(Some)
            .map_err(|err| TransactionError::Crypto(err.to_string())),
        other => Err(TransactionError::InvalidOptionalTag(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_relations::{
        lc,
        r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError, Variable},
    };
    use ark_serialize::CanonicalSerialize;
    use ark_snark::SNARK;
    use ark_std::rand::{rngs::StdRng, SeedableRng};
    use nuls_core::{AddressType, CryptoSuite, NA_PER_NULS};
    use nuls_crypto::{CryptoEngine, Ed25519Engine, KeyPair, PqStandardEngine};

    #[derive(Clone)]
    struct PublicInputIdentityCircuit {
        public_input: Option<Fr>,
        witness: Option<Fr>,
    }

    impl ConstraintSynthesizer<Fr> for PublicInputIdentityCircuit {
        fn generate_constraints(
            self,
            cs: ConstraintSystemRef<Fr>,
        ) -> std::result::Result<(), SynthesisError> {
            let public_input = cs.new_input_variable(|| {
                self.public_input.ok_or(SynthesisError::AssignmentMissing)
            })?;
            let witness =
                cs.new_witness_variable(|| self.witness.ok_or(SynthesisError::AssignmentMissing))?;
            cs.enforce_constraint(lc!() + witness, lc!() + Variable::One, lc!() + public_input)?;
            Ok(())
        }
    }

    fn key(seed: u8) -> KeyPair {
        KeyPair::from_ed25519_seed([seed; 32])
    }

    fn patterned_address(chain_id: ChainId, start: u8) -> Address {
        let mut public_key_hash = [0u8; NulsHash::LENGTH];
        for (index, byte) in public_key_hash.iter_mut().enumerate() {
            *byte = start.wrapping_add(index as u8);
        }
        Address::from_public_key_hash(
            chain_id,
            AddressType::External,
            CryptoSuite::Ed25519,
            public_key_hash,
        )
    }

    fn privacy_hash(label: &[u8], seed: u8) -> NulsHash {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(label);
        bytes.push(seed);
        NulsHash::digest(bytes)
    }

    fn shielded_input(seed: u8) -> ShieldedInput {
        ShieldedInput {
            nullifier: privacy_hash(b"nf", seed),
            anchor: privacy_hash(b"anchor", seed),
        }
    }

    fn shielded_output(seed: u8) -> ShieldedOutput {
        ShieldedOutput {
            commitment: privacy_hash(b"cm", seed),
            encrypted_note: vec![seed; 48],
        }
    }

    fn to_hex(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
        out
    }

    fn attach_groth16_privacy_proof(mut transaction: Transaction) -> Transaction {
        let mut rng = StdRng::seed_from_u64(42);
        let mut data = transaction.privacy_transfer_data().unwrap();
        let public_input = privacy_public_input_field(data.public_inputs_hash(&transaction));
        let setup_circuit = PublicInputIdentityCircuit {
            public_input: None,
            witness: None,
        };
        let (proving_key, verifying_key) =
            Groth16::<Bls12_381>::circuit_specific_setup(setup_circuit, &mut rng).unwrap();
        let proof = Groth16::<Bls12_381>::prove(
            &proving_key,
            PublicInputIdentityCircuit {
                public_input: Some(public_input),
                witness: Some(public_input),
            },
            &mut rng,
        )
        .unwrap();

        let mut verifying_key_bytes = Vec::new();
        verifying_key
            .serialize_compressed(&mut verifying_key_bytes)
            .unwrap();
        let mut proof_bytes = Vec::new();
        proof.serialize_compressed(&mut proof_bytes).unwrap();
        data.proof = PrivacyProof::groth16_bls12_381_v1(verifying_key_bytes, proof_bytes);
        transaction.tx_data.clear();
        data.encode(&mut transaction.tx_data);
        transaction
    }

    fn signed_transfer(
        sender: &KeyPair,
        recipient: Address,
        chain_id: ChainId,
        amount: Amount,
        nonce: u64,
        timestamp: u64,
    ) -> Transaction {
        let engine = Ed25519Engine;
        let mut tx = Transaction::transfer(
            chain_id,
            sender.address(chain_id),
            recipient,
            amount,
            nonce,
            timestamp,
        );
        tx.sign(&engine, sender).unwrap();
        tx
    }

    fn signed_transfer_with(
        sender: &KeyPair,
        recipient: Address,
        chain_id: ChainId,
        amount: Amount,
        nonce: u64,
        timestamp: u64,
        mutate: impl FnOnce(&mut Transaction),
    ) -> Transaction {
        let engine = Ed25519Engine;
        let mut tx = Transaction::transfer(
            chain_id,
            sender.address(chain_id),
            recipient,
            amount,
            nonce,
            timestamp,
        );
        mutate(&mut tx);
        tx.sign(&engine, sender).unwrap();
        tx
    }

    #[test]
    fn multisig_transfer_round_trips_and_requires_threshold_signatures() {
        let chain_id = ChainId::new(1).unwrap();
        let signer_a = key(101);
        let signer_b = key(102);
        let signer_c = key(103);
        let mut signers = vec![
            signer_a.address(chain_id),
            signer_b.address(chain_id),
            signer_c.address(chain_id),
        ];
        signers.sort_by_key(|address| address.into_bytes());
        let descriptor = MultiSigAccountDataV1 {
            threshold: 2,
            signers,
        };
        let multisig_address = descriptor.account_address(chain_id).unwrap();
        let mut transaction = Transaction::transfer(
            chain_id,
            multisig_address,
            key(104).address(chain_id),
            7,
            0,
            1,
        );
        transaction.set_multisig_data(descriptor.clone()).unwrap();
        transaction
            .sign_multisig(&Ed25519Engine, &signer_a)
            .unwrap();
        assert!(transaction
            .verify_authorization_with_registry(&CryptoRegistry::new())
            .is_err());
        transaction
            .sign_multisig(&Ed25519Engine, &signer_b)
            .unwrap();
        transaction
            .verify_authorization_with_registry(&CryptoRegistry::new())
            .unwrap();

        let decoded = Transaction::from_bytes(&transaction.to_bytes()).unwrap();
        assert_eq!(decoded, transaction);
        assert_eq!(decoded.multisig_data().unwrap(), Some(descriptor));
        decoded
            .verify_authorization_with_registry(&CryptoRegistry::new())
            .unwrap();
    }

    #[test]
    fn multisig_rejects_descriptor_malleability_and_duplicate_approval() {
        let chain_id = ChainId::new(1).unwrap();
        let signer_a = key(111);
        let signer_b = key(112);
        let mut signers = vec![signer_a.address(chain_id), signer_b.address(chain_id)];
        signers.sort_by_key(|address| address.into_bytes());
        let descriptor = MultiSigAccountDataV1 {
            threshold: 2,
            signers,
        };
        let multisig_address = descriptor.account_address(chain_id).unwrap();
        let mut transaction = Transaction::transfer(
            chain_id,
            multisig_address,
            key(113).address(chain_id),
            1,
            0,
            2,
        );
        transaction.set_multisig_data(descriptor.clone()).unwrap();
        transaction
            .sign_multisig(&Ed25519Engine, &signer_a)
            .unwrap();
        assert!(transaction
            .sign_multisig(&Ed25519Engine, &signer_a)
            .is_err());

        let mut tampered = transaction.clone();
        tampered.remark[0] ^= 1;
        assert!(tampered.validate_basic().is_err());
    }

    #[test]
    fn canonical_registry_routes_fixed_ai_service_types() {
        let registry = InMemoryTxTypeRegistry::with_canonical_types().unwrap();

        assert_eq!(
            registry.route(tx_type::SETTLE_ENERGY_RENTAL),
            Some(TxRoute::Service(ModuleId::AiService))
        );
        assert_eq!(
            registry.route(tx_type::SERVICE_EPOCH_TRANSITION),
            Some(TxRoute::Service(ModuleId::AiService))
        );
        assert_eq!(registry.route(tx_type::INFERENCE_SERVICE_PENALTY), None);
        assert_eq!(registry.route(tx_type::SERVICE_RESTORATION), None);
        assert_eq!(
            registry.route(tx_type::CREATE_CONTRACT),
            Some(TxRoute::Vm(VmType::Evm))
        );
        assert_eq!(
            registry.route(tx_type::CALL_CONTRACT),
            Some(TxRoute::Vm(VmType::Evm))
        );
    }

    #[test]
    fn burn_for_energy_v1_round_trips_authenticates_and_is_not_a_fee() {
        let registry = CryptoRegistry::new();
        let engine = Ed25519Engine;
        let chain_id = ChainId::new(1).unwrap();
        let owner = key(71);
        let owner_address = owner.address(chain_id);
        let amount_na = 101 * NA_PER_NULS;
        let mut transaction =
            Transaction::burn_for_energy_v1(chain_id, owner_address, amount_na, 7, 1_700_000_204);

        transaction.sign(&engine, &owner).unwrap();
        transaction
            .verify_authorization_with_registry(&registry)
            .unwrap();
        assert_eq!(transaction.tx_type, TxType::BurnForEnergy);
        assert!(transaction.is_ai_service_transaction());
        assert!(!transaction.is_system_generated());
        assert_eq!(transaction.fee().unwrap(), 0);
        assert_eq!(transaction.coin_data.from.len(), 1);
        assert!(transaction.coin_data.to.is_empty());
        assert_eq!(burn_energy_v1(amount_na).unwrap(), 111_200);
        assert_eq!(
            transaction.burn_for_energy_data().unwrap(),
            BurnForEnergyDataV1 {
                owner: owner_address,
                amount_na,
            }
        );

        let decoded = Transaction::from_bytes(&transaction.to_bytes()).unwrap();
        assert_eq!(decoded, transaction);
        decoded
            .verify_authorization_with_registry(&registry)
            .unwrap();
    }

    #[test]
    fn burn_for_energy_v1_rejects_forgery_malformed_payload_and_formula_overflow() {
        let registry = CryptoRegistry::new();
        let engine = Ed25519Engine;
        let chain_id = ChainId::new(1).unwrap();
        let owner = key(72);
        let attacker = key(73);
        let owner_address = owner.address(chain_id);

        let mut forged =
            Transaction::burn_for_energy_v1(chain_id, owner_address, NA_PER_NULS, 0, 1_700_000_205);
        forged.sign(&engine, &attacker).unwrap();
        assert!(forged
            .verify_authorization_with_registry(&registry)
            .is_err());

        let mut mismatched_amount =
            Transaction::burn_for_energy_v1(chain_id, owner_address, NA_PER_NULS, 0, 1_700_000_205);
        mismatched_amount.coin_data.from[0].amount += 1;
        assert!(mismatched_amount.validate_basic().is_err());

        let mut trailing =
            Transaction::burn_for_energy_v1(chain_id, owner_address, NA_PER_NULS, 0, 1_700_000_205);
        trailing.tx_data.push(0);
        assert_eq!(
            trailing.validate_basic().unwrap_err(),
            TransactionError::TrailingBytes
        );

        let below_minimum = Transaction::burn_for_energy_v1(
            chain_id,
            owner_address,
            NA_PER_NULS - 1,
            0,
            1_700_000_205,
        );
        assert!(below_minimum.validate_basic().is_err());
        assert!(burn_energy_v1(u128::MAX).is_err());
    }

    #[test]
    fn all_ai_service_types_are_registered_and_model_payload_round_trips() {
        let chain_id = ChainId::new(1).unwrap();
        let owner = key(74);
        let owner_address = owner.address(chain_id);
        for raw_type in tx_type::REGISTER_MODEL..=tx_type::SERVICE_EPOCH_TRANSITION {
            assert!(TxType::try_from(raw_type).unwrap().is_ai_service());
        }
        let model_name = "test-model".to_owned();
        let model_size = "7b".to_owned();
        let mut register = Transaction::ai_service_v1(
            chain_id,
            AiServiceTxDataV1::RegisterModel {
                provider: owner_address,
                model_id: [1; 32],
                model_name,
                model_family: "chat".to_owned(),
                model_size,
                capabilities: vec![2],
                engine: "vllm".to_owned(),
                backend_mode: AI_BACKEND_MODE_SELF_HOSTED,
                endpoint: "http://127.0.0.1:8000".to_owned(),
                avg_tokens_per_second: 100,
            },
            0,
            1_700_000_206,
        );
        register.sign(&Ed25519Engine, &owner).unwrap();
        assert_eq!(
            Transaction::from_bytes(&register.to_bytes()).unwrap(),
            register
        );
    }

    #[test]
    fn evm_contract_transactions_round_trip_and_validate() {
        let chain_id = ChainId::new(1).unwrap();
        let alice = key(41);
        let alice_address = alice.address(chain_id);
        let contract_address = Address::from_public_key(
            chain_id,
            AddressType::Contract,
            CryptoSuite::Ed25519,
            [99; NulsHash::LENGTH],
        );

        let bytecode = vec![0x60, 0x01, 0x60, 0x01, 0x55, 0x00];
        let mut create = Transaction::create_contract(
            chain_id,
            alice_address,
            VmType::Evm,
            bytecode.clone(),
            0,
            10,
        );
        create.sign(&Ed25519Engine, &alice).unwrap();
        create
            .verify_signature_with_registry(&CryptoRegistry::new())
            .unwrap();
        let create_payload = ContractCreateData::decode_from_transaction(&create).unwrap();
        assert_eq!(create_payload.vm_type, VmType::Evm);
        assert_eq!(create_payload.bytecode, bytecode);

        let mut call = Transaction::call_contract(
            chain_id,
            alice_address,
            VmType::Evm,
            contract_address,
            vec![0xde, 0xad, 0xbe, 0xef],
            1,
            11,
        );
        call.sign(&Ed25519Engine, &alice).unwrap();
        call.verify_signature_with_registry(&CryptoRegistry::new())
            .unwrap();
        let call_payload = ContractCallData::decode_from_transaction(&call).unwrap();
        assert_eq!(call_payload.contract_address, contract_address);
        assert_eq!(call_payload.input, vec![0xde, 0xad, 0xbe, 0xef]);

        let mut delete = Transaction::delete_contract(
            chain_id,
            alice_address,
            VmType::Evm,
            contract_address,
            2,
            12,
        );
        delete.sign(&Ed25519Engine, &alice).unwrap();
        delete
            .verify_signature_with_registry(&CryptoRegistry::new())
            .unwrap();
        let delete_payload = ContractDeleteData::decode_from_transaction(&delete).unwrap();
        assert_eq!(delete_payload.contract_address, contract_address);
    }

    #[test]
    fn registry_rejects_zero_and_duplicate_types() {
        let mut registry = InMemoryTxTypeRegistry::new();

        assert_eq!(
            registry
                .register(0, TxRoute::System(ModuleId::Transaction))
                .unwrap_err(),
            TransactionError::InvalidTxType(0)
        );

        registry
            .register(tx_type::TRANSFER, TxRoute::System(ModuleId::Transaction))
            .unwrap();
        assert_eq!(
            registry
                .register(tx_type::TRANSFER, TxRoute::System(ModuleId::Ledger))
                .unwrap_err(),
            TransactionError::DuplicateTxType(tx_type::TRANSFER)
        );
    }

    #[test]
    fn transaction_pool_orders_by_priority_then_receive_time() {
        let chain_id = ChainId::new(1).unwrap();
        let alice = key(1);
        let bob = key(2);
        let bob_address = bob.address(chain_id);
        let low = signed_transfer(&alice, bob_address, chain_id, NA_PER_NULS, 0, 1);
        let later_high = signed_transfer(&alice, bob_address, chain_id, NA_PER_NULS, 1, 2);
        let earlier_high = signed_transfer(&alice, bob_address, chain_id, NA_PER_NULS, 2, 3);

        let mut pool = TransactionPool::new(10).unwrap();
        pool.add_with_priority(low.clone(), 10, 0).unwrap();
        pool.add_with_priority(later_high.clone(), 100, 5).unwrap();
        pool.add_with_priority(earlier_high.clone(), 100, 4)
            .unwrap();

        let hashes = pool
            .get_packable(u64::MAX, 1, 1)
            .into_iter()
            .map(|tx| tx.hash())
            .collect::<Vec<_>>();

        assert_eq!(
            hashes,
            vec![earlier_high.hash(), later_high.hash(), low.hash()]
        );
    }

    #[test]
    fn transaction_pool_deduplicates_and_evicts_lowest_priority() {
        let chain_id = ChainId::new(1).unwrap();
        let alice = key(1);
        let bob = key(2);
        let bob_address = bob.address(chain_id);
        let low = signed_transfer(&alice, bob_address, chain_id, NA_PER_NULS, 0, 1);
        let high = signed_transfer(&alice, bob_address, chain_id, NA_PER_NULS, 1, 2);
        let mid = signed_transfer(&alice, bob_address, chain_id, NA_PER_NULS, 2, 3);

        let mut pool = TransactionPool::new(2).unwrap();
        pool.add_with_priority(low.clone(), 10, 0).unwrap();
        assert_eq!(
            pool.add_with_priority(low.clone(), 10, 0).unwrap_err(),
            TransactionError::DuplicateTransaction(low.hash())
        );
        pool.add_with_priority(high.clone(), 30, 1).unwrap();
        pool.add_with_priority(mid.clone(), 20, 2).unwrap();

        assert_eq!(pool.pending_count(), 2);
        assert!(!pool.contains(&low.hash()));
        assert!(pool.contains(&mid.hash()));
        assert!(pool.contains(&high.hash()));
        assert!(pool.status().memory_usage > 0);
    }

    #[test]
    fn transaction_pool_packable_respects_byte_budget_and_skips_oversized() {
        let chain_id = ChainId::new(1).unwrap();
        let alice = key(1);
        let bob = key(2);
        let bob_address = bob.address(chain_id);
        let large = signed_transfer_with(&alice, bob_address, chain_id, NA_PER_NULS, 0, 1, |tx| {
            tx.remark = vec![7; 512]
        });
        let small = signed_transfer(&alice, bob_address, chain_id, NA_PER_NULS, 1, 2);

        let mut pool = TransactionPool::new(10).unwrap();
        pool.add_with_priority(large.clone(), 100, 0).unwrap();
        pool.add_with_priority(small.clone(), 1, 1).unwrap();

        let packable = pool.get_packable(small.serialized_size() as u64, 1, 1);

        assert_eq!(packable, vec![small]);
        assert!(pool.contains(&large.hash()));
    }

    #[test]
    fn transaction_pool_rejects_sponsor_data_until_authorization_protocol_is_enabled() {
        let chain_id = ChainId::new(1).unwrap();
        let alice = key(1);
        let bob = key(2);
        let sponsor = key(3);
        let sponsor_address = sponsor.address(chain_id);
        let bob_address = bob.address(chain_id);
        let sponsor_data = |valid_until_height| SponsorData {
            sponsor_type: SponsorType::Contract,
            sponsor_address,
            max_fee: 10 * NA_PER_NULS,
            valid_until_height,
            sponsor_nonce: valid_until_height,
            paymaster_data: b"contract-paymaster".to_vec(),
            sponsor_signature: None,
        };
        let mut transaction = signed_transfer(&alice, bob_address, chain_id, NA_PER_NULS, 0, 1);
        transaction.sponsor_data = Some(sponsor_data(10));

        let mut pool = TransactionPool::with_paymaster_limit(10, 1).unwrap();
        assert_eq!(
            transaction.validate_basic(),
            Err(TransactionError::SponsorDataDisabled)
        );
        assert_eq!(
            pool.add_with_priority(transaction, 100, 0),
            Err(TransactionError::SponsorDataDisabled)
        );
        assert_eq!(pool.pending_count(), 0);
    }

    #[test]
    fn transaction_hash_binds_chain_id() {
        let alice = key(1);
        let bob = key(2);
        let chain_1 = ChainId::new(1).unwrap();
        let chain_2 = ChainId::new(2).unwrap();
        let tx_1 = Transaction::transfer(
            chain_1,
            alice.address(chain_1),
            bob.address(chain_1),
            NA_PER_NULS,
            0,
            1_700_000_000,
        );
        let tx_2 = Transaction::transfer(
            chain_2,
            alice.address(chain_2),
            bob.address(chain_2),
            NA_PER_NULS,
            0,
            1_700_000_000,
        );

        assert_ne!(tx_1.hash(), tx_2.hash());
    }

    #[test]
    fn signed_transfer_verifies_and_detects_mutation() {
        let engine = Ed25519Engine;
        let chain_id = ChainId::new(1).unwrap();
        let alice = key(1);
        let bob = key(2);
        let mut tx = Transaction::transfer(
            chain_id,
            alice.address(chain_id),
            bob.address(chain_id),
            NA_PER_NULS,
            0,
            1_700_000_000,
        );

        tx.sign(&engine, &alice).unwrap();
        tx.verify_signature(&engine).unwrap();

        tx.coin_data.to[0].amount += 1;
        assert!(tx.verify_signature(&engine).is_err());
    }

    #[test]
    fn transfer_fee_is_input_output_delta_and_is_signed() {
        let engine = Ed25519Engine;
        let chain_id = ChainId::new(1).unwrap();
        let alice = key(1);
        let bob = key(2);
        let mut tx = Transaction::transfer(
            chain_id,
            alice.address(chain_id),
            bob.address(chain_id),
            NA_PER_NULS,
            0,
            1_700_000_000,
        );
        tx.coin_data.from[0].amount = NA_PER_NULS + 123;

        tx.sign(&engine, &alice).unwrap();
        tx.verify_signature(&engine).unwrap();
        assert_eq!(tx.transfer_input_amount().unwrap(), NA_PER_NULS + 123);
        assert_eq!(tx.transfer_amount().unwrap(), NA_PER_NULS);
        assert_eq!(tx.fee().unwrap(), 123);

        tx.coin_data.from[0].amount += 1;
        assert!(tx.verify_signature(&engine).is_err());
    }

    #[test]
    fn signed_transaction_round_trips_through_protocol_bytes() {
        let registry = CryptoRegistry::new();
        let engine = Ed25519Engine;
        let chain_id = ChainId::new(1).unwrap();
        let alice = key(1);
        let bob = key(2);
        let mut tx = Transaction::transfer(
            chain_id,
            alice.address(chain_id),
            bob.address(chain_id),
            5 * NA_PER_NULS,
            9,
            1_700_000_001,
        );
        tx.remark = b"round-trip".to_vec();

        let hash = tx.sign(&engine, &alice).unwrap();
        let bytes = tx.to_bytes();
        let decoded = Transaction::from_bytes(&bytes).unwrap();

        assert_eq!(decoded, tx);
        assert_eq!(decoded.hash(), hash);
        decoded.verify_signature_with_registry(&registry).unwrap();
    }

    #[test]
    fn coinbase_round_trips_without_signature_and_stays_out_of_pool() {
        let chain_id = ChainId::new(1).unwrap();
        let reward_address = key(9).address(chain_id);
        let tx = Transaction::coinbase(chain_id, reward_address, 158_548_188_310, 7, 42);

        tx.validate_basic().unwrap();
        assert!(tx.is_coinbase());
        assert!(tx.is_system_generated());
        assert_eq!(tx.tx_type, TxType::CoinBase);
        assert!(tx.coin_data.from.is_empty());
        assert_eq!(tx.coin_data.to[0].address, reward_address);
        assert_eq!(tx.coin_data.to[0].amount, 158_548_188_310);
        assert_eq!(tx.coinbase_height().unwrap(), 7);
        assert_eq!(tx.coinbase_unlock_height().unwrap(), 7);
        assert!(tx.signatures.is_empty());

        let decoded = Transaction::from_bytes(&tx.to_bytes()).unwrap();
        assert_eq!(decoded, tx);
        assert_eq!(
            decoded.verify_signature_with_registry(&CryptoRegistry::new()),
            Err(TransactionError::MissingSignature)
        );

        let mut pool = TransactionPool::new(10).unwrap();
        assert_eq!(
            pool.add(tx).unwrap_err(),
            TransactionError::SystemTransactionNotPoolable(tx_type::COIN_BASE)
        );
    }

    #[test]
    fn coinbase_unlock_height_round_trips_in_tx_data() {
        let chain_id = ChainId::new(1).unwrap();
        let reward_address = key(9).address(chain_id);
        let tx = Transaction::coinbase_with_outputs_and_unlock_height(
            chain_id,
            vec![CoinTo {
                address: reward_address,
                amount: 158_548_188_310,
            }],
            7,
            1_007,
            42,
        );

        tx.validate_basic().unwrap();
        assert_eq!(tx.coinbase_height().unwrap(), 7);
        assert_eq!(tx.coinbase_unlock_height().unwrap(), 1_007);
        let decoded = Transaction::from_bytes(&tx.to_bytes()).unwrap();
        assert_eq!(decoded, tx);
    }

    #[test]
    fn aipow_consensus_transactions_are_signed_poolable_and_round_trip() {
        let chain_id = ChainId::new(1).unwrap();
        let miner = key(7);
        let miner_address = miner.address(chain_id);
        let engine = Ed25519Engine;
        let mut register = Transaction {
            chain_id,
            tx_type: TxType::RegisterAiMiner,
            nonce: 0,
            timestamp: 42,
            remark: Vec::new(),
            tx_data: b"register-payload".to_vec(),
            coin_data: CoinData {
                from: vec![CoinFrom {
                    address: miner_address,
                    amount: 5 * NA_PER_NULS,
                }],
                to: vec![CoinTo {
                    address: miner_address,
                    amount: 5 * NA_PER_NULS,
                }],
            },
            access_list: None,
            sponsor_data: None,
            signatures: Vec::new(),
        };
        let mut proof = Transaction {
            chain_id,
            tx_type: TxType::SubmitComputeProof,
            nonce: 1,
            timestamp: 43,
            remark: Vec::new(),
            tx_data: b"proof-payload".to_vec(),
            coin_data: CoinData {
                from: vec![CoinFrom {
                    address: miner_address,
                    amount: 0,
                }],
                to: Vec::new(),
            },
            access_list: None,
            sponsor_data: None,
            signatures: Vec::new(),
        };

        register.sign(&engine, &miner).unwrap();
        proof.sign(&engine, &miner).unwrap();

        assert!(register.is_aipow_consensus());
        assert!(!register.is_system_generated());
        assert_eq!(
            Transaction::from_bytes(&register.to_bytes()).unwrap(),
            register
        );
        proof
            .verify_signature_with_registry(&CryptoRegistry::new())
            .unwrap();

        let mut pool = TransactionPool::new(10).unwrap();
        pool.add(register).unwrap();
        pool.add(proof).unwrap();
        assert_eq!(pool.pending_count(), 2);
    }

    #[test]
    fn aipow_system_transactions_round_trip_and_stay_out_of_pool() {
        let chain_id = ChainId::new(1).unwrap();
        let miner_address = key(7).address(chain_id);
        let governance_address = key(8).address(chain_id);
        let epoch = Transaction {
            chain_id,
            tx_type: TxType::EpochTransition,
            nonce: 86_400,
            timestamp: 42,
            remark: Vec::new(),
            tx_data: b"epoch-payload".to_vec(),
            coin_data: CoinData {
                from: Vec::new(),
                to: Vec::new(),
            },
            access_list: None,
            sponsor_data: None,
            signatures: Vec::new(),
        };
        let slash = Transaction {
            chain_id,
            tx_type: TxType::SlashMiner,
            nonce: 11,
            timestamp: 43,
            remark: Vec::new(),
            tx_data: b"slash-payload".to_vec(),
            coin_data: CoinData {
                from: vec![CoinFrom {
                    address: miner_address,
                    amount: 100,
                }],
                to: vec![CoinTo {
                    address: governance_address,
                    amount: 40,
                }],
            },
            access_list: None,
            sponsor_data: None,
            signatures: Vec::new(),
        };

        for transaction in [epoch, slash] {
            transaction.validate_basic().unwrap();
            assert!(transaction.is_aipow_consensus());
            assert!(transaction.is_system_generated());
            assert_eq!(transaction.fee().unwrap(), 0);
            assert_eq!(
                Transaction::from_bytes(&transaction.to_bytes()).unwrap(),
                transaction
            );

            let mut pool = TransactionPool::new(10).unwrap();
            assert_eq!(
                pool.add(transaction.clone()).unwrap_err(),
                TransactionError::SystemTransactionNotPoolable(transaction.tx_type as u16)
            );
        }
    }

    #[test]
    fn privacy_transactions_round_trip_verify_authorization_and_compute_public_fee() {
        let registry = CryptoRegistry::new();
        let engine = Ed25519Engine;
        let chain_id = ChainId::new(1).unwrap();
        let alice = key(1);
        let alice_address = alice.address(chain_id);

        let mut shield = Transaction::shield_transfer(
            chain_id,
            alice_address,
            3 * NA_PER_NULS,
            123,
            shielded_output(1),
            0,
            42,
        )
        .unwrap();
        shield.sign(&engine, &alice).unwrap();
        assert_eq!(shield.tx_type, TxType::ShieldTransfer);
        assert!(shield.is_privacy_transaction());
        assert_eq!(shield.fee().unwrap(), 123);
        shield
            .verify_authorization_with_registry(&registry)
            .unwrap();
        assert_eq!(Transaction::from_bytes(&shield.to_bytes()).unwrap(), shield);

        let shielded = Transaction::shielded_transfer(
            chain_id,
            vec![shielded_input(2)],
            vec![shielded_output(3)],
            456,
            0,
            43,
        );
        assert_eq!(shielded.fee().unwrap(), 456);
        assert_eq!(
            shielded.verify_signature_with_registry(&registry),
            Err(TransactionError::MissingSignature)
        );
        shielded
            .verify_authorization_with_registry(&registry)
            .unwrap();

        let unshield = Transaction::unshield_transfer(
            chain_id,
            vec![shielded_input(4)],
            vec![shielded_output(5)],
            vec![CoinTo {
                address: alice_address,
                amount: NA_PER_NULS,
            }],
            789,
            0,
            44,
        )
        .unwrap();
        assert_eq!(unshield.fee().unwrap(), 789);
        unshield
            .verify_authorization_with_registry(&registry)
            .unwrap();
        assert_eq!(
            Transaction::from_bytes(&unshield.to_bytes()).unwrap(),
            unshield
        );
    }

    #[test]
    fn privacy_binding_proof_detects_public_input_mutation() {
        let registry = CryptoRegistry::new();
        let chain_id = ChainId::new(1).unwrap();
        let mut tx = Transaction::shielded_transfer(
            chain_id,
            vec![shielded_input(9)],
            vec![shielded_output(10)],
            11,
            0,
            99,
        );

        tx.verify_authorization_with_registry(&registry).unwrap();
        tx.timestamp += 1;

        assert!(matches!(
            tx.verify_authorization_with_registry(&registry),
            Err(TransactionError::InvalidPrivacy(_))
        ));
    }

    #[test]
    fn privacy_groth16_proof_verifies_real_backend_and_binds_public_inputs() {
        let registry = CryptoRegistry::new();
        let chain_id = ChainId::new(1).unwrap();
        let tx = attach_groth16_privacy_proof(Transaction::shielded_transfer(
            chain_id,
            vec![shielded_input(21)],
            vec![shielded_output(22)],
            11,
            0,
            100,
        ));
        let data = tx.privacy_transfer_data().unwrap();
        assert_eq!(data.proof.verifier_id, PRIVACY_PROOF_GROTH16_BLS12_381_V1);
        assert!(data.proof.verifying_key.as_ref().unwrap().len() > 32);
        assert!(data.proof.proof.len() > 32);
        tx.verify_authorization_with_registry(&registry).unwrap();
        assert_eq!(Transaction::from_bytes(&tx.to_bytes()).unwrap(), tx);

        let mut timestamp_tampered = tx.clone();
        timestamp_tampered.timestamp += 1;
        assert!(matches!(
            timestamp_tampered.verify_authorization_with_registry(&registry),
            Err(TransactionError::InvalidPrivacy(_))
        ));

        let mut proof_tampered = tx.clone();
        let mut data = proof_tampered.privacy_transfer_data().unwrap();
        data.proof.proof[0] ^= 0x01;
        proof_tampered.tx_data.clear();
        data.encode(&mut proof_tampered.tx_data);
        assert!(matches!(
            proof_tampered.verify_authorization_with_registry(&registry),
            Err(TransactionError::InvalidPrivacy(_))
        ));

        let mut proof_with_trailing_bytes = tx.clone();
        let mut data = proof_with_trailing_bytes.privacy_transfer_data().unwrap();
        data.proof.proof.push(0);
        proof_with_trailing_bytes.tx_data.clear();
        data.encode(&mut proof_with_trailing_bytes.tx_data);
        assert!(matches!(
            proof_with_trailing_bytes.verify_authorization_with_registry(&registry),
            Err(TransactionError::InvalidPrivacy(message)) if message.contains("trailing bytes")
        ));

        let mut verifying_key_with_trailing_bytes = tx.clone();
        let mut data = verifying_key_with_trailing_bytes
            .privacy_transfer_data()
            .unwrap();
        data.proof.verifying_key.as_mut().unwrap().push(0);
        verifying_key_with_trailing_bytes.tx_data.clear();
        data.encode(&mut verifying_key_with_trailing_bytes.tx_data);
        assert!(matches!(
            verifying_key_with_trailing_bytes.verify_authorization_with_registry(&registry),
            Err(TransactionError::InvalidPrivacy(message)) if message.contains("trailing bytes")
        ));
    }

    #[test]
    fn formal_privacy_public_inputs_bind_transaction_context_and_recipient() {
        let chain_id = ChainId::new(1).unwrap();
        let recipient = patterned_address(chain_id, 51);
        let mut nullifier_bytes = [0u8; NulsHash::LENGTH];
        nullifier_bytes[0] = 50;
        let mut anchor_bytes = [0u8; NulsHash::LENGTH];
        anchor_bytes[0] = 51;
        let mut transaction = Transaction::unshield_transfer(
            chain_id,
            vec![ShieldedInput {
                nullifier: NulsHash::from_bytes(nullifier_bytes),
                anchor: NulsHash::from_bytes(anchor_bytes),
            }],
            Vec::new(),
            vec![CoinTo {
                address: recipient,
                amount: 90,
            }],
            10,
            0,
            51,
        )
        .unwrap();
        let data = transaction.privacy_transfer_data().unwrap();
        let original =
            privacy_spend_output_v1_public_inputs_for_transaction(&transaction, &data).unwrap();

        transaction.coin_data.to[0].address = patterned_address(chain_id, 52);
        let tampered =
            privacy_spend_output_v1_public_inputs_for_transaction(&transaction, &data).unwrap();
        assert_ne!(original[0], tampered[0]);
    }

    #[test]
    fn viewing_key_note_envelope_matches_only_own_viewing_key() {
        let viewing_key = b"alice-viewing-key";
        let other_viewing_key = b"bob-viewing-key";
        let ciphertext = b"encrypted note payload";
        let encoded = encode_viewing_key_note(viewing_key, ciphertext);
        let decoded = decode_viewing_key_note(&encoded).unwrap();

        assert_eq!(decoded.ciphertext, ciphertext);
        assert!(decoded.matches_viewing_key(viewing_key));
        assert!(!decoded.matches_viewing_key(other_viewing_key));
        assert!(decode_viewing_key_note(b"raw note bytes").is_none());
    }

    #[test]
    fn production_privacy_policy_rejects_binding_and_pins_groth16_key() {
        let registry = CryptoRegistry::new();
        let chain_id = ChainId::new(1).unwrap();
        let binding = Transaction::shielded_transfer(
            chain_id,
            vec![shielded_input(31)],
            vec![shielded_output(32)],
            1,
            0,
            101,
        );
        assert!(matches!(
            binding.verify_authorization_with_registry_and_privacy_policy(
                &registry,
                &PrivacyProofPolicy::production(),
            ),
            Err(TransactionError::InvalidPrivacy(message))
                if message.contains("not allowed by the active privacy policy")
        ));

        let groth16 = attach_groth16_privacy_proof(Transaction::shielded_transfer(
            chain_id,
            vec![shielded_input(33)],
            vec![shielded_output(34)],
            1,
            0,
            102,
        ));
        let data = groth16.privacy_transfer_data().unwrap();
        let verifying_key = data.proof.verifying_key.as_ref().unwrap();
        let policy = PrivacyProofPolicy::production_with_groth16_verifying_key_hash(
            NulsHash::digest(verifying_key),
        );
        groth16
            .verify_authorization_with_registry_and_privacy_policy(&registry, &policy)
            .unwrap();

        let mut tampered_policy_key_bytes = NulsHash::digest(verifying_key).into_bytes();
        tampered_policy_key_bytes[0] ^= 1;
        let tampered_policy_key = NulsHash::from_bytes(tampered_policy_key_bytes);
        assert!(groth16
            .verify_privacy_proof_with_policy(
                &PrivacyProofPolicy::production_with_groth16_verifying_key_hash(
                    tampered_policy_key,
                ),
            )
            .is_err());
    }

    #[test]
    fn viewing_key_note_v2_round_trips_with_kem_and_aead() {
        let registry = CryptoRegistry::new();
        let (public_key, secret_key) = registry.kem_keygen(CryptoSuite::PqHigh).unwrap();
        let plaintext = b"amount=123;asset=1;recipient=alice";
        let aad = b"chain=1;commitment=example";

        let envelope =
            ViewingKeyNoteEnvelopeV2::seal_for_viewing_key(&registry, &public_key, plaintext, aad)
                .unwrap();
        let encoded = envelope.to_bytes();
        assert!(encoded.starts_with(VIEWING_KEY_NOTE_V2_MAGIC));
        let decoded = ViewingKeyNoteEnvelopeV2::decode(&encoded).unwrap();
        assert_eq!(
            decoded
                .open_with_viewing_key(&registry, &public_key.bytes, &secret_key, aad)
                .unwrap(),
            plaintext
        );
        assert!(decoded
            .open_with_viewing_key(&registry, &public_key.bytes, &secret_key, b"wrong-aad")
            .is_err());

        let (_, wrong_secret_key) = registry.kem_keygen(CryptoSuite::PqHigh).unwrap();
        assert!(decoded
            .open_with_viewing_key(&registry, &public_key.bytes, &wrong_secret_key, aad,)
            .is_err());
    }

    #[test]
    fn viewing_key_note_v3_is_randomized_and_preserves_v2_read_compatibility() {
        let registry = CryptoRegistry::new();
        let (public, secret) = registry.kem_keygen(CryptoSuite::PqHigh).unwrap();
        let (_, wrong) = registry.kem_keygen(CryptoSuite::PqHigh).unwrap();
        let note = PrivacyNoteV2 {
            amount: 42,
            asset_chain_id: 1,
            asset_id: 1,
            recipient_viewing_key: public.bytes.clone(),
            spending_key_commitment: privacy_circuit_spending_key_commitment(&[1; 32]),
            randomness: [2; 32],
        };
        let first = note.encrypt(&registry, &public, b"test-aad").unwrap();
        let second = note.encrypt(&registry, &public, b"test-aad").unwrap();
        assert!(first.starts_with(b"NVK3"));
        assert_ne!(first, second);
        assert!(ViewingKeyNoteEnvelopeV2::decode(&first).is_err());
        let stable_tag = viewing_key_hash(&public.bytes);
        assert!(!first
            .windows(NulsHash::LENGTH)
            .any(|bytes| bytes == stable_tag.as_bytes()));
        assert_eq!(
            PrivacyNoteV2::decrypt(&registry, &public.bytes, &secret, &first, b"test-aad").unwrap(),
            note
        );
        assert!(
            PrivacyNoteV2::decrypt(&registry, &public.bytes, &wrong, &first, b"test-aad").is_err()
        );
        assert!(
            PrivacyNoteV2::decrypt(&registry, &public.bytes, &secret, &first, b"other-aad")
                .is_err()
        );
        let legacy = ViewingKeyNoteEnvelopeV2::seal_for_viewing_key(
            &registry,
            &public,
            &note.to_bytes(),
            b"test-aad",
        )
        .unwrap()
        .to_bytes();
        assert_eq!(
            PrivacyNoteV2::decrypt(&registry, &public.bytes, &secret, &legacy, b"test-aad")
                .unwrap(),
            note
        );
        let mut altered = first;
        *altered.last_mut().unwrap() ^= 1;
        assert!(
            PrivacyNoteV2::decrypt(&registry, &public.bytes, &secret, &altered, b"test-aad")
                .is_err()
        );
    }

    #[test]
    fn privacy_note_v2_binds_amount_and_decrypts_through_shielded_output() {
        let registry = CryptoRegistry::new();
        let (public_key, secret_key) = registry.kem_keygen(CryptoSuite::PqHigh).unwrap();
        let note = PrivacyNoteV2 {
            amount: 123,
            asset_chain_id: 1,
            asset_id: 1,
            recipient_viewing_key: public_key.bytes.clone(),
            spending_key_commitment: privacy_circuit_spending_key_commitment(
                b"01234567890123456789012345678901",
            ),
            randomness: [9u8; 32],
        };
        let aad = b"chain=1;tx=privacy-note";
        let output = ShieldedOutput::from_note(&registry, &public_key, &note, aad).unwrap();
        assert_eq!(output.commitment, note.commitment());
        let decoded = PrivacyNoteV2::decrypt(
            &registry,
            &public_key.bytes,
            &secret_key,
            &output.encrypted_note,
            aad,
        )
        .unwrap();
        assert_eq!(decoded, note);

        let mut changed_amount = note.clone();
        changed_amount.amount += 1;
        assert_ne!(changed_amount.commitment(), note.commitment());
        assert!(PrivacyNoteV2::decrypt(
            &registry,
            &public_key.bytes,
            &secret_key,
            &output.encrypted_note,
            b"wrong-aad",
        )
        .is_err());
        assert!(note.nullifier(b"spending-key").is_ok());
        assert!(note.nullifier(b"").is_err());
    }

    #[test]
    fn privacy_value_balance_witness_checks_each_transfer_direction() {
        let chain_id = ChainId::new(1).unwrap();
        let shield = Transaction::shield_transfer(
            chain_id,
            patterned_address(chain_id, 41),
            10,
            3,
            shielded_output(41),
            0,
            1,
        )
        .unwrap();
        shield
            .privacy_transfer_data()
            .unwrap()
            .validate_value_balance_witness(
                TxType::ShieldTransfer,
                &PrivacyValueBalanceWitness {
                    input_amounts: Vec::new(),
                    output_amounts: vec![10],
                    transparent_input: 10,
                    transparent_output: 0,
                    fee: 3,
                },
            )
            .unwrap();

        let shielded = Transaction::shielded_transfer(
            chain_id,
            vec![shielded_input(42)],
            vec![shielded_output(43)],
            5,
            0,
            2,
        );
        shielded
            .privacy_transfer_data()
            .unwrap()
            .validate_value_balance_witness(
                TxType::ShieldedTransfer,
                &PrivacyValueBalanceWitness {
                    input_amounts: vec![100],
                    output_amounts: vec![95],
                    transparent_input: 0,
                    transparent_output: 0,
                    fee: 5,
                },
            )
            .unwrap();

        let unshield = Transaction::unshield_transfer(
            chain_id,
            vec![shielded_input(44)],
            Vec::new(),
            vec![CoinTo {
                address: patterned_address(chain_id, 46),
                amount: 90,
            }],
            10,
            0,
            3,
        )
        .unwrap();
        unshield
            .privacy_transfer_data()
            .unwrap()
            .validate_value_balance_witness(
                TxType::UnshieldTransfer,
                &PrivacyValueBalanceWitness {
                    input_amounts: vec![100],
                    output_amounts: Vec::new(),
                    transparent_input: 0,
                    transparent_output: 90,
                    fee: 10,
                },
            )
            .unwrap();

        let invalid = PrivacyValueBalanceWitness {
            input_amounts: vec![100],
            output_amounts: vec![96],
            transparent_input: 0,
            transparent_output: 0,
            fee: 5,
        };
        assert!(invalid
            .validate_for_transaction(TxType::ShieldedTransfer)
            .is_err());
    }

    #[test]
    fn transaction_pool_accepts_authorization_only_shielded_transfer() {
        let chain_id = ChainId::new(1).unwrap();
        let tx = Transaction::shielded_transfer(
            chain_id,
            vec![shielded_input(12)],
            vec![shielded_output(13)],
            1,
            0,
            100,
        );

        let mut pool = TransactionPool::new(10).unwrap();
        pool.add(tx.clone()).unwrap();

        assert!(pool.contains(&tx.hash()));
        assert_eq!(pool.pending_count(), 1);
    }

    #[test]
    fn pq_standard_signed_transaction_round_trips_and_verifies_with_registry() {
        let registry = CryptoRegistry::new();
        let engine = PqStandardEngine;
        let chain_id = ChainId::new(1).unwrap();
        let alice = engine.generate_keypair();
        let bob = engine.generate_keypair();
        let mut tx = Transaction::transfer(
            chain_id,
            alice.address(chain_id),
            bob.address(chain_id),
            NA_PER_NULS,
            0,
            1_700_000_002,
        );

        let hash = tx.sign(&engine, &alice).unwrap();
        let decoded = Transaction::from_bytes(&tx.to_bytes()).unwrap();

        assert_eq!(decoded, tx);
        assert_eq!(decoded.hash(), hash);
        assert_eq!(decoded.signatures[0].suite, CryptoSuite::PqStandard);
        decoded.verify_signature_with_registry(&registry).unwrap();
    }

    #[test]
    fn unsigned_transaction_bytes_exclude_signatures() {
        let engine = Ed25519Engine;
        let chain_id = ChainId::new(1).unwrap();
        let alice = key(1);
        let bob = key(2);
        let mut tx = Transaction::transfer(
            chain_id,
            alice.address(chain_id),
            bob.address(chain_id),
            NA_PER_NULS,
            0,
            1,
        );
        let unsigned_before = tx.to_unsigned_bytes();
        tx.sign(&engine, &alice).unwrap();

        assert_eq!(tx.to_unsigned_bytes(), unsigned_before);
        assert_ne!(tx.to_bytes(), unsigned_before);
        assert!(Transaction::from_unsigned_bytes(&unsigned_before)
            .unwrap()
            .signatures
            .is_empty());
    }

    #[test]
    fn sponsor_signature_round_trips_but_does_not_change_hash() {
        let engine = Ed25519Engine;
        let chain_id = ChainId::new(1).unwrap();
        let alice = key(1);
        let bob = key(2);
        let sponsor = key(3);
        let mut tx = Transaction::transfer(
            chain_id,
            alice.address(chain_id),
            bob.address(chain_id),
            NA_PER_NULS,
            0,
            1,
        );
        tx.sponsor_data = Some(SponsorData {
            sponsor_type: SponsorType::Account,
            sponsor_address: sponsor.address(chain_id),
            max_fee: 10,
            valid_until_height: 100,
            sponsor_nonce: 7,
            paymaster_data: b"policy".to_vec(),
            sponsor_signature: None,
        });

        let hash_before = tx.hash();
        let sponsor_payload = tx.sponsor_data.as_ref().unwrap().signing_payload();
        tx.sponsor_data.as_mut().unwrap().sponsor_signature =
            Some(engine.sign(&sponsor, &sponsor_payload).unwrap());
        let hash_after = tx.hash();

        assert_eq!(hash_before, hash_after);
        let decoded = Transaction::from_bytes(&tx.to_bytes()).unwrap();
        assert_eq!(decoded, tx);
    }

    #[test]
    fn signature_uses_domain_separated_transaction_hash_preimage() {
        let engine = Ed25519Engine;
        let chain_id = ChainId::new(1).unwrap();
        let alice = key(1);
        let bob = key(2);
        let mut tx = Transaction::transfer(
            chain_id,
            alice.address(chain_id),
            bob.address(chain_id),
            NA_PER_NULS,
            0,
            1,
        );

        tx.sign(&engine, &alice).unwrap();
        let signature = tx.signatures.first().unwrap();

        assert!(engine.verify(tx.hash().as_bytes(), signature).is_err());
        engine
            .verify(&tx.signing_preimage(), signature)
            .expect("domain-separated signature should verify");
    }

    #[test]
    fn transfer_rejects_addresses_from_another_chain() {
        let chain_1 = ChainId::new(1).unwrap();
        let chain_2 = ChainId::new(2).unwrap();
        let alice = key(1);
        let bob = key(2);
        let tx = Transaction::transfer(
            chain_1,
            alice.address(chain_2),
            bob.address(chain_1),
            NA_PER_NULS,
            0,
            1,
        );

        assert_eq!(
            tx.validate_basic().unwrap_err(),
            TransactionError::AddressChainMismatch {
                transaction_chain_id: 1,
                address_chain_id: 2,
            }
        );
    }

    #[test]
    fn access_list_and_sponsor_payloads_round_trip_unsigned_bytes() {
        let chain_id = ChainId::new(7).unwrap();
        let alice = patterned_address(chain_id, 0);
        let bob = patterned_address(chain_id, 32);
        let sponsor = patterned_address(chain_id, 64);
        let mut tx = Transaction::transfer(chain_id, alice, bob, 100, 3, 4);
        tx.tx_data = vec![0xaa, 0xbb];
        tx.access_list = Some(AccessList {
            reads: vec![StateKey {
                address: alice,
                slot: b"balance".to_vec(),
            }],
            writes: vec![StateKey {
                address: bob,
                slot: b"balance".to_vec(),
            }],
        });
        tx.sponsor_data = Some(SponsorData {
            sponsor_type: SponsorType::Account,
            sponsor_address: sponsor,
            max_fee: 9,
            valid_until_height: 10,
            sponsor_nonce: 11,
            paymaster_data: b"pm".to_vec(),
            sponsor_signature: None,
        });

        let decoded = Transaction::from_unsigned_bytes(&tx.to_unsigned_bytes()).unwrap();
        assert_eq!(decoded, tx);
    }

    #[test]
    fn transaction_hash_golden_vector_is_stable() {
        let chain_id = ChainId::new(0x1234).unwrap();
        let alice = patterned_address(chain_id, 0);
        let bob = patterned_address(chain_id, 32);
        let sponsor = patterned_address(chain_id, 64);
        let mut tx = Transaction::transfer(
            chain_id,
            alice,
            bob,
            0x0102_0304_0506_0708,
            0x1122_3344_5566_7788,
            0x8877_6655_4433_2211,
        );
        tx.remark = b"golden".to_vec();
        tx.tx_data = vec![0xaa, 0xbb, 0xcc];
        tx.access_list = Some(AccessList {
            reads: vec![StateKey {
                address: alice,
                slot: b"r".to_vec(),
            }],
            writes: vec![StateKey {
                address: bob,
                slot: b"w".to_vec(),
            }],
        });
        tx.sponsor_data = Some(SponsorData {
            sponsor_type: SponsorType::Account,
            sponsor_address: sponsor,
            max_fee: 0x0a0b_0c0d_0e0f_1011,
            valid_until_height: 0x2233_4455_6677_8899,
            sponsor_nonce: 0x99aa_bbcc_ddee_ff00,
            paymaster_data: b"pm".to_vec(),
            sponsor_signature: None,
        });

        assert_eq!(
            to_hex(&tx.to_unsigned_bytes()),
            "020034121122334455667788887766554433221106676f6c64656e03aabbccd20134120106000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3fec3aa0d400000000000000000000000000000000000000000000000001020304050607080134120106202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f906715a5000000000000000000000000000000000000000000000000010203040506070801960134120106000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3fec3aa0d401720134120106202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f906715a501777c0034120106404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f362a47c20000000000000000000000000000000000000000000000000a0b0c0d0e0f1011998877665544332200ffeeddccbbaa9902706d"
        );
        assert_eq!(
            to_hex(tx.hash().as_bytes()),
            "297253863b2f37e782c3839a6ceef04f0d722c4f1a2184d59d8cf0fd405ea656aebdfb27c90cdc15e6f11407032d7907e590d8f0678adf1db5daaa0a7ed75964"
        );
        assert_eq!(
            to_hex(&tx.signing_preimage()),
            "4e554c532d54582d5349474e2d56332d534841332d353132297253863b2f37e782c3839a6ceef04f0d722c4f1a2184d59d8cf0fd405ea656aebdfb27c90cdc15e6f11407032d7907e590d8f0678adf1db5daaa0a7ed75964"
        );
    }

    #[test]
    fn evm_fee_caps_and_base_fee_follow_eip1559_bounds() {
        let fee_caps = ContractGasFeeCaps {
            gas_limit: 500_000,
            max_fee_per_gas: 140,
            max_priority_fee_per_gas: 50,
        };
        assert_eq!(fee_caps.effective_gas_price(100).unwrap(), 140);
        assert_eq!(
            ContractGasFeeCaps {
                max_fee_per_gas: 250,
                ..fee_caps
            }
            .effective_gas_price(100)
            .unwrap(),
            150
        );
        assert!(ContractGasFeeCaps {
            max_fee_per_gas: 99,
            ..fee_caps
        }
        .effective_gas_price(100)
        .is_err());

        assert_eq!(
            next_evm_base_fee_per_gas(EVM_INITIAL_BASE_FEE_PER_GAS_NA, 0),
            EVM_INITIAL_BASE_FEE_PER_GAS_NA
        );
        assert_eq!(
            next_evm_base_fee_per_gas(EVM_INITIAL_BASE_FEE_PER_GAS_NA, EVM_BLOCK_GAS_LIMIT),
            112
        );
        assert_eq!(
            next_evm_base_fee_per_gas_with_policy(EVM_INITIAL_BASE_FEE_PER_GAS_NA, 0, 250, 8),
            250
        );
        assert_eq!(next_evm_base_fee_per_gas_with_policy(500, 0, 250, 4), 375);
    }
    #[test]
    fn delegation_reclaim_215_has_v3_codec_owner_signature_and_route() {
        let registry = InMemoryTxTypeRegistry::with_canonical_types().unwrap();
        assert_eq!(
            registry.route(tx_type::RECLAIM_ENERGY_DELEGATION),
            Some(TxRoute::Service(ModuleId::AiService))
        );
        assert_eq!(registry.route(tx_type::INFERENCE_SERVICE_PENALTY), None);
        assert_eq!(registry.route(tx_type::SERVICE_RESTORATION), None);
        let chain = ChainId::new(1).unwrap();
        let signer = KeyPair::from_pq_high_seed([93; 32]);
        let payload = AiServiceTxDataV1::ReclaimEnergyDelegation {
            delegator: signer.address(chain),
            delegation_hash: NulsHash::digest(b"delegation"),
        };
        let mut tx = Transaction::ai_service_v1(chain, payload.clone(), 0, 1);
        assert_eq!(tx.tx_data[0], 3);
        assert_eq!(tx.fee().unwrap(), 0);
        assert!(!tx.is_system_generated());
        assert!(tx
            .verify_authorization_with_registry(&CryptoRegistry::new())
            .is_err());
        tx.sign(&nuls_crypto::PqHighEngine, &signer).unwrap();
        tx.verify_authorization_with_registry(&CryptoRegistry::new())
            .unwrap();
        assert_eq!(
            AiServiceTxDataV1::decode_from_transaction(
                &Transaction::from_bytes(&tx.to_bytes()).unwrap()
            )
            .unwrap(),
            payload
        );
        tx.tx_data[0] = 2;
        assert!(tx.validate_basic().is_err());
    }
}
