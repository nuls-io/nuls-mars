//! AI service module core.
//!
//! This crate keeps AI service state outside consensus: model registration,
//! energy accounting and operational provider discovery. AI service state is
//! deliberately excluded from consensus, mining eligibility, and NULS rewards.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use nuls_core::protocol::tx_type;
use nuls_core::{Address, NulsHash};
use nuls_module::{Module, ModuleContext, ModuleId};
use sha3::{Digest, Sha3_256};
use thiserror::Error;

mod billing;
pub mod durable_store;
pub use billing::{InferenceBillingRequest, InferenceBillingSnapshot};
pub mod inference;
pub mod provider;
pub mod rental;

pub use durable_store::{
    constant_time_eq, hmac_sha3_256, DurableAiServiceStore, DEFAULT_AI_SERVICE_COLUMN_FAMILY,
};
pub use inference::{
    AiInferenceError, BackendRoutingPolicy, DirectEnergyController, ExternalRelayPolicy,
    InferenceEnergyController, InferenceGatewayConfig, InferenceService, InferenceServiceSnapshot,
};
pub use provider::{
    operation_args_digest, AiServiceFailureRecord, AiServiceHealthSnapshot,
    DurableAiServiceProvider, MutationAuthenticator, AI_SERVICE_AUTH_DOMAIN,
};
pub use rental::{
    decode_rental, decode_rental_order, encode_rental, encode_rental_order, EnergyRental,
    RentalConfig, RentalMarket, RentalOrder, RentalOrderStatus, RentalStatus,
};

pub type Result<T> = std::result::Result<T, AiServiceError>;

pub const EPOCH_HEIGHT: u64 = 86_400;
pub const DEFAULT_EPOCH_DURATION_SECS: u64 = 24 * 60 * 60;
pub use nuls_core::NA_PER_NULS;
pub const BURN_BONUS_TIERS: [(u64, u64); 4] = [
    (100, 1_100),
    (1_000, 1_200),
    (10_000, 1_300),
    (u64::MAX, 1_400),
];
pub const BURN_EVENT_MULTIPLIER_DEFAULT: u8 = 1;
pub const BURN_ENERGY_DECAY_RATE: u8 = nuls_transaction::ENERGY_BURN_DECAY_PERCENT as u8;
pub const MAX_BURN_ENERGY_RATIO_PER_EPOCH: u8 = 20;
pub const DELEGATION_PROTOCOL_FEE_RATIO_PER_MILLE: u16 =
    nuls_transaction::ENERGY_DELEGATION_FEE_PER_MILLE as u16;
pub const MAX_DELEGATIONS_PER_ADDRESS: u8 = nuls_transaction::ENERGY_DELEGATION_LIMIT as u8;
pub const MAX_DELEGATION_RATIO: u8 = 50;
pub const MAX_DELEGATION_CHAIN_DEPTH: u8 = nuls_transaction::ENERGY_DELEGATION_DEPTH;
pub const MAX_MODELS_GLOBAL: usize = 4_096;
pub const MAX_MODELS_PER_PROVIDER: usize = 64;
pub const MAX_MODEL_NAME_BYTES: usize = 128;
pub const MAX_MODEL_FAMILY_BYTES: usize = 128;
pub const MAX_MODEL_SIZE_BYTES: usize = 64;
pub const MAX_MODEL_ENDPOINT_BYTES: usize = 2_048;
pub const MAX_ENGINE_NAME_BYTES: usize = 64;
pub const MAX_MODEL_CAPABILITIES: usize = 16;
const MODEL_ID_DOMAIN: &[u8] = b"NULS-MARS:AI-MODEL-ID:v1";

pub fn epoch_from_height(height: u64) -> u64 {
    height / EPOCH_HEIGHT
}

/// Production-readiness classification for an AI service provider.
///
/// Implementations must not report [`Self::Approved`] until their mutable
/// state is durable across restarts, mutation callers are authenticated, and
/// every attacker-controlled collection has an enforced resource bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AiServiceAvailability {
    Unavailable,
    Experimental,
    Approved,
}

impl AiServiceAvailability {
    pub fn validate_for_production(self) -> Result<()> {
        if self == Self::Approved {
            Ok(())
        } else {
            Err(AiServiceError::ProductionUnavailable { availability: self })
        }
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AiServiceError {
    #[error("unknown AI service transaction type: {0}")]
    UnknownTxType(u16),
    #[error("model id does not match provider/model name/model size")]
    InvalidModelId,
    #[error("model is already registered")]
    ModelAlreadyRegistered,
    #[error("model was not found")]
    ModelNotFound,
    #[error("provider has already registered this model name and size")]
    DuplicateProviderModel,
    #[error("energy account was not found")]
    EnergyAccountNotFound,
    #[error("stake amount {0} is below the minimum")]
    StakeBelowMinimum(u128),
    #[error("stake balance is insufficient")]
    InsufficientStake,
    #[error("energy amount must be greater than zero")]
    InvalidEnergyAmount,
    #[error("service energy reward has already been credited: {0:?}")]
    DuplicateServiceEnergyReward(NulsHash),
    #[error("available energy is insufficient: required {required}, available {available}")]
    InsufficientEnergy { required: u64, available: u64 },
    #[error("delegatable energy is insufficient")]
    InsufficientDelegatableEnergy,
    #[error("delegation cycle or excessive delegation chain detected")]
    DelegationCycleDetected,
    #[error("delegation limit exceeded: max {max}")]
    DelegationLimitExceeded { max: u8 },
    #[error("delegation ratio exceeded: max {max_ratio}%")]
    DelegationRatioExceeded { max_ratio: u8 },
    #[error("arithmetic overflow while {operation}")]
    ArithmeticOverflow { operation: &'static str },
    #[error("invalid model metadata: {0}")]
    InvalidModelMetadata(&'static str),
    #[error("resource limit exceeded for {resource}: {limit}")]
    ResourceLimitExceeded {
        resource: &'static str,
        limit: usize,
    },
    #[error("energy balance exceeds the per-address limit of {limit}")]
    EnergyLimitExceeded { limit: u64 },
    #[error("AI service provider is not approved for production: {availability:?}")]
    ProductionUnavailable { availability: AiServiceAvailability },
    #[error("AI service mutation rejected: missing or invalid authentication")]
    UnauthorizedMutation,
    #[error("AI service storage backend failure: {0}")]
    StorageFailure(String),
    #[error("AI service storage backend not configured")]
    StorageNotConfigured,
    #[error("service registry lock poisoned")]
    RegistryPoisoned,
    #[error("rental order already exists")]
    RentalOrderAlreadyExists,
    #[error("rental order was not found")]
    RentalOrderNotFound,
    #[error("rental is not found")]
    RentalNotFound,
    #[error("rental order is not owned by the requested seller")]
    RentalSellerMismatch,
    #[error("rental order is not open")]
    RentalOrderClosed,
    #[error("rental amount exceeds the order's remaining energy")]
    RentalAmountExceeded,
    #[error("rental is not mature for settlement")]
    RentalNotMature,
    #[error("rental is already settled")]
    RentalAlreadySettled,
    #[error("rental duration is outside the configured bounds")]
    RentalDurationInvalid,
    #[error("rental market capacity is exhausted")]
    RentalCapacityExceeded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum AiServiceTxType {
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

impl AiServiceTxType {
    pub fn all_types() -> Vec<u16> {
        (tx_type::REGISTER_MODEL..=tx_type::SERVICE_EPOCH_TRANSITION)
            .chain(std::iter::once(tx_type::RECLAIM_ENERGY_DELEGATION))
            .collect()
    }

    pub fn phase1_types() -> Vec<u16> {
        Self::all_types()
            .into_iter()
            .filter(|tx_type| !matches!(tx_type, 208..=211 | 215))
            .collect()
    }

    pub fn is_rental_market_tx(self) -> bool {
        matches!(
            self,
            Self::ReclaimEnergyDelegation
                | Self::PlaceRentalOrder
                | Self::CancelRentalOrder
                | Self::MatchRentalOrder
                | Self::SettleEnergyRental
        )
    }

    pub fn is_system_tx(self) -> bool {
        matches!(
            self,
            Self::SettleEnergyRental | Self::ServiceEpochTransition
        )
    }

    pub fn from_u16(value: u16) -> Option<Self> {
        match value {
            tx_type::REGISTER_MODEL => Some(Self::RegisterModel),
            tx_type::UNREGISTER_MODEL => Some(Self::UnregisterModel),
            tx_type::STAKE_FOR_ENERGY => Some(Self::StakeForEnergy),
            tx_type::UNSTAKE_ENERGY => Some(Self::UnstakeEnergy),
            tx_type::BURN_FOR_ENERGY => Some(Self::BurnForEnergy),
            tx_type::CLAIM_ENERGY => Some(Self::ClaimEnergy),
            tx_type::ENERGY_CONSUMPTION => Some(Self::EnergyConsumption),
            tx_type::DELEGATE_ENERGY => Some(Self::DelegateEnergy),
            tx_type::RECLAIM_ENERGY_DELEGATION => Some(Self::ReclaimEnergyDelegation),
            tx_type::PLACE_RENTAL_ORDER => Some(Self::PlaceRentalOrder),
            tx_type::CANCEL_RENTAL_ORDER => Some(Self::CancelRentalOrder),
            tx_type::MATCH_RENTAL_ORDER => Some(Self::MatchRentalOrder),
            tx_type::SETTLE_ENERGY_RENTAL => Some(Self::SettleEnergyRental),
            tx_type::SERVICE_EPOCH_TRANSITION => Some(Self::ServiceEpochTransition),
            _ => None,
        }
    }
}

impl TryFrom<u16> for AiServiceTxType {
    type Error = AiServiceError;

    fn try_from(value: u16) -> Result<Self> {
        Self::from_u16(value).ok_or(AiServiceError::UnknownTxType(value))
    }
}

pub type ModelId = [u8; 32];

pub fn compute_model_id(provider_address: &Address, model_name: &str, model_size: &str) -> ModelId {
    let mut hasher = Sha3_256::new();
    hasher.update(MODEL_ID_DOMAIN);
    update_length_delimited(&mut hasher, provider_address.as_bytes());
    update_length_delimited(&mut hasher, model_name.as_bytes());
    update_length_delimited(&mut hasher, model_size.as_bytes());
    hasher.finalize().into()
}

fn update_length_delimited(hasher: &mut Sha3_256, value: &[u8]) {
    hasher.update((value.len() as u64).to_be_bytes());
    hasher.update(value);
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum InferenceEngineType {
    VLlm,
    SGLang,
    Ollama,
    TensorRtLlm,
    Other(String),
}

/// How a registered model is reached by the gateway. The mode is public
/// routing metadata; credentials and upstream policy stay in node-local
/// configuration and are never part of a transaction or P2P model record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum BackendMode {
    #[default]
    SelfHosted,
    Relay,
}

impl BackendMode {
    pub const SELF_HOSTED_TAG: u8 = 0;
    pub const RELAY_TAG: u8 = 1;

    pub fn tag(self) -> u8 {
        match self {
            Self::SelfHosted => Self::SELF_HOSTED_TAG,
            Self::Relay => Self::RELAY_TAG,
        }
    }

    pub fn from_tag(tag: u8) -> Result<Self> {
        match tag {
            Self::SELF_HOSTED_TAG => Ok(Self::SelfHosted),
            Self::RELAY_TAG => Ok(Self::Relay),
            _ => Err(AiServiceError::InvalidModelMetadata(
                "unknown inference backend mode",
            )),
        }
    }

    pub fn is_relay(self) -> bool {
        matches!(self, Self::Relay)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ModelCapability {
    TextGeneration,
    ChatCompletion,
    CodeGeneration,
    Embedding,
    ImageGeneration,
    VisionUnderstanding,
    AudioTranscription,
    FunctionCalling,
    ReasoningMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelStatus {
    Pending,
    Online,
    Offline,
    Suspended,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelRegistration {
    pub model_id: ModelId,
    pub model_name: String,
    pub model_family: String,
    pub model_size: String,
    pub capabilities: Vec<ModelCapability>,
    pub engine: InferenceEngineType,
    pub backend_mode: BackendMode,
    pub endpoint: String,
    pub avg_tokens_per_second: u32,
    pub status: ModelStatus,
}

impl ModelRegistration {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        provider_address: &Address,
        model_name: impl Into<String>,
        model_family: impl Into<String>,
        model_size: impl Into<String>,
        capabilities: Vec<ModelCapability>,
        engine: InferenceEngineType,
        endpoint: impl Into<String>,
        avg_tokens_per_second: u32,
    ) -> Self {
        let model_name = model_name.into();
        let model_size = model_size.into();
        Self {
            model_id: compute_model_id(provider_address, &model_name, &model_size),
            model_name,
            model_family: model_family.into(),
            model_size,
            capabilities,
            engine,
            backend_mode: BackendMode::SelfHosted,
            endpoint: endpoint.into(),
            avg_tokens_per_second,
            status: ModelStatus::Pending,
        }
    }

    pub fn online(mut self) -> Self {
        self.status = ModelStatus::Online;
        self
    }

    pub fn with_backend_mode(mut self, backend_mode: BackendMode) -> Self {
        self.backend_mode = backend_mode;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelInfo {
    pub provider_address: Address,
    pub model: ModelRegistration,
    pub current_load_bps: u16,
}

#[derive(Debug, Default)]
pub struct LoadTracker {
    loads_bps: RwLock<HashMap<Address, u16>>,
}

impl LoadTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_load_bps(&self, provider_address: Address, load_bps: u16) {
        self.loads_bps
            .write()
            .expect("load tracker lock poisoned")
            .insert(provider_address, load_bps.min(10_000));
    }

    pub fn get_load_bps(&self, provider_address: &Address) -> u16 {
        self.loads_bps
            .read()
            .expect("load tracker lock poisoned")
            .get(provider_address)
            .copied()
            .unwrap_or(0)
    }
}

#[derive(Debug, Default)]
pub struct ModelRegistry {
    models_by_id: RwLock<HashMap<ModelId, (Address, ModelRegistration)>>,
}

impl ModelRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn clear(&self) -> Result<()> {
        self.models_by_id
            .write()
            .map_err(|_| AiServiceError::RegistryPoisoned)?
            .clear();
        Ok(())
    }

    pub fn register_model(
        &self,
        provider_address: &Address,
        model: ModelRegistration,
    ) -> Result<()> {
        validate_model_metadata(&model)?;
        if model.model_id
            != compute_model_id(provider_address, &model.model_name, &model.model_size)
        {
            return Err(AiServiceError::InvalidModelId);
        }

        let mut models = self
            .models_by_id
            .write()
            .map_err(|_| AiServiceError::RegistryPoisoned)?;
        if models.contains_key(&model.model_id) {
            return Err(AiServiceError::ModelAlreadyRegistered);
        }
        if models.len() >= MAX_MODELS_GLOBAL {
            return Err(AiServiceError::ResourceLimitExceeded {
                resource: "global model registry",
                limit: MAX_MODELS_GLOBAL,
            });
        }
        if models
            .values()
            .filter(|(address, _)| address == provider_address)
            .count()
            >= MAX_MODELS_PER_PROVIDER
        {
            return Err(AiServiceError::ResourceLimitExceeded {
                resource: "models per provider",
                limit: MAX_MODELS_PER_PROVIDER,
            });
        }
        if models.values().any(|(addr, registered)| {
            addr == provider_address
                && registered.model_name == model.model_name
                && registered.model_size == model.model_size
        }) {
            return Err(AiServiceError::DuplicateProviderModel);
        }

        models.insert(model.model_id, (*provider_address, model));
        Ok(())
    }

    pub(crate) fn model_record(&self, model_id: &ModelId) -> Result<(Address, ModelRegistration)> {
        self.models_by_id
            .read()
            .map_err(|_| AiServiceError::RegistryPoisoned)?
            .get(model_id)
            .cloned()
            .ok_or(AiServiceError::ModelNotFound)
    }

    pub fn unregister_model(
        &self,
        provider_address: &Address,
        model_id: &ModelId,
    ) -> Result<ModelRegistration> {
        let mut models = self
            .models_by_id
            .write()
            .map_err(|_| AiServiceError::RegistryPoisoned)?;
        let (owner, _) = models.get(model_id).ok_or(AiServiceError::ModelNotFound)?;
        if owner != provider_address {
            return Err(AiServiceError::ModelNotFound);
        }
        Ok(models
            .remove(model_id)
            .expect("model was checked as present")
            .1)
    }

    pub fn update_model_status(&self, model_id: &ModelId, status: ModelStatus) -> Result<()> {
        let mut models = self
            .models_by_id
            .write()
            .map_err(|_| AiServiceError::RegistryPoisoned)?;
        let (_, model) = models
            .get_mut(model_id)
            .ok_or(AiServiceError::ModelNotFound)?;
        model.status = status;
        Ok(())
    }

    pub fn get_available_models(&self) -> Vec<ModelInfo> {
        let mut models: Vec<_> = self
            .models_by_id
            .read()
            .expect("model registry lock poisoned")
            .iter()
            .filter(|(_, (_, model))| model.status == ModelStatus::Online)
            .map(|(_, (provider_address, model))| ModelInfo {
                provider_address: *provider_address,
                model: model.clone(),
                current_load_bps: 0,
            })
            .collect();
        models.sort_by_key(|info| info.model.model_id);
        models
    }

    /// Returns every registered model, including pending/offline entries.
    /// Health monitoring uses this view so a model can recover from Offline or
    /// Pending after its backend becomes reachable again.
    pub fn get_all_models(&self) -> Vec<ModelInfo> {
        let mut models: Vec<_> = self
            .models_by_id
            .read()
            .expect("model registry lock poisoned")
            .values()
            .map(|(provider_address, model)| ModelInfo {
                provider_address: *provider_address,
                model: model.clone(),
                current_load_bps: 0,
            })
            .collect();
        models.sort_by_key(|info| info.model.model_id);
        models
    }

    pub fn get_models_by_family(&self, family: &str) -> Vec<ModelInfo> {
        let mut models: Vec<_> = self
            .models_by_id
            .read()
            .expect("model registry lock poisoned")
            .iter()
            .filter(|(_, (_, model))| {
                model.model_family == family && model.status == ModelStatus::Online
            })
            .map(|(_, (provider_address, model))| ModelInfo {
                provider_address: *provider_address,
                model: model.clone(),
                current_load_bps: 0,
            })
            .collect();
        models.sort_by_key(|info| info.model.model_id);
        models
    }

    pub fn get_models_by_capability(&self, capability: &ModelCapability) -> Vec<ModelInfo> {
        let mut models: Vec<_> = self
            .models_by_id
            .read()
            .expect("model registry lock poisoned")
            .iter()
            .filter(|(_, (_, model))| {
                model.status == ModelStatus::Online && model.capabilities.contains(capability)
            })
            .map(|(_, (provider_address, model))| ModelInfo {
                provider_address: *provider_address,
                model: model.clone(),
                current_load_bps: 0,
            })
            .collect();
        models.sort_by_key(|info| info.model.model_id);
        models
    }

    pub fn select_provider_for_inference(
        &self,
        model_family: &str,
        load_tracker: &LoadTracker,
    ) -> Option<(Address, ModelRegistration)> {
        self.models_by_id
            .read()
            .expect("model registry lock poisoned")
            .values()
            .filter(|(_, model)| {
                model.model_family == model_family && model.status == ModelStatus::Online
            })
            .filter(|(provider_address, _)| load_tracker.get_load_bps(provider_address) < 9_000)
            .max_by_key(|(provider_address, model)| {
                let available_load = 10_000u64 - load_tracker.get_load_bps(provider_address) as u64;
                (
                    available_load * model.avg_tokens_per_second as u64,
                    model.model_id,
                )
            })
            .map(|(provider_address, model)| (*provider_address, model.clone()))
    }

    pub fn get_models_by_provider(&self, provider_address: &Address) -> Vec<ModelRegistration> {
        let mut models: Vec<_> = self
            .models_by_id
            .read()
            .expect("model registry lock poisoned")
            .values()
            .filter(|(addr, _)| addr == provider_address)
            .map(|(_, model)| model.clone())
            .collect();
        models.sort_by_key(|model| model.model_id);
        models
    }

    pub fn has_any_model(&self, provider_address: &Address) -> bool {
        self.models_by_id
            .read()
            .expect("model registry lock poisoned")
            .values()
            .any(|(addr, _)| addr == provider_address)
    }

    pub fn has_online_model(&self, provider_address: &Address) -> bool {
        self.models_by_id
            .read()
            .expect("model registry lock poisoned")
            .values()
            .any(|(addr, model)| addr == provider_address && model.status == ModelStatus::Online)
    }

    pub fn has_any_online_model(&self) -> bool {
        self.models_by_id
            .read()
            .expect("model registry lock poisoned")
            .values()
            .any(|(_, model)| model.status == ModelStatus::Online)
    }

    pub fn online_model_count(&self, provider_address: &Address) -> usize {
        self.models_by_id
            .read()
            .expect("model registry lock poisoned")
            .values()
            .filter(|(addr, model)| addr == provider_address && model.status == ModelStatus::Online)
            .count()
    }

    pub fn online_model_count_total(&self) -> usize {
        self.models_by_id
            .read()
            .expect("model registry lock poisoned")
            .values()
            .filter(|(_, model)| model.status == ModelStatus::Online)
            .count()
    }

    /// Durable storage hydration helper. Returns the (provider, model)
    /// snapshot so callers can re-encode the record after a status update.
    pub fn lookup_for_update(&self, model_id: &ModelId) -> Option<(Address, ModelRegistration)> {
        let guard = self
            .models_by_id
            .read()
            .expect("model registry lock poisoned");
        guard
            .get(model_id)
            .map(|(provider, model)| (*provider, model.clone()))
    }
}

fn validate_model_metadata(model: &ModelRegistration) -> Result<()> {
    if model.model_name.is_empty() || model.model_name.len() > MAX_MODEL_NAME_BYTES {
        return Err(AiServiceError::InvalidModelMetadata(
            "model_name must contain 1..=128 bytes",
        ));
    }
    if model.model_family.is_empty() || model.model_family.len() > MAX_MODEL_FAMILY_BYTES {
        return Err(AiServiceError::InvalidModelMetadata(
            "model_family must contain 1..=128 bytes",
        ));
    }
    if model.model_size.is_empty() || model.model_size.len() > MAX_MODEL_SIZE_BYTES {
        return Err(AiServiceError::InvalidModelMetadata(
            "model_size must contain 1..=64 bytes",
        ));
    }
    if model.endpoint.is_empty() || model.endpoint.len() > MAX_MODEL_ENDPOINT_BYTES {
        return Err(AiServiceError::InvalidModelMetadata(
            "endpoint must contain 1..=2048 bytes",
        ));
    }
    if model.capabilities.len() > MAX_MODEL_CAPABILITIES {
        return Err(AiServiceError::ResourceLimitExceeded {
            resource: "model capabilities",
            limit: MAX_MODEL_CAPABILITIES,
        });
    }
    if let InferenceEngineType::Other(name) = &model.engine {
        if name.is_empty() || name.len() > MAX_ENGINE_NAME_BYTES {
            return Err(AiServiceError::InvalidModelMetadata(
                "custom engine name must contain 1..=64 bytes",
            ));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnergyTier {
    pub min_stake: u128,
    pub max_stake: u128,
    pub energy_per_nuls: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnergyTierConfig {
    pub tiers: Vec<EnergyTier>,
    pub min_stake_for_energy: u128,
    pub max_energy_per_address: u64,
}

impl Default for EnergyTierConfig {
    fn default() -> Self {
        Self {
            tiers: vec![
                EnergyTier {
                    min_stake: 0,
                    max_stake: 10_000 * NA_PER_NULS,
                    energy_per_nuls: 1_000,
                },
                EnergyTier {
                    min_stake: 10_000 * NA_PER_NULS,
                    max_stake: 100_000 * NA_PER_NULS,
                    energy_per_nuls: 800,
                },
                EnergyTier {
                    min_stake: 100_000 * NA_PER_NULS,
                    max_stake: 0,
                    energy_per_nuls: 500,
                },
            ],
            min_stake_for_energy: 10 * NA_PER_NULS,
            max_energy_per_address: 500_000_000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnergyAccount {
    pub address: Address,
    pub staked_amount: u128,
    pub energy_from_stake: u64,
    pub energy_from_burn: u64,
    pub energy_from_service: u64,
    pub energy_received: u64,
    pub energy_delegated_out: u64,
    pub energy_used: u64,
    /// Temporary gateway reservations are excluded from available energy but
    /// are not consensus balances. They are released or settled by the
    /// request that created them and intentionally reset on process restart.
    pub energy_reserved: u64,
    pub last_reset_epoch: u64,
    pub burn_energy_consumed_this_epoch: u64,
}

impl EnergyAccount {
    pub fn empty(address: Address) -> Self {
        Self {
            address,
            staked_amount: 0,
            energy_from_stake: 0,
            energy_from_burn: 0,
            energy_from_service: 0,
            energy_received: 0,
            energy_delegated_out: 0,
            energy_used: 0,
            energy_reserved: 0,
            last_reset_epoch: 0,
            burn_energy_consumed_this_epoch: 0,
        }
    }

    pub fn total_energy(&self) -> u64 {
        self.energy_from_stake
            .saturating_add(self.energy_from_burn)
            .saturating_add(self.energy_from_service)
            .saturating_add(self.energy_received)
            .saturating_sub(self.energy_delegated_out)
    }

    pub fn available_energy(&self) -> u64 {
        self.total_energy()
            .saturating_sub(self.energy_used)
            .saturating_sub(self.energy_reserved)
    }

    pub fn delegatable_energy(&self) -> u64 {
        self.energy_from_stake
            .saturating_sub(self.energy_delegated_out)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DelegationStatus {
    Active,
    Reclaiming,
    Reclaimed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnergyDelegation {
    pub delegator: Address,
    pub receiver: Address,
    pub energy_amount: u64,
    pub protocol_fee_energy: u64,
    pub lock_until_epoch: u64,
    pub tx_hash: NulsHash,
    pub block_height: u64,
    pub status: DelegationStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnergyBurn {
    pub address: Address,
    pub burned_amount: u128,
    pub energy_acquired: u64,
    pub energy_remaining: u64,
    pub tx_hash: NulsHash,
    pub block_height: u64,
}

/// A service-layer reward receipt. This grants spendable AI energy only; it
/// never mints NA and is intentionally excluded from consensus state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceEnergyReward {
    pub reward_id: NulsHash,
    pub provider: Address,
    pub energy_amount: u64,
    pub epoch_index: u64,
}

#[derive(Debug, Clone)]
pub struct EnergyManager {
    accounts: HashMap<Address, EnergyAccount>,
    delegations: HashMap<Address, Vec<EnergyDelegation>>,
    burns: HashMap<Address, Vec<EnergyBurn>>,
    service_rewards: HashMap<NulsHash, ServiceEnergyReward>,
    tier_config: EnergyTierConfig,
    current_epoch_index: u64,
    burn_event_multiplier: u8,
}

impl EnergyManager {
    pub fn new(tier_config: EnergyTierConfig) -> Self {
        Self {
            accounts: HashMap::new(),
            delegations: HashMap::new(),
            burns: HashMap::new(),
            service_rewards: HashMap::new(),
            tier_config,
            current_epoch_index: 0,
            burn_event_multiplier: BURN_EVENT_MULTIPLIER_DEFAULT,
        }
    }

    pub fn get_account(&self, address: &Address) -> Option<&EnergyAccount> {
        self.accounts.get(address)
    }

    pub fn get_available_energy(&self, address: &Address) -> u64 {
        self.accounts
            .get(address)
            .map(EnergyAccount::available_energy)
            .unwrap_or(0)
    }

    pub fn current_epoch_index(&self) -> u64 {
        self.current_epoch_index
    }

    pub fn set_burn_event_multiplier(&mut self, multiplier: u8) {
        self.burn_event_multiplier = multiplier.max(1);
    }

    fn validate_account_energy_limit(&self, account: &EnergyAccount) -> Result<u64> {
        let total = account
            .energy_from_stake
            .checked_add(account.energy_from_burn)
            .and_then(|value| value.checked_add(account.energy_from_service))
            .and_then(|value| value.checked_add(account.energy_received))
            .and_then(|value| value.checked_sub(account.energy_delegated_out))
            .ok_or(AiServiceError::ArithmeticOverflow {
                operation: "validating total account energy",
            })?;
        if total > self.tier_config.max_energy_per_address {
            return Err(AiServiceError::EnergyLimitExceeded {
                limit: self.tier_config.max_energy_per_address,
            });
        }
        Ok(total)
    }

    pub fn calculate_stake_energy(&self, amount_na: u128) -> Result<u64> {
        let mut total = 0u128;
        for tier in &self.tier_config.tiers {
            if amount_na <= tier.min_stake {
                continue;
            }
            let upper = if tier.max_stake == 0 {
                amount_na
            } else {
                amount_na.min(tier.max_stake)
            };
            if upper <= tier.min_stake {
                continue;
            }
            let tier_na = upper - tier.min_stake;
            let whole_nuls = tier_na / NA_PER_NULS;
            let tier_energy = whole_nuls.checked_mul(tier.energy_per_nuls as u128).ok_or(
                AiServiceError::ArithmeticOverflow {
                    operation: "calculating stake energy",
                },
            )?;
            total = total
                .checked_add(tier_energy)
                .ok_or(AiServiceError::ArithmeticOverflow {
                    operation: "summing stake energy tiers",
                })?;
        }
        Ok(total.min(self.tier_config.max_energy_per_address as u128) as u64)
    }

    pub fn stake_for_energy(&mut self, address: &Address, amount_na: u128) -> Result<u64> {
        if amount_na < self.tier_config.min_stake_for_energy {
            return Err(AiServiceError::StakeBelowMinimum(amount_na));
        }
        let mut account = self
            .accounts
            .get(address)
            .cloned()
            .unwrap_or_else(|| EnergyAccount::empty(*address));
        let old_energy = self.calculate_stake_energy(account.staked_amount)?;
        account.staked_amount = account.staked_amount.checked_add(amount_na).ok_or(
            AiServiceError::ArithmeticOverflow {
                operation: "adding staked amount",
            },
        )?;
        let new_energy = self.calculate_stake_energy(account.staked_amount)?;
        account.energy_from_stake = new_energy;
        self.validate_account_energy_limit(&account)?;
        self.accounts.insert(*address, account);
        new_energy
            .checked_sub(old_energy)
            .ok_or(AiServiceError::ArithmeticOverflow {
                operation: "calculating newly acquired stake energy",
            })
    }

    pub fn unstake_energy(&mut self, address: &Address, amount_na: u128) -> Result<()> {
        let current = self
            .accounts
            .get(address)
            .cloned()
            .ok_or(AiServiceError::EnergyAccountNotFound)?;
        if amount_na > current.staked_amount {
            return Err(AiServiceError::InsufficientStake);
        }
        let new_staked = current.staked_amount - amount_na;
        if new_staked > 0 && new_staked < self.tier_config.min_stake_for_energy {
            return Err(AiServiceError::StakeBelowMinimum(new_staked));
        }
        let new_energy = self.calculate_stake_energy(new_staked)?;
        if new_energy < current.energy_delegated_out {
            return Err(AiServiceError::InsufficientDelegatableEnergy);
        }

        let account = self
            .accounts
            .get_mut(address)
            .expect("account was checked as present");
        account.staked_amount = new_staked;
        account.energy_from_stake = new_energy;
        Ok(())
    }

    pub fn burn_for_energy(&mut self, address: &Address, amount_na: u128) -> Result<u64> {
        if amount_na == 0 {
            return Err(AiServiceError::InvalidEnergyAmount);
        }
        let whole_nuls = amount_na / NA_PER_NULS;
        if whole_nuls == 0 {
            return Err(AiServiceError::InvalidEnergyAmount);
        }
        let whole_nuls =
            u64::try_from(whole_nuls).map_err(|_| AiServiceError::ArithmeticOverflow {
                operation: "converting burned whole NULS",
            })?;
        let energy = self
            .calculate_tiered_burn_energy(whole_nuls)?
            .checked_mul(self.burn_event_multiplier as u64)
            .ok_or(AiServiceError::ArithmeticOverflow {
                operation: "applying burn event multiplier",
            })?;
        let mut account = self
            .accounts
            .get(address)
            .cloned()
            .unwrap_or_else(|| EnergyAccount::empty(*address));
        account.energy_from_burn = account.energy_from_burn.checked_add(energy).ok_or(
            AiServiceError::ArithmeticOverflow {
                operation: "crediting burn energy",
            },
        )?;
        self.validate_account_energy_limit(&account)?;
        self.accounts.insert(*address, account);
        self.burns.entry(*address).or_default().push(EnergyBurn {
            address: *address,
            burned_amount: amount_na,
            energy_acquired: energy,
            energy_remaining: energy,
            tx_hash: NulsHash::default(),
            block_height: 0,
        });
        Ok(energy)
    }

    /// Credits an idempotent reward for verified AI service work. Reward
    /// provenance is owned by the service/billing layer; consensus never reads
    /// this balance or receipt.
    pub fn credit_service_energy_reward(
        &mut self,
        provider: &Address,
        reward_id: NulsHash,
        energy_amount: u64,
    ) -> Result<()> {
        if energy_amount == 0 {
            return Err(AiServiceError::InvalidEnergyAmount);
        }
        if self.service_rewards.contains_key(&reward_id) {
            return Err(AiServiceError::DuplicateServiceEnergyReward(reward_id));
        }
        let mut account = self
            .accounts
            .get(provider)
            .cloned()
            .unwrap_or_else(|| EnergyAccount::empty(*provider));
        account.energy_from_service = account
            .energy_from_service
            .checked_add(energy_amount)
            .ok_or(AiServiceError::ArithmeticOverflow {
                operation: "crediting service energy",
            })?;
        self.validate_account_energy_limit(&account)?;
        self.accounts.insert(*provider, account);
        self.service_rewards.insert(
            reward_id,
            ServiceEnergyReward {
                reward_id,
                provider: *provider,
                energy_amount,
                epoch_index: self.current_epoch_index,
            },
        );
        Ok(())
    }

    pub fn service_energy_reward(&self, reward_id: &NulsHash) -> Option<&ServiceEnergyReward> {
        self.service_rewards.get(reward_id)
    }

    pub fn calculate_tiered_burn_energy(&self, nuls: u64) -> Result<u64> {
        let mut remaining = nuls;
        let mut total_energy = 0u64;
        let mut previous_threshold = 0u64;

        for (threshold, rate) in BURN_BONUS_TIERS {
            if remaining == 0 {
                break;
            }
            let tier_capacity = threshold.checked_sub(previous_threshold).ok_or(
                AiServiceError::ArithmeticOverflow {
                    operation: "calculating burn tier capacity",
                },
            )?;
            let used_in_tier = remaining.min(tier_capacity);
            let tier_energy =
                used_in_tier
                    .checked_mul(rate)
                    .ok_or(AiServiceError::ArithmeticOverflow {
                        operation: "calculating burn tier energy",
                    })?;
            total_energy = total_energy.checked_add(tier_energy).ok_or(
                AiServiceError::ArithmeticOverflow {
                    operation: "summing burn tier energy",
                },
            )?;
            remaining -= used_in_tier;
            previous_threshold = threshold;
        }

        Ok(total_energy)
    }

    pub fn delegate_energy(
        &mut self,
        from: &Address,
        to: &Address,
        amount: u64,
        lock_epochs: u16,
    ) -> Result<()> {
        if amount == 0 || from == to {
            return Err(AiServiceError::InvalidEnergyAmount);
        }
        if self.detect_delegation_cycle(from, to) {
            return Err(AiServiceError::DelegationCycleDetected);
        }

        let active_count = self
            .delegations
            .get(from)
            .map(|delegations| {
                delegations
                    .iter()
                    .filter(|delegation| delegation.status == DelegationStatus::Active)
                    .count()
            })
            .unwrap_or(0);
        if active_count >= MAX_DELEGATIONS_PER_ADDRESS as usize {
            return Err(AiServiceError::DelegationLimitExceeded {
                max: MAX_DELEGATIONS_PER_ADDRESS,
            });
        }

        let delegator = self
            .accounts
            .get(from)
            .cloned()
            .ok_or(AiServiceError::EnergyAccountNotFound)?;
        if delegator.delegatable_energy() < amount {
            return Err(AiServiceError::InsufficientDelegatableEnergy);
        }
        let max_delegatable =
            ((delegator.energy_from_stake as u128) * (MAX_DELEGATION_RATIO as u128) / 100) as u64;
        let new_delegated_out = delegator.energy_delegated_out.checked_add(amount).ok_or(
            AiServiceError::ArithmeticOverflow {
                operation: "adding delegated energy",
            },
        )?;
        if new_delegated_out > max_delegatable {
            return Err(AiServiceError::DelegationRatioExceeded {
                max_ratio: MAX_DELEGATION_RATIO,
            });
        }

        let protocol_fee = amount
            .checked_mul(DELEGATION_PROTOCOL_FEE_RATIO_PER_MILLE as u64)
            .ok_or(AiServiceError::ArithmeticOverflow {
                operation: "calculating delegation protocol fee",
            })?
            / 1_000;
        let effective_amount = amount - protocol_fee;
        let lock_until_epoch = if lock_epochs == 0 {
            0
        } else {
            self.current_epoch_index
                .checked_add(lock_epochs as u64)
                .ok_or(AiServiceError::ArithmeticOverflow {
                    operation: "calculating delegation lock epoch",
                })?
        };

        let mut receiver = self
            .accounts
            .get(to)
            .cloned()
            .unwrap_or_else(|| EnergyAccount::empty(*to));
        receiver.energy_received = receiver
            .energy_received
            .checked_add(effective_amount)
            .ok_or(AiServiceError::ArithmeticOverflow {
                operation: "crediting delegated energy receiver",
            })?;
        let mut delegator = delegator;
        delegator.energy_delegated_out = new_delegated_out;
        self.validate_account_energy_limit(&delegator)?;
        self.validate_account_energy_limit(&receiver)?;

        self.accounts.insert(*from, delegator);
        self.accounts.insert(*to, receiver);

        self.delegations
            .entry(*from)
            .or_default()
            .push(EnergyDelegation {
                delegator: *from,
                receiver: *to,
                energy_amount: effective_amount,
                protocol_fee_energy: protocol_fee,
                lock_until_epoch,
                tx_hash: NulsHash::default(),
                block_height: 0,
                status: DelegationStatus::Active,
            });

        Ok(())
    }

    pub fn detect_delegation_cycle(&self, from: &Address, to: &Address) -> bool {
        let edges = self
            .delegations
            .values()
            .flatten()
            .filter(|d| d.status == DelegationStatus::Active)
            .map(|d| nuls_transaction::EnergyDelegationEdge {
                from: d.delegator,
                to: d.receiver,
                gross: d.energy_amount + d.protocol_fee_energy,
            })
            .collect::<Vec<_>>();
        nuls_transaction::energy_delegation_cycle(&edges, *from, *to)
    }

    pub fn consume_energy(&mut self, address: &Address, amount: u64) -> Result<()> {
        if amount == 0 {
            return Err(AiServiceError::InvalidEnergyAmount);
        }
        let account = self
            .accounts
            .get_mut(address)
            .ok_or(AiServiceError::EnergyAccountNotFound)?;
        let available = account.available_energy();
        if available < amount {
            return Err(AiServiceError::InsufficientEnergy {
                required: amount,
                available,
            });
        }

        let stake_capacity = account
            .energy_from_stake
            .saturating_sub(account.energy_delegated_out);
        let stake_remaining = stake_capacity.saturating_sub(account.energy_used);
        let after_stake = amount.saturating_sub(stake_remaining);

        let total_energy = account
            .energy_from_stake
            .checked_add(account.energy_from_burn)
            .and_then(|value| value.checked_add(account.energy_from_service))
            .and_then(|value| value.checked_add(account.energy_received))
            .and_then(|value| value.checked_sub(account.energy_delegated_out))
            .ok_or(AiServiceError::ArithmeticOverflow {
                operation: "calculating consumable account energy",
            })?;
        let max_burn_this_epoch =
            ((total_energy as u128) * (MAX_BURN_ENERGY_RATIO_PER_EPOCH as u128) / 100) as u64;
        let burn_available = account
            .energy_from_burn
            .saturating_sub(account.burn_energy_consumed_this_epoch)
            .min(max_burn_this_epoch.saturating_sub(account.burn_energy_consumed_this_epoch));
        let burn_to_use = after_stake.min(burn_available);
        let after_burn = after_stake.saturating_sub(burn_to_use);
        let service_and_received = account
            .energy_from_service
            .checked_add(account.energy_received)
            .ok_or(AiServiceError::ArithmeticOverflow {
                operation: "summing service and received energy",
            })?;
        if after_burn > service_and_received {
            return Err(AiServiceError::InsufficientEnergy {
                required: amount,
                available: amount - after_burn,
            });
        }

        let new_energy_used =
            account
                .energy_used
                .checked_add(amount)
                .ok_or(AiServiceError::ArithmeticOverflow {
                    operation: "recording consumed energy",
                })?;
        let new_burn_energy_consumed = account
            .burn_energy_consumed_this_epoch
            .checked_add(burn_to_use)
            .ok_or(AiServiceError::ArithmeticOverflow {
                operation: "recording consumed burn energy",
            })?;
        account.energy_used = new_energy_used;
        account.burn_energy_consumed_this_epoch = new_burn_energy_consumed;
        Ok(())
    }

    pub fn reserve_energy(&mut self, address: &Address, amount: u64) -> Result<()> {
        if amount == 0 {
            return Err(AiServiceError::InvalidEnergyAmount);
        }
        let account = self
            .accounts
            .get_mut(address)
            .ok_or(AiServiceError::EnergyAccountNotFound)?;
        let available = account.available_energy();
        if available < amount {
            return Err(AiServiceError::InsufficientEnergy {
                required: amount,
                available,
            });
        }
        account.energy_reserved = account.energy_reserved.checked_add(amount).ok_or(
            AiServiceError::ArithmeticOverflow {
                operation: "reserving inference energy",
            },
        )?;
        Ok(())
    }

    pub fn release_reserved_energy(&mut self, address: &Address, amount: u64) -> Result<()> {
        if amount == 0 {
            return Ok(());
        }
        let account = self
            .accounts
            .get_mut(address)
            .ok_or(AiServiceError::EnergyAccountNotFound)?;
        if account.energy_reserved < amount {
            return Err(AiServiceError::InsufficientEnergy {
                required: amount,
                available: account.energy_reserved,
            });
        }
        account.energy_reserved -= amount;
        Ok(())
    }

    pub fn settle_reserved_energy(
        &mut self,
        address: &Address,
        reserved: u64,
        used: u64,
    ) -> Result<()> {
        if used == 0 || used > reserved {
            return Err(AiServiceError::InvalidEnergyAmount);
        }
        self.release_reserved_energy(address, reserved)?;
        if let Err(error) = self.consume_energy(address, used) {
            let _ = self.reserve_energy(address, reserved);
            return Err(error);
        }
        Ok(())
    }

    pub fn apply_epoch_transition(&mut self, height: u64) {
        let next_epoch = epoch_from_height(height);
        if next_epoch <= self.current_epoch_index {
            return;
        }
        self.current_epoch_index = next_epoch;
        for account in self.accounts.values_mut() {
            account.energy_used = 0;
            account.energy_reserved = 0;
            account.burn_energy_consumed_this_epoch = 0;
            account.energy_from_burn = ((account.energy_from_burn as u128)
                * ((100 - BURN_ENERGY_DECAY_RATE) as u128)
                / 100) as u64;
            account.last_reset_epoch = next_epoch;
        }
    }

    /// Durable storage hydration helper. Overwrites the in-memory epoch
    /// without triggering decay or scheduling transitions.
    pub fn restore_current_epoch(&mut self, epoch: u64) {
        self.current_epoch_index = epoch;
    }

    pub fn restore_account(&mut self, account: EnergyAccount) {
        self.accounts.insert(account.address, account);
    }

    pub fn restore_delegation(&mut self, delegation: EnergyDelegation) {
        self.delegations
            .entry(delegation.delegator)
            .or_default()
            .push(delegation);
    }

    pub fn restore_burn(&mut self, burn: EnergyBurn) {
        self.burns.entry(burn.address).or_default().push(burn);
    }

    pub fn set_last_burn_provenance(
        &mut self,
        address: &Address,
        tx_hash: NulsHash,
        block_height: u64,
    ) -> Result<()> {
        let burn = self
            .burns
            .get_mut(address)
            .and_then(|records| records.last_mut())
            .ok_or(AiServiceError::StorageFailure(
                "burn record missing after mutation".to_owned(),
            ))?;
        burn.tx_hash = tx_hash;
        burn.block_height = block_height;
        Ok(())
    }

    pub fn set_last_delegation_provenance(
        &mut self,
        delegator: &Address,
        tx_hash: NulsHash,
        block_height: u64,
    ) -> Result<()> {
        let delegation = self
            .delegations
            .get_mut(delegator)
            .and_then(|records| records.last_mut())
            .ok_or(AiServiceError::StorageFailure(
                "delegation record missing after mutation".to_owned(),
            ))?;
        delegation.tx_hash = tx_hash;
        delegation.block_height = block_height;
        Ok(())
    }

    pub fn release_delegation(&mut self, tx_hash: &NulsHash) -> Result<EnergyDelegation> {
        let (delegator, index, current) = self
            .delegations
            .iter()
            .find_map(|(delegator, records)| {
                records
                    .iter()
                    .enumerate()
                    .find(|(_, record)| {
                        record.tx_hash == *tx_hash && record.status == DelegationStatus::Active
                    })
                    .map(|(index, record)| (*delegator, index, record.clone()))
            })
            .ok_or(AiServiceError::EnergyAccountNotFound)?;
        let delegator_account = self
            .accounts
            .get_mut(&delegator)
            .ok_or(AiServiceError::EnergyAccountNotFound)?;
        let gross_amount = current
            .energy_amount
            .checked_add(current.protocol_fee_energy)
            .ok_or(AiServiceError::ArithmeticOverflow {
                operation: "calculating released delegation amount",
            })?;
        if delegator_account.energy_delegated_out < gross_amount {
            return Err(AiServiceError::InsufficientDelegatableEnergy);
        }
        delegator_account.energy_delegated_out -= gross_amount;
        let receiver_account = self
            .accounts
            .get_mut(&current.receiver)
            .ok_or(AiServiceError::EnergyAccountNotFound)?;
        if receiver_account.energy_received < current.energy_amount {
            return Err(AiServiceError::InsufficientEnergy {
                required: current.energy_amount,
                available: receiver_account.energy_received,
            });
        }
        receiver_account.energy_received -= current.energy_amount;
        let record = self
            .delegations
            .get_mut(&delegator)
            .and_then(|records| records.get_mut(index))
            .ok_or(AiServiceError::EnergyAccountNotFound)?;
        record.status = DelegationStatus::Reclaimed;
        Ok(record.clone())
    }

    pub fn restore_service_reward(&mut self, reward: ServiceEnergyReward) {
        self.service_rewards.insert(reward.reward_id, reward);
    }

    pub fn account_count(&self) -> usize {
        self.accounts.len()
    }

    pub fn delegation_count(&self) -> usize {
        self.delegations.values().map(|list| list.len()).sum()
    }

    pub fn burn_record_count(&self) -> usize {
        self.burns.values().map(|list| list.len()).sum()
    }

    pub fn service_reward_count(&self) -> usize {
        self.service_rewards.len()
    }

    pub fn iter_accounts(&self) -> impl Iterator<Item = &EnergyAccount> {
        self.accounts.values()
    }

    pub fn last_burn_for(&self, address: &Address) -> Option<&EnergyBurn> {
        self.burns.get(address).and_then(|list| list.last())
    }

    pub fn last_delegation(&self, from: &Address) -> Option<&EnergyDelegation> {
        self.delegations.get(from).and_then(|list| list.last())
    }
}

impl Default for EnergyManager {
    fn default() -> Self {
        Self::new(EnergyTierConfig::default())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderStatus {
    Registering,
    Active,
    Suspended,
    Stopped,
}

pub trait AiServiceProvider: Send + Sync {
    /// Unknown provider implementations fail closed unless they explicitly
    /// publish a reviewed production-readiness classification.
    fn production_availability(&self) -> AiServiceAvailability {
        AiServiceAvailability::Unavailable
    }

    /// Returns a default health snapshot for this provider. Implementations
    /// that have durable diagnostics should override this; the default keeps
    /// the in-memory experimental provider reporting `None` so legacy code
    /// paths continue to compile.
    fn ai_service_health_snapshot(&self) -> Option<crate::provider::AiServiceHealthSnapshot> {
        None
    }

    fn has_active_model(&self, provider_address: &Address) -> bool;

    fn validate_model_registration(&self, provider_address: &Address) -> bool {
        self.has_active_model(provider_address)
    }

    fn get_provider_models(&self, provider_address: &Address) -> Vec<ModelId>;
    fn online_model_count(&self, provider_address: &Address) -> usize;
    fn on_provider_status_changed(&self, provider_address: &Address, status: ProviderStatus);
    fn get_available_energy(&self, address: &Address) -> u64;
    fn current_service_epoch(&self) -> u64;
}

#[derive(Clone)]
pub struct AiServiceProviderHandle {
    inner: Arc<dyn AiServiceProvider>,
}

impl std::fmt::Debug for AiServiceProviderHandle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AiServiceProviderHandle")
            .finish_non_exhaustive()
    }
}

impl AiServiceProviderHandle {
    pub fn new(inner: Arc<dyn AiServiceProvider>) -> Self {
        Self { inner }
    }

    pub fn inner(&self) -> Arc<dyn AiServiceProvider> {
        self.inner.clone()
    }
}

impl AiServiceProvider for AiServiceProviderHandle {
    fn production_availability(&self) -> AiServiceAvailability {
        self.inner.production_availability()
    }

    fn ai_service_health_snapshot(&self) -> Option<crate::provider::AiServiceHealthSnapshot> {
        self.inner.ai_service_health_snapshot()
    }

    fn has_active_model(&self, provider_address: &Address) -> bool {
        self.inner.has_active_model(provider_address)
    }

    fn validate_model_registration(&self, provider_address: &Address) -> bool {
        self.inner.validate_model_registration(provider_address)
    }

    fn get_provider_models(&self, provider_address: &Address) -> Vec<ModelId> {
        self.inner.get_provider_models(provider_address)
    }

    fn online_model_count(&self, provider_address: &Address) -> usize {
        self.inner.online_model_count(provider_address)
    }

    fn on_provider_status_changed(&self, provider_address: &Address, status: ProviderStatus) {
        self.inner
            .on_provider_status_changed(provider_address, status);
    }

    fn get_available_energy(&self, address: &Address) -> u64 {
        self.inner.get_available_energy(address)
    }

    fn current_service_epoch(&self) -> u64 {
        self.inner.current_service_epoch()
    }
}

pub struct AiServiceProviderImpl {
    model_registry: Arc<ModelRegistry>,
    energy_manager: Arc<RwLock<EnergyManager>>,
    provider_statuses: Arc<RwLock<HashMap<Address, ProviderStatus>>>,
}

impl AiServiceProviderImpl {
    pub fn new(
        model_registry: Arc<ModelRegistry>,
        energy_manager: Arc<RwLock<EnergyManager>>,
    ) -> Self {
        Self {
            model_registry,
            energy_manager,
            provider_statuses: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub fn provider_status(&self, provider_address: &Address) -> Option<ProviderStatus> {
        self.provider_statuses
            .read()
            .expect("provider status lock poisoned")
            .get(provider_address)
            .copied()
    }
}

impl AiServiceProvider for AiServiceProviderImpl {
    fn production_availability(&self) -> AiServiceAvailability {
        // This implementation is intentionally in-memory and exposes
        // unauthenticated mutation APIs. It is operational/test-only until a
        // durable, authenticated, bounded backend replaces it.
        AiServiceAvailability::Experimental
    }

    fn has_active_model(&self, provider_address: &Address) -> bool {
        self.model_registry.has_online_model(provider_address)
    }

    fn get_provider_models(&self, provider_address: &Address) -> Vec<ModelId> {
        self.model_registry
            .get_models_by_provider(provider_address)
            .into_iter()
            .map(|model| model.model_id)
            .collect()
    }

    fn online_model_count(&self, provider_address: &Address) -> usize {
        self.model_registry.online_model_count(provider_address)
    }

    fn on_provider_status_changed(&self, provider_address: &Address, status: ProviderStatus) {
        self.provider_statuses
            .write()
            .expect("provider status lock poisoned")
            .insert(*provider_address, status);
    }

    fn get_available_energy(&self, address: &Address) -> u64 {
        self.energy_manager
            .read()
            .expect("energy manager lock poisoned")
            .get_available_energy(address)
    }

    fn current_service_epoch(&self) -> u64 {
        self.energy_manager
            .read()
            .expect("energy manager lock poisoned")
            .current_epoch_index()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiServiceStartupConfig {
    pub max_retry_attempts: u32,
    pub retry_backoff_base_ms: u64,
    pub retry_backoff_max_ms: u64,
    pub startup_grace_period_blocks: u64,
}

impl Default for AiServiceStartupConfig {
    fn default() -> Self {
        Self {
            max_retry_attempts: 10,
            retry_backoff_base_ms: 1_000,
            retry_backoff_max_ms: 30_000,
            startup_grace_period_blocks: 100,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AiServiceConfig {
    pub energy_tier_config: EnergyTierConfig,
    pub startup: AiServiceStartupConfig,
    pub inference: InferenceGatewayConfig,
}

pub struct AiServiceModule {
    config: AiServiceConfig,
    model_registry: Arc<ModelRegistry>,
    energy_manager: Arc<RwLock<EnergyManager>>,
    provider_impl: Arc<AiServiceProviderImpl>,
    provider_handle: AiServiceProviderHandle,
    inference_service: Arc<InferenceService>,
    durable_provider: Option<Arc<crate::provider::DurableAiServiceProvider>>,
    initialized: bool,
    started: bool,
}

#[derive(Clone)]
pub struct AiServiceTransactionProcessor {
    provider: Arc<crate::provider::DurableAiServiceProvider>,
}

impl AiServiceTransactionProcessor {
    pub fn new(provider: Arc<crate::provider::DurableAiServiceProvider>) -> Self {
        Self { provider }
    }

    pub fn apply(
        &self,
        transaction: &nuls_transaction::Transaction,
        block_height: u64,
    ) -> Result<()> {
        self.provider
            .apply_consensus_transaction(transaction, block_height)
    }

    pub fn reconcile_consensus_transactions(
        &self,
        transactions: &[(nuls_transaction::Transaction, u64)],
    ) -> Result<()> {
        self.provider.reconcile_consensus_transactions(transactions)
    }

    pub fn provider(&self) -> Arc<crate::provider::DurableAiServiceProvider> {
        self.provider.clone()
    }
}

impl AiServiceModule {
    pub fn new(config: AiServiceConfig) -> Self {
        let durable_provider = Arc::new(
            crate::provider::DurableAiServiceProvider::in_memory_only(
                Arc::new(crate::provider::MutationAuthenticator::disabled()),
                config.energy_tier_config.clone(),
            )
            .expect("in-memory AI service provider construction must not fail"),
        );
        let model_registry = durable_provider.model_registry();
        let energy_manager = durable_provider.energy_manager();
        let provider_impl = Arc::new(AiServiceProviderImpl::new(
            model_registry.clone(),
            energy_manager.clone(),
        ));
        let provider_dyn: Arc<dyn AiServiceProvider> = durable_provider.clone();
        let provider_handle = AiServiceProviderHandle::new(provider_dyn);
        let inference_service = Arc::new(InferenceService::new(
            config.inference.clone(),
            model_registry.clone(),
            durable_provider.clone(),
        ));
        Self {
            config,
            model_registry,
            energy_manager,
            provider_impl,
            provider_handle,
            inference_service,
            durable_provider: Some(durable_provider),
            initialized: false,
            started: false,
        }
    }

    pub fn model_registry(&self) -> Arc<ModelRegistry> {
        self.model_registry.clone()
    }

    pub fn energy_manager(&self) -> Arc<RwLock<EnergyManager>> {
        self.energy_manager.clone()
    }

    pub fn provider(&self) -> AiServiceProviderHandle {
        self.provider_handle.clone()
    }

    pub fn provider_impl(&self) -> Arc<AiServiceProviderImpl> {
        self.provider_impl.clone()
    }

    pub fn inference_service(&self) -> Arc<InferenceService> {
        self.inference_service.clone()
    }

    pub fn config(&self) -> &AiServiceConfig {
        &self.config
    }

    /// Rejects the current in-memory implementation in production. This gate
    /// derives readiness from the provider implementation and cannot be
    /// bypassed with a configuration flag.
    pub fn validate_for_production(&self) -> Result<()> {
        self.provider_handle
            .production_availability()
            .validate_for_production()
    }

    pub fn is_initialized(&self) -> bool {
        self.initialized
    }

    pub fn is_started(&self) -> bool {
        self.started
    }

    /// Build a module that delegates to the supplied
    /// [`DurableAiServiceProvider`]. The module shares the provider's
    /// [`ModelRegistry`] and [`EnergyManager`] so persistence through the
    /// underlying storage backend is preserved across module init cycles.
    pub fn with_durable_provider(
        config: AiServiceConfig,
        provider: std::sync::Arc<crate::provider::DurableAiServiceProvider>,
    ) -> Self {
        let model_registry = provider.model_registry();
        let energy_manager = provider.energy_manager();
        let provider_dyn: std::sync::Arc<dyn AiServiceProvider> =
            provider.clone() as std::sync::Arc<dyn AiServiceProvider>;
        let handle = AiServiceProviderHandle::new(provider_dyn);
        let impl_for_legacy =
            AiServiceProviderImpl::new(model_registry.clone(), energy_manager.clone());
        let inference_service = Arc::new(InferenceService::new(
            config.inference.clone(),
            model_registry.clone(),
            provider.clone(),
        ));
        Self {
            config,
            model_registry,
            energy_manager,
            provider_impl: std::sync::Arc::new(impl_for_legacy),
            provider_handle: handle,
            inference_service,
            durable_provider: Some(provider),
            initialized: false,
            started: false,
        }
    }

    /// Returns the configured durable provider, when the module was constructed
    /// via [`AiServiceModule::with_durable_provider`]. Used by the production
    /// node runtime to expose health snapshots and last-failure diagnostics.
    pub fn durable_provider(
        &self,
    ) -> Option<std::sync::Arc<crate::provider::DurableAiServiceProvider>> {
        self.durable_provider.clone()
    }
}

impl Default for AiServiceModule {
    fn default() -> Self {
        Self::new(AiServiceConfig::default())
    }
}

impl Module for AiServiceModule {
    fn id(&self) -> ModuleId {
        ModuleId::Custom("ai-service".to_owned())
    }

    fn name(&self) -> &str {
        "AI Service"
    }

    fn dependencies(&self) -> Vec<ModuleId> {
        vec![ModuleId::Ledger, ModuleId::Transaction, ModuleId::Network]
    }

    fn init(&mut self, ctx: &ModuleContext) -> nuls_module::Result<()> {
        ctx.services().register(self.provider_handle.clone())?;
        ctx.services().register(self.inference_service.clone())?;
        if let Some(provider) = self.durable_provider.clone() {
            ctx.services()
                .register(AiServiceTransactionProcessor::new(provider))?;
        }
        self.initialized = true;
        Ok(())
    }

    fn start(&mut self, _ctx: &ModuleContext) -> nuls_module::Result<()> {
        self.inference_service
            .start()
            .map_err(|error| nuls_module::ModuleError::Lifecycle {
                module: ModuleId::Custom("ai-service".to_owned()),
                phase: "start",
                message: error.to_string(),
            })?;
        self.started = true;
        Ok(())
    }

    fn stop(&mut self) -> nuls_module::Result<()> {
        self.inference_service
            .stop()
            .map_err(|error| nuls_module::ModuleError::Lifecycle {
                module: ModuleId::Custom("ai-service".to_owned()),
                phase: "stop",
                message: error.to_string(),
            })?;
        self.started = false;
        Ok(())
    }
}

struct NonceTrackerState {
    seen: HashMap<[u8; 32], Instant>,
    order: VecDeque<([u8; 32], Instant)>,
}

pub struct NonceTracker {
    state: Mutex<NonceTrackerState>,
    window: Duration,
    max_entries: usize,
}

impl NonceTracker {
    pub fn new() -> Self {
        Self::with_window_and_capacity(Duration::from_secs(300), 100_000)
    }

    pub fn with_window_and_capacity(window: Duration, max_entries: usize) -> Self {
        Self {
            state: Mutex::new(NonceTrackerState {
                seen: HashMap::new(),
                order: VecDeque::new(),
            }),
            window,
            max_entries: max_entries.max(1),
        }
    }

    pub fn check_and_record(&self, nonce: &str) -> bool {
        self.check_and_record_at(nonce, Instant::now())
    }

    pub fn check_and_record_at(&self, nonce: &str, now: Instant) -> bool {
        let hash = nonce_hash(nonce);
        let mut state = self.state.lock().expect("nonce tracker lock poisoned");
        Self::evict_expired(&mut state, now, self.window, self.max_entries);
        if let Some(first_seen) = state.seen.get(&hash) {
            if now.duration_since(*first_seen) < self.window {
                return false;
            }
        }
        state.seen.insert(hash, now);
        state.order.push_back((hash, now));
        Self::evict_expired(&mut state, now, self.window, self.max_entries);
        true
    }

    fn evict_expired(
        state: &mut NonceTrackerState,
        now: Instant,
        window: Duration,
        max_entries: usize,
    ) {
        while let Some((hash, first_seen)) = state.order.front().copied() {
            let expired = now.duration_since(first_seen) >= window;
            let over_capacity = state.seen.len() > max_entries;
            if !expired && !over_capacity {
                break;
            }
            state.order.pop_front();
            if state.seen.get(&hash) == Some(&first_seen) {
                state.seen.remove(&hash);
            }
        }
    }
}

impl Default for NonceTracker {
    fn default() -> Self {
        Self::new()
    }
}

fn nonce_hash(nonce: &str) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(nonce.as_bytes());
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use nuls_core::{AddressType, ChainId, CryptoSuite};
    use nuls_module::ServiceRegistry;

    fn address(seed: u8) -> Address {
        Address::from_public_key_hash(
            ChainId::new(1).unwrap(),
            AddressType::External,
            CryptoSuite::Ed25519,
            [seed; NulsHash::LENGTH],
        )
    }

    fn online_model(
        provider: &Address,
        name: &str,
        family: &str,
        tokens: u32,
    ) -> ModelRegistration {
        ModelRegistration::new(
            provider,
            name,
            family,
            "70b",
            vec![
                ModelCapability::TextGeneration,
                ModelCapability::ChatCompletion,
            ],
            InferenceEngineType::Ollama,
            "http://127.0.0.1:11434",
            tokens,
        )
        .online()
    }

    #[test]
    fn ai_service_tx_types_match_protocol_constants_and_phase1_excludes_rental_market() {
        assert!(AiServiceTxType::try_from(tx_type::INFERENCE_SERVICE_PENALTY).is_err());
        assert!(AiServiceTxType::try_from(tx_type::SERVICE_RESTORATION).is_err());
        assert!(AiServiceTxType::PlaceRentalOrder.is_rental_market_tx());
        assert_eq!(AiServiceTxType::all_types().len(), 14);
        assert!(!AiServiceTxType::phase1_types().contains(&tx_type::PLACE_RENTAL_ORDER));
        assert!(!AiServiceTxType::phase1_types().contains(&tx_type::SETTLE_ENERGY_RENTAL));
    }

    #[test]
    fn model_registry_indexes_models_and_selects_low_load_provider_deterministically() {
        let provider_a = address(1);
        let provider_b = address(2);
        let registry = ModelRegistry::new();
        let model_a = online_model(&provider_a, "llama", "llama", 50);
        let model_b = online_model(&provider_b, "llama", "llama", 100);

        registry
            .register_model(&provider_a, model_a.clone())
            .unwrap();
        registry
            .register_model(&provider_b, model_b.clone())
            .unwrap();
        assert_eq!(registry.online_model_count(&provider_a), 1);
        assert_eq!(registry.get_models_by_family("llama").len(), 2);
        assert_eq!(
            registry
                .get_models_by_capability(&ModelCapability::ChatCompletion)
                .len(),
            2
        );

        let loads = LoadTracker::new();
        loads.set_load_bps(provider_b, 9_500);
        assert_eq!(
            registry
                .select_provider_for_inference("llama", &loads)
                .unwrap()
                .0,
            provider_a
        );

        registry
            .update_model_status(&model_a.model_id, ModelStatus::Offline)
            .unwrap();
        assert!(!registry.has_online_model(&provider_a));
    }

    #[test]
    fn model_registry_rejects_duplicate_or_forged_model_ids() {
        let provider = address(3);
        let registry = ModelRegistry::new();
        let model = online_model(&provider, "deepseek", "deepseek", 80);
        registry.register_model(&provider, model.clone()).unwrap();
        assert_eq!(
            registry
                .register_model(&provider, model.clone())
                .unwrap_err(),
            AiServiceError::ModelAlreadyRegistered
        );

        let mut forged = online_model(&provider, "other", "deepseek", 80);
        forged.model_id = model.model_id;
        assert_eq!(
            registry.register_model(&provider, forged).unwrap_err(),
            AiServiceError::InvalidModelId
        );
    }

    #[test]
    fn model_ids_are_domain_separated_and_length_delimited() {
        let provider = address(31);
        assert_ne!(
            compute_model_id(&provider, "ab", "c"),
            compute_model_id(&provider, "a", "bc")
        );
        let unbound_digest =
            NulsHash::digest([provider.as_bytes(), "model".as_bytes(), "size".as_bytes()].concat());
        let mut truncated_unbound_digest = [0u8; 32];
        truncated_unbound_digest.copy_from_slice(&unbound_digest.as_bytes()[..32]);
        assert_ne!(
            compute_model_id(&provider, "model", "size"),
            truncated_unbound_digest
        );
    }

    #[test]
    fn model_registry_rejects_oversized_metadata_and_excess_provider_models() {
        let provider = address(32);
        let registry = ModelRegistry::new();
        let oversized = online_model(&provider, &"x".repeat(129), "family", 1);
        assert!(registry.register_model(&provider, oversized).is_err());

        for index in 0..64 {
            registry
                .register_model(
                    &provider,
                    online_model(&provider, &format!("model-{index:02}"), "family", 1),
                )
                .unwrap();
        }
        assert!(registry
            .register_model(
                &provider,
                online_model(&provider, "model-over-limit", "family", 1),
            )
            .is_err());
    }

    #[test]
    fn model_registry_query_results_use_canonical_model_id_order() {
        let provider = address(33);
        let registry = ModelRegistry::new();
        for index in (0..24).rev() {
            registry
                .register_model(
                    &provider,
                    online_model(&provider, &format!("ordered-{index:02}"), "ordered", 1),
                )
                .unwrap();
        }

        let ids: Vec<ModelId> = registry
            .get_models_by_provider(&provider)
            .into_iter()
            .map(|model| model.model_id)
            .collect();
        assert!(ids.windows(2).all(|pair| pair[0] < pair[1]));

        let available_ids: Vec<ModelId> = registry
            .get_available_models()
            .into_iter()
            .map(|info| info.model.model_id)
            .collect();
        assert_eq!(available_ids, ids);
    }

    #[test]
    fn energy_stake_uses_tiered_rates_and_caps_available_energy() {
        let owner = address(4);
        let mut manager = EnergyManager::default();
        let gained = manager
            .stake_for_energy(&owner, 50_000 * NA_PER_NULS)
            .unwrap();
        assert_eq!(gained, 42_000_000);
        assert_eq!(manager.get_available_energy(&owner), 42_000_000);

        manager
            .consume_energy(&owner, 2_000_000)
            .expect("stake energy should be spendable");
        assert_eq!(manager.get_available_energy(&owner), 40_000_000);
        manager.apply_epoch_transition(EPOCH_HEIGHT);
        assert_eq!(manager.get_available_energy(&owner), 42_000_000);
    }

    #[test]
    fn energy_mutations_reject_arithmetic_overflow_without_partial_state() {
        let owner = address(41);
        let mut manager = EnergyManager::default();
        manager.stake_for_energy(&owner, 10 * NA_PER_NULS).unwrap();
        let before = manager.get_account(&owner).unwrap().clone();

        assert!(manager.stake_for_energy(&owner, u128::MAX).is_err());
        assert_eq!(manager.get_account(&owner), Some(&before));

        let too_many_whole_nuls = (u64::MAX as u128 + 1) * NA_PER_NULS;
        let fresh = address(42);
        assert!(manager
            .burn_for_energy(&fresh, too_many_whole_nuls)
            .is_err());
        assert!(manager.get_account(&fresh).is_none());
        assert!(!manager.burns.contains_key(&fresh));
    }

    #[test]
    fn service_reward_overflow_is_rejected_before_receipt_or_balance_mutation() {
        let provider = address(43);
        let first_reward = NulsHash::digest(b"overflow-base-reward");
        let overflow_reward = NulsHash::digest(b"overflowing-reward");
        let mut manager = EnergyManager::default();
        let mut account = EnergyAccount::empty(provider);
        account.energy_from_service = u64::MAX;
        manager.accounts.insert(provider, account);

        assert!(manager
            .credit_service_energy_reward(&provider, overflow_reward, 1)
            .is_err());
        assert_eq!(
            manager.get_account(&provider).unwrap().energy_from_service,
            u64::MAX
        );
        assert!(manager.service_energy_reward(&overflow_reward).is_none());
        assert!(manager.service_energy_reward(&first_reward).is_none());
    }

    #[test]
    fn delegation_receiver_overflow_leaves_both_accounts_and_history_unmodified() {
        let delegator = address(44);
        let receiver = address(45);
        let mut manager = EnergyManager::default();
        manager
            .stake_for_energy(&delegator, 100 * NA_PER_NULS)
            .unwrap();
        let mut receiver_account = EnergyAccount::empty(receiver);
        receiver_account.energy_received = u64::MAX;
        manager.accounts.insert(receiver, receiver_account);
        let delegator_before = manager.get_account(&delegator).unwrap().clone();
        let receiver_before = manager.get_account(&receiver).unwrap().clone();

        assert!(manager
            .delegate_energy(&delegator, &receiver, 1, 0)
            .is_err());
        assert_eq!(manager.get_account(&delegator), Some(&delegator_before));
        assert_eq!(manager.get_account(&receiver), Some(&receiver_before));
        assert!(!manager.delegations.contains_key(&delegator));
    }

    #[test]
    fn burn_energy_uses_bonus_tiers_decay_and_epoch_consumption_cap() {
        let owner = address(5);
        let mut manager = EnergyManager::default();
        let energy = manager.burn_for_energy(&owner, 101 * NA_PER_NULS).unwrap();
        assert_eq!(energy, 100 * 1_100 + 1_200);

        let cap = energy * MAX_BURN_ENERGY_RATIO_PER_EPOCH as u64 / 100;
        manager.consume_energy(&owner, cap).unwrap();
        assert_eq!(
            manager.consume_energy(&owner, 1).unwrap_err(),
            AiServiceError::InsufficientEnergy {
                required: 1,
                available: 0
            }
        );

        manager.apply_epoch_transition(EPOCH_HEIGHT);
        assert_eq!(
            manager.get_account(&owner).unwrap().energy_from_burn,
            energy * 95 / 100
        );
    }

    #[test]
    fn service_energy_rewards_are_idempotent_and_never_create_native_value() {
        let provider = address(10);
        let reward_id = NulsHash::digest(b"verified-ai-service-receipt");
        let mut manager = EnergyManager::default();

        manager
            .credit_service_energy_reward(&provider, reward_id, 1_200)
            .unwrap();
        let account = manager.get_account(&provider).unwrap();
        assert_eq!(account.staked_amount, 0);
        assert_eq!(account.energy_from_stake, 0);
        assert_eq!(account.energy_from_burn, 0);
        assert_eq!(account.energy_from_service, 1_200);
        assert_eq!(account.available_energy(), 1_200);
        assert_eq!(
            manager.service_energy_reward(&reward_id).unwrap().provider,
            provider
        );

        assert_eq!(
            manager
                .credit_service_energy_reward(&provider, reward_id, 1_200)
                .unwrap_err(),
            AiServiceError::DuplicateServiceEnergyReward(reward_id)
        );
        manager.consume_energy(&provider, 1_200).unwrap();
        assert_eq!(manager.get_available_energy(&provider), 0);
    }

    #[test]
    fn all_energy_sources_share_the_per_address_cap_without_partial_mutation() {
        let provider = address(46);
        let reward_id = NulsHash::digest(b"per-address-cap-base");
        let mut manager = EnergyManager::default();
        let limit = manager.tier_config.max_energy_per_address;
        manager
            .credit_service_energy_reward(&provider, reward_id, limit)
            .unwrap();
        let before = manager.get_account(&provider).unwrap().clone();

        assert!(manager
            .stake_for_energy(&provider, 10 * NA_PER_NULS)
            .is_err());
        assert_eq!(manager.get_account(&provider), Some(&before));

        assert!(manager.burn_for_energy(&provider, NA_PER_NULS).is_err());
        assert_eq!(manager.get_account(&provider), Some(&before));
        assert!(!manager.burns.contains_key(&provider));
    }

    #[test]
    fn delegation_charges_protocol_fee_enforces_ratio_and_rejects_cycles() {
        let a = address(6);
        let b = address(7);
        let c = address(8);
        let mut manager = EnergyManager::default();
        manager.stake_for_energy(&a, 100 * NA_PER_NULS).unwrap();
        manager.delegate_energy(&a, &b, 40_000, 2).unwrap();

        assert_eq!(
            manager.get_account(&a).unwrap().energy_delegated_out,
            40_000
        );
        assert_eq!(manager.get_account(&b).unwrap().energy_received, 39_800);
        assert_eq!(
            manager.delegate_energy(&a, &c, 20_000, 0).unwrap_err(),
            AiServiceError::DelegationRatioExceeded { max_ratio: 50 }
        );

        manager.stake_for_energy(&b, 100 * NA_PER_NULS).unwrap();
        manager.delegate_energy(&b, &c, 10_000, 0).unwrap();
        assert_eq!(
            manager.delegate_energy(&c, &a, 1, 0).unwrap_err(),
            AiServiceError::DelegationCycleDetected
        );
    }

    #[test]
    fn releasing_delegation_returns_gross_energy_and_removes_protocol_fee_hold() {
        let seller = address(70);
        let buyer = address(71);
        let rental_id = NulsHash::digest(b"rental-delegation");
        let mut manager = EnergyManager::default();
        manager
            .stake_for_energy(&seller, 100 * NA_PER_NULS)
            .unwrap();
        manager.delegate_energy(&seller, &buyer, 40_000, 2).unwrap();
        manager
            .set_last_delegation_provenance(&seller, rental_id, 10)
            .unwrap();

        let released = manager.release_delegation(&rental_id).unwrap();
        assert_eq!(released.energy_amount, 39_800);
        assert_eq!(released.protocol_fee_energy, 200);
        assert_eq!(
            manager.get_account(&seller).unwrap().energy_delegated_out,
            0
        );
        assert_eq!(manager.get_account(&buyer).unwrap().energy_received, 0);
    }

    #[test]
    fn service_provider_reports_operational_model_and_status_without_economic_effects() {
        let provider_address = address(9);
        let registry = Arc::new(ModelRegistry::new());
        let energy = Arc::new(RwLock::new(EnergyManager::default()));
        let provider = AiServiceProviderImpl::new(registry.clone(), energy);

        assert!(!provider.has_active_model(&provider_address));
        registry
            .register_model(
                &provider_address,
                online_model(&provider_address, "llama", "llama", 10),
            )
            .unwrap();
        assert!(provider.has_active_model(&provider_address));
        assert_eq!(provider.online_model_count(&provider_address), 1);
        provider.on_provider_status_changed(&provider_address, ProviderStatus::Active);
        assert_eq!(
            provider.provider_status(&provider_address),
            Some(ProviderStatus::Active)
        );
    }

    #[test]
    fn module_registers_provider_handle_with_service_registry() {
        let services = ServiceRegistry::new();
        let ctx = ModuleContext::new(services.clone());
        let mut module = AiServiceModule::default();

        module.init(&ctx).unwrap();
        module.start(&ctx).unwrap();

        assert_eq!(module.id(), ModuleId::Custom("ai-service".to_owned()));
        assert!(module.is_initialized());
        assert!(module.is_started());
        assert!(services.contains::<AiServiceProviderHandle>().unwrap());

        let handle = services.get::<AiServiceProviderHandle>().unwrap();
        assert_eq!(handle.current_service_epoch(), 0);
    }

    #[test]
    fn in_memory_ai_service_fails_closed_for_production() {
        let module = AiServiceModule::default();

        assert_eq!(
            module.provider().production_availability(),
            AiServiceAvailability::Experimental
        );
        assert_eq!(
            module.validate_for_production().unwrap_err(),
            AiServiceError::ProductionUnavailable {
                availability: AiServiceAvailability::Experimental,
            }
        );
    }

    #[test]
    fn production_availability_gate_only_accepts_approved_providers() {
        assert_eq!(
            AiServiceAvailability::Unavailable
                .validate_for_production()
                .unwrap_err(),
            AiServiceError::ProductionUnavailable {
                availability: AiServiceAvailability::Unavailable,
            }
        );
        assert_eq!(
            AiServiceAvailability::Experimental
                .validate_for_production()
                .unwrap_err(),
            AiServiceError::ProductionUnavailable {
                availability: AiServiceAvailability::Experimental,
            }
        );
        AiServiceAvailability::Approved
            .validate_for_production()
            .unwrap();
    }

    #[test]
    fn nonce_tracker_rejects_replay_within_window_and_allows_after_expiry() {
        let tracker = NonceTracker::with_window_and_capacity(Duration::from_secs(5), 2);
        let now = Instant::now();
        assert!(tracker.check_and_record_at("nonce-a", now));
        assert!(!tracker.check_and_record_at("nonce-a", now + Duration::from_secs(1)));
        assert!(tracker.check_and_record_at("nonce-a", now + Duration::from_secs(6)));

        assert!(tracker.check_and_record_at("nonce-b", now + Duration::from_secs(7)));
        assert!(tracker.check_and_record_at("nonce-c", now + Duration::from_secs(8)));
        assert!(tracker.check_and_record_at("nonce-d", now + Duration::from_secs(9)));
    }
}
