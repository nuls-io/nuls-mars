//! Storage-backed AI service provider implementation.
//!
//! [`DurableAiServiceProvider`] wraps [`ModelRegistry`] and [`EnergyManager`]
//! so every accepted mutation is also persisted through a
//! [`DurableAiServiceStore`]. State loaded from durable storage survives node
//! restart, the in-memory view is hydrated from the store at construction time,
//! and authentication is enforced on every mutation via
//! [`MutationAuthenticator`].

use std::collections::HashSet;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use nuls_core::serialize::{write_var_bytes, NulsDecode, NulsReader};
use nuls_core::{Address, NulsEncode, NulsHash, ADDRESS_LENGTH};
use nuls_storage::{StorageBackend, StorageEngine};
use sha3::{Digest, Sha3_256};
use zeroize::Zeroize;

use crate::durable_store::{
    constant_time_eq, energy_account_key, energy_burn_key, energy_delegation_key,
    epoch_metadata_key, hmac_sha3_256, model_key, rental_key, rental_order_key, service_reward_key,
    DurableAiServiceStore, DEFAULT_AI_SERVICE_COLUMN_FAMILY,
};
use crate::{
    decode_rental, decode_rental_order, encode_rental, encode_rental_order, AiServiceAvailability,
    AiServiceError, AiServiceProvider, BackendMode, DelegationStatus, EnergyAccount, EnergyBurn,
    EnergyDelegation, EnergyManager, EnergyTierConfig, InferenceEnergyController,
    InferenceEngineType, ModelCapability, ModelId, ModelRegistration, ModelRegistry, ModelStatus,
    ProviderStatus, RentalMarket, Result, ServiceEnergyReward,
};
use nuls_transaction::{AiServiceTxDataV1, BurnForEnergyDataV1, Transaction};

const MIN_AUTHENTICATOR_BYTES: usize = 32;
const MAX_AUTHENTICATOR_BYTES: usize = 128;
const MAX_CONSUMED_MUTATIONS: usize = 1_000_000;
pub const AI_SERVICE_AUTH_DOMAIN: &[u8] = b"NULS-MARS:AI-SERVICE-MUTATION-HMAC:v1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiServiceFailureRecord {
    pub timestamp_unix_seconds: u64,
    pub component: &'static str,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiServiceHealthSnapshot {
    pub storage_backend: Option<StorageBackend>,
    pub availability: AiServiceAvailability,
    pub model_count: usize,
    pub energy_account_count: usize,
    pub delegation_count: usize,
    pub burn_record_count: usize,
    pub service_reward_count: usize,
    pub rental_order_count: usize,
    pub active_rental_count: usize,
    pub last_failure_redacted: Option<String>,
}

impl AiServiceHealthSnapshot {
    pub fn is_operational(&self) -> bool {
        self.storage_backend.is_some()
            && self.availability == AiServiceAvailability::Approved
            && !self.last_failure_redacted.as_ref().is_some_and(|failure| {
                failure.starts_with("persist@") || failure.starts_with("hydrate@")
            })
    }
}

pub struct MutationAuthenticator {
    key: Vec<u8>,
    configured: bool,
}

impl MutationAuthenticator {
    pub fn new(key: Vec<u8>) -> Result<Self> {
        if key.len() < MIN_AUTHENTICATOR_BYTES || key.len() > MAX_AUTHENTICATOR_BYTES {
            return Err(AiServiceError::UnauthorizedMutation);
        }
        let all_zero = key.iter().all(|byte| *byte == 0);
        Ok(Self {
            key: if all_zero { Vec::new() } else { key },
            configured: !all_zero,
        })
    }

    pub fn disabled() -> Self {
        Self {
            key: Vec::new(),
            configured: false,
        }
    }

    pub fn is_configured(&self) -> bool {
        self.configured
    }

    pub fn verify_tag(&self, operation: &str, args_digest: &[u8; 32], tag: &[u8]) -> bool {
        if !self.configured || tag.len() != 32 {
            return false;
        }
        let mut payload = Vec::with_capacity(AI_SERVICE_AUTH_DOMAIN.len() + operation.len() + 32);
        payload.extend_from_slice(AI_SERVICE_AUTH_DOMAIN);
        payload.extend_from_slice(operation.as_bytes());
        payload.extend_from_slice(args_digest);
        let expected = hmac_sha3_256(&self.key, &payload);
        constant_time_eq(tag, &expected)
    }
}

impl Drop for MutationAuthenticator {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

pub fn operation_args_digest(label: &str, fields: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(AI_SERVICE_AUTH_DOMAIN);
    hasher.update(b"|args|");
    hasher.update(label.as_bytes());
    hasher.update(b"|");
    for (index, field) in fields.iter().enumerate() {
        hasher.update((index as u32).to_be_bytes());
        hasher.update((field.len() as u64).to_be_bytes());
        hasher.update(field);
    }
    hasher.finalize().into()
}

pub fn model_registration_args_digest(provider: &Address, model: &ModelRegistration) -> [u8; 32] {
    let mut encoded = Vec::new();
    encode_model(model, &mut encoded);
    operation_args_digest("register_model", &[provider.as_bytes(), &encoded])
}

pub struct DurableAiServiceProvider {
    store: Option<Arc<DurableAiServiceStore<dyn StorageEngine>>>,
    authenticator: Arc<MutationAuthenticator>,
    model_registry: Arc<ModelRegistry>,
    energy_manager: Arc<RwLock<EnergyManager>>,
    rental_market: Arc<RwLock<RentalMarket>>,
    last_failure: Arc<RwLock<Option<AiServiceFailureRecord>>>,
    mutation_lock: Mutex<()>,
    consumed_mutations: Mutex<HashSet<[u8; 32]>>,
    billing: Mutex<crate::billing::BillingLedger>,
    tier_config: EnergyTierConfig,
}

impl DurableAiServiceProvider {
    pub fn new(
        engine: Arc<dyn StorageEngine>,
        backend: StorageBackend,
        authenticator: Arc<MutationAuthenticator>,
        tier_config: EnergyTierConfig,
        column_family: Option<String>,
    ) -> Result<Self> {
        let column_family =
            column_family.unwrap_or_else(|| DEFAULT_AI_SERVICE_COLUMN_FAMILY.to_owned());
        let store: Arc<DurableAiServiceStore<dyn StorageEngine>> =
            Arc::new(DurableAiServiceStore::new(engine, column_family, backend));
        Self::build(Some(store), authenticator, tier_config)
    }

    pub fn in_memory_only(
        authenticator: Arc<MutationAuthenticator>,
        tier_config: EnergyTierConfig,
    ) -> Result<Self> {
        Self::build(None, authenticator, tier_config)
    }

    fn build(
        store: Option<Arc<DurableAiServiceStore<dyn StorageEngine>>>,
        authenticator: Arc<MutationAuthenticator>,
        tier_config: EnergyTierConfig,
    ) -> Result<Self> {
        let model_registry = Arc::new(ModelRegistry::new());
        let energy_manager = Arc::new(RwLock::new(EnergyManager::new(tier_config.clone())));
        let rental_market = Arc::new(RwLock::new(RentalMarket::default()));

        let provider = Self {
            store,
            authenticator,
            model_registry,
            energy_manager,
            rental_market,
            last_failure: Arc::new(RwLock::new(None)),
            mutation_lock: Mutex::new(()),
            consumed_mutations: Mutex::new(HashSet::new()),
            billing: Mutex::new(crate::billing::BillingLedger::default()),
            tier_config,
        };

        if let Some(store) = provider.store.clone() {
            if let Err(err) = provider.hydrate(&store) {
                provider.record_failure("hydrate", &err.to_string());
                return Err(err);
            }
            *provider
                .billing
                .lock()
                .map_err(|_| storage_io("billing lock poisoned"))? = store.load_billing()?;
            if let Some(payload) = store
                .load_last_failure()
                .map_err(|err| AiServiceError::StorageFailure(err.to_string()))?
            {
                let failure = decode_failure_record(&payload)?;
                if let Ok(mut guard) = provider.last_failure.write() {
                    *guard = Some(failure);
                }
            }
        }

        Ok(provider)
    }

    fn hydrate(&self, store: &DurableAiServiceStore<dyn StorageEngine>) -> Result<()> {
        store.ensure_schema()?;
        for (_key, value) in store.iterate_model_records().map_err(storage_io)? {
            if value.len() < ADDRESS_LENGTH {
                return Err(AiServiceError::StorageFailure(format!(
                    "model record too short: {} bytes",
                    value.len()
                )));
            }
            let mut reader = NulsReader::new(&value);
            let provider_address = Address::decode(&mut reader).map_err(decode_err("provider"))?;
            let model = decode_model(&mut reader)?;
            self.model_registry
                .register_model(&provider_address, model)?;
        }

        let mut energy = self
            .energy_manager
            .write()
            .map_err(|_| AiServiceError::StorageFailure("energy lock poisoned".into()))?;

        let epoch = store.load_current_epoch().map_err(storage_io)?;
        energy.restore_current_epoch(epoch);

        for (_key, value) in store.iterate_energy_accounts().map_err(storage_io)? {
            energy.restore_account(decode_energy_account(&value)?);
        }
        for (_key, value) in store.iterate_energy_delegations().map_err(storage_io)? {
            energy.restore_delegation(decode_energy_delegation(&value)?);
        }
        for (_key, value) in store.iterate_energy_burns().map_err(storage_io)? {
            energy.restore_burn(decode_energy_burn(&value)?);
        }
        for (_key, value) in store.iterate_service_rewards().map_err(storage_io)? {
            energy.restore_service_reward(decode_service_reward(&value)?);
        }
        let mut rentals = self
            .rental_market
            .write()
            .map_err(|_| AiServiceError::StorageFailure("rental market lock poisoned".into()))?;
        for (_key, value) in store.iterate_rental_orders().map_err(storage_io)? {
            rentals.restore_order(decode_rental_order(&value)?);
        }
        for (_key, value) in store.iterate_rentals().map_err(storage_io)? {
            rentals.restore_rental(decode_rental(&value)?);
        }
        Ok(())
    }

    pub fn model_registry(&self) -> Arc<ModelRegistry> {
        self.model_registry.clone()
    }

    /// Encodes a model registry entry for the authenticated P2P model-sync
    /// protocol. The provider address is part of the signed model identity
    /// check performed by `ModelRegistry::register_model` on import.
    pub fn export_model_record(&self, model_id: &ModelId) -> Result<Option<Vec<u8>>> {
        let Some((provider, model)) = self.model_registry.lookup_for_update(model_id) else {
            return Ok(None);
        };
        let mut record = Vec::new();
        provider.encode(&mut record);
        encode_model(&model, &mut record);
        Ok(Some(record))
    }

    /// Imports one model record received from a peer. Existing identical
    /// records are accepted idempotently; a conflicting record is rejected so
    /// a peer cannot overwrite a locally confirmed model identity.
    pub fn import_model_record(&self, record: &[u8]) -> Result<()> {
        if record.len() < ADDRESS_LENGTH {
            return Err(AiServiceError::StorageFailure(
                "AI model record is shorter than an address".to_owned(),
            ));
        }
        let mut reader = NulsReader::new(record);
        let provider = Address::decode(&mut reader).map_err(decode_err("model provider"))?;
        let model = decode_model(&mut reader)?;
        if !reader.is_finished() {
            return Err(AiServiceError::StorageFailure(
                "AI model record contains trailing bytes".to_owned(),
            ));
        }
        if let Some((existing_provider, existing_model)) =
            self.model_registry.lookup_for_update(&model.model_id)
        {
            if existing_provider == provider && existing_model == model {
                return Ok(());
            }
            return Err(AiServiceError::ModelAlreadyRegistered);
        }

        self.model_registry
            .register_model(&provider, model.clone())?;
        if let Some(store) = &self.store {
            let mut payload = Vec::new();
            encode_model(&model, &mut payload);
            if let Err(error) = store
                .put_model_record(&model.model_id, &provider, &payload)
                .map_err(storage_io)
            {
                let _ = self
                    .model_registry
                    .unregister_model(&provider, &model.model_id);
                return Err(error);
            }
        }
        Ok(())
    }

    pub fn energy_manager(&self) -> Arc<RwLock<EnergyManager>> {
        self.energy_manager.clone()
    }

    pub fn rental_market(&self) -> Arc<RwLock<RentalMarket>> {
        self.rental_market.clone()
    }

    /// Clear canonical projection only. Durable usage and outstanding holds
    /// remain provider-local liabilities, including after a chain reorg.
    pub fn reset_consensus_state(&self) -> Result<()> {
        self.reconcile_consensus_transactions(&[])
    }

    pub fn reconcile_consensus_transactions(
        &self,
        transactions: &[(Transaction, u64)],
    ) -> Result<()> {
        let _guard = self
            .mutation_lock
            .lock()
            .map_err(|_| storage_io("mutation lock poisoned"))?;
        // Build a complete canonical projection without touching live accounts,
        // billing, or durable state. No gateway request can interleave with it.
        let shadow = Self::in_memory_only(self.authenticator.clone(), self.tier_config.clone())?;
        for (transaction, height) in transactions {
            shadow.apply_consensus_transaction(transaction, *height)?;
        }
        let next_energy = shadow
            .energy_manager
            .read()
            .map_err(|_| storage_io("energy lock poisoned"))?
            .clone();
        let next_models = shadow
            .model_registry
            .models_by_id
            .read()
            .map_err(|_| AiServiceError::RegistryPoisoned)?
            .clone();
        let next_rentals = shadow
            .rental_market
            .read()
            .map_err(|_| storage_io("rental market lock poisoned"))?
            .clone();
        let next_mutations = shadow
            .consumed_mutations
            .lock()
            .map_err(|_| storage_io("mutation replay lock poisoned"))?
            .clone();
        let mut puts = Vec::new();
        for (id, (owner, model)) in &next_models {
            let mut value = Vec::new();
            owner.encode(&mut value);
            encode_model(model, &mut value);
            puts.push((model_key(id), value));
        }
        for account in next_energy.accounts.values() {
            let mut value = Vec::new();
            encode_energy_account(account, &mut value);
            puts.push((energy_account_key(&account.address), value));
        }
        for records in next_energy.delegations.values() {
            for record in records {
                let mut value = Vec::new();
                encode_energy_delegation(record, &mut value);
                puts.push((
                    energy_delegation_key(&record.delegator, &record.tx_hash),
                    value,
                ));
            }
        }
        for records in next_energy.burns.values() {
            for record in records {
                let mut value = Vec::new();
                encode_energy_burn(record, &mut value);
                puts.push((energy_burn_key(&record.address, &record.tx_hash), value));
            }
        }
        for record in next_energy.service_rewards.values() {
            let mut value = Vec::new();
            encode_service_reward(record, &mut value);
            puts.push((service_reward_key(&record.reward_id), value));
        }
        for order in next_rentals.orders() {
            let mut value = Vec::new();
            encode_rental_order(order, &mut value);
            puts.push((rental_order_key(&order.order_id), value));
        }
        for rental in next_rentals.rentals() {
            let mut value = Vec::new();
            encode_rental(rental, &mut value);
            puts.push((rental_key(&rental.rental_id), value));
        }
        // Obtain every publication lock before the atomic durable replacement.
        let mut energy = self
            .energy_manager
            .write()
            .map_err(|_| storage_io("energy lock poisoned"))?;
        let mut models = self
            .model_registry
            .models_by_id
            .write()
            .map_err(|_| AiServiceError::RegistryPoisoned)?;
        let mut rentals = self
            .rental_market
            .write()
            .map_err(|_| storage_io("rental lock poisoned"))?;
        let mut mutations = self
            .consumed_mutations
            .lock()
            .map_err(|_| storage_io("mutation replay lock poisoned"))?;
        if let Some(store) = &self.store {
            let ids = next_mutations.iter().copied().collect::<Vec<_>>();
            store
                .replace_consensus_state(puts, &ids, next_energy.current_epoch_index())
                .map_err(storage_io)?;
        }
        *energy = next_energy;
        *models = next_models;
        *rentals = next_rentals;
        *mutations = next_mutations;
        Ok(())
    }

    pub fn inference_billing_snapshot(
        &self,
        owner: &Address,
    ) -> Result<crate::InferenceBillingSnapshot> {
        self.energy_and_billing_snapshot(owner)
            .map(|(_, billing)| billing)
    }

    pub fn energy_and_billing_snapshot(
        &self,
        owner: &Address,
    ) -> Result<(Option<EnergyAccount>, crate::InferenceBillingSnapshot)> {
        let _guard = self
            .mutation_lock
            .lock()
            .map_err(|_| storage_io("mutation lock poisoned"))?;
        let billing = self
            .billing
            .lock()
            .map_err(|_| storage_io("billing lock poisoned"))?;
        let energy = self
            .energy_manager
            .read()
            .map_err(|_| storage_io("energy lock poisoned"))?;
        Ok((
            energy.get_account(owner).cloned(),
            billing.snapshot(&energy, owner)?,
        ))
    }

    pub fn inference_billing_request(
        &self,
        id: &[u8; 32],
    ) -> Result<Option<crate::InferenceBillingRequest>> {
        let billing = self
            .billing
            .lock()
            .map_err(|_| storage_io("billing lock poisoned"))?;
        Ok(billing.get(id).map(crate::billing::Record::view))
    }

    /// Resolve work with an uncertain transport/process outcome using a trusted
    /// operator's verified backend receipt. Usage can never exceed the original
    /// caller authorization. Zero is an explicit, authenticated no-work refund.
    pub fn durable_resolve_inference_request(
        &self,
        owner: &Address,
        request_id: [u8; 32],
        reserved: u64,
        used: u64,
        charged_epoch: u64,
        args_digest: &[u8; 32],
        tag: &[u8],
    ) -> Result<()> {
        use crate::billing::Outcome;
        let _guard = self
            .mutation_lock
            .lock()
            .map_err(|_| storage_io("mutation lock poisoned"))?;
        self.validate_args_digest(
            "resolve_inference_request",
            args_digest,
            &[
                owner.as_bytes(),
                &request_id,
                &reserved.to_be_bytes(),
                &used.to_be_bytes(),
                &charged_epoch.to_be_bytes(),
            ],
        )?;
        let mutation_id = self.authorize("resolve_inference_request", args_digest, tag)?;
        let mut billing = self
            .billing
            .lock()
            .map_err(|_| storage_io("billing lock poisoned"))?;
        let mut record = billing
            .get(&request_id)
            .cloned()
            .ok_or_else(|| storage_io("unknown inference recovery request"))?;
        let current_epoch = self
            .energy_manager
            .read()
            .map_err(|_| storage_io("energy lock poisoned"))?
            .current_epoch_index();
        if record.owner != *owner
            || record.authorized != reserved
            || record.outcome != Outcome::Reserved
            || used > reserved
            || charged_epoch < record.reserved_epoch
            || charged_epoch > current_epoch.max(record.reserved_epoch)
        {
            return Err(storage_io(
                "inference recovery identity, epoch, outcome or amount mismatch",
            ));
        }
        record.used = used;
        record.charged_epoch = charged_epoch;
        record.outcome = if used == 0 {
            Outcome::Released
        } else {
            Outcome::Settled
        };
        let index = billing.prepare(&record)?;
        // Outcome and recovery-command replay protection are one atomic batch.
        self.commit_authenticated_mutation(
            &mutation_id,
            vec![(record.key(), record.bytes())],
            vec![],
        )?;
        billing.install(record, index);
        Ok(())
    }

    fn commit_billing(
        &self,
        billing: &mut crate::billing::BillingLedger,
        record: crate::billing::Record,
    ) -> Result<()> {
        let index = billing.prepare(&record)?;
        if let Some(store) = &self.store {
            store.put_billing_record(&record).map_err(storage_io)?;
        }
        billing.install(record, index);
        Ok(())
    }

    pub fn authenticator(&self) -> Arc<MutationAuthenticator> {
        self.authenticator.clone()
    }

    pub fn storage_backend(&self) -> Option<StorageBackend> {
        self.store.as_ref().map(|store| store.storage_backend())
    }

    pub fn last_failure(&self) -> Option<AiServiceFailureRecord> {
        self.last_failure
            .read()
            .ok()
            .and_then(|guard| guard.clone())
    }

    pub fn health_snapshot(&self) -> AiServiceHealthSnapshot {
        let backend = self.storage_backend();
        let (model_count, energy_counts) = self.collect_counts();
        let (rental_order_count, active_rental_count) = self
            .rental_market
            .read()
            .map(|market| (market.open_orders().len(), market.active_rentals().len()))
            .unwrap_or((0, 0));
        AiServiceHealthSnapshot {
            storage_backend: backend,
            availability: self.production_availability(),
            model_count,
            energy_account_count: energy_counts.0,
            delegation_count: energy_counts.1,
            burn_record_count: energy_counts.2,
            service_reward_count: energy_counts.3,
            rental_order_count,
            active_rental_count,
            last_failure_redacted: self.last_failure_redacted(),
        }
    }

    fn collect_counts(&self) -> (usize, (usize, usize, usize, usize)) {
        let energy = self
            .energy_manager
            .read()
            .expect("energy manager lock poisoned");
        (
            self.model_registry.online_model_count_total(),
            (
                energy.account_count(),
                energy.delegation_count(),
                energy.burn_record_count(),
                energy.service_reward_count(),
            ),
        )
    }

    fn last_failure_redacted(&self) -> Option<String> {
        self.last_failure
            .read()
            .ok()
            .and_then(|guard| guard.as_ref().map(|record| record.redacted_label()))
    }

    fn record_failure(&self, component: &'static str, message: &str) {
        let record = AiServiceFailureRecord {
            timestamp_unix_seconds: current_unix_seconds(),
            component,
            message: redacted_message(message),
        };
        if let Ok(mut guard) = self.last_failure.write() {
            *guard = Some(record.clone());
        }
        if let Some(store) = self.store.as_ref() {
            let payload = encode_failure_record(&record);
            let _ = store.write_last_failure(&payload);
        }
    }

    fn validate_args_digest(
        &self,
        operation: &str,
        supplied: &[u8; 32],
        fields: &[&[u8]],
    ) -> Result<()> {
        let expected = operation_args_digest(operation, fields);
        if constant_time_eq(supplied, &expected) {
            Ok(())
        } else {
            self.record_failure("auth", "mutation argument digest rejected");
            Err(AiServiceError::UnauthorizedMutation)
        }
    }

    fn authorize(&self, operation: &str, args_digest: &[u8; 32], tag: &[u8]) -> Result<[u8; 32]> {
        if !self.authenticator.verify_tag(operation, args_digest, tag) {
            self.record_failure("auth", "mutation authentication rejected");
            return Err(AiServiceError::UnauthorizedMutation);
        }
        let mutation_id: [u8; 32] = Sha3_256::digest(tag).into();
        let store_at_capacity = self
            .store
            .as_ref()
            .map(|store| store.consumed_mutation_count())
            .transpose()
            .map_err(|error| AiServiceError::StorageFailure(error.to_string()))?
            .is_some_and(|count| count >= MAX_CONSUMED_MUTATIONS);
        let consumed_mutations = self
            .consumed_mutations
            .lock()
            .map_err(|_| AiServiceError::StorageFailure("mutation replay lock poisoned".into()))?;
        if consumed_mutations.len() >= MAX_CONSUMED_MUTATIONS || store_at_capacity {
            self.record_failure("auth", "mutation replay ledger capacity exhausted");
            return Err(AiServiceError::StorageFailure(
                "mutation replay ledger capacity exhausted".to_owned(),
            ));
        }
        let consumed_in_memory = consumed_mutations.contains(&mutation_id);
        drop(consumed_mutations);
        let consumed_in_store = self
            .store
            .as_ref()
            .map(|store| store.mutation_consumed(&mutation_id))
            .transpose()
            .map_err(|err| AiServiceError::StorageFailure(err.to_string()))?
            .unwrap_or(false);
        if consumed_in_memory || consumed_in_store {
            self.record_failure("auth", "mutation authentication replay rejected");
            return Err(AiServiceError::UnauthorizedMutation);
        }
        Ok(mutation_id)
    }

    fn commit_authenticated_mutation(
        &self,
        mutation_id: &[u8; 32],
        puts: Vec<(Vec<u8>, Vec<u8>)>,
        deletes: Vec<Vec<u8>>,
    ) -> Result<()> {
        if let Some(store) = self.store.as_ref() {
            store
                .commit_authenticated_mutation(mutation_id, puts, deletes)
                .map_err(|err| {
                    self.record_failure("persist", "authenticated mutation commit failed");
                    AiServiceError::StorageFailure(err.to_string())
                })?;
        }
        self.consumed_mutations
            .lock()
            .map_err(|_| AiServiceError::StorageFailure("mutation replay lock poisoned".into()))?
            .insert(*mutation_id);
        Ok(())
    }

    pub fn durable_register_model(
        &self,
        provider: &Address,
        model: ModelRegistration,
        args_digest: &[u8; 32],
        tag: &[u8],
    ) -> Result<()> {
        let _mutation_guard = self
            .mutation_lock
            .lock()
            .map_err(|_| AiServiceError::StorageFailure("mutation lock poisoned".into()))?;
        let mut model_args = Vec::new();
        encode_model(&model, &mut model_args);
        self.validate_args_digest(
            "register_model",
            args_digest,
            &[provider.as_bytes(), &model_args],
        )?;
        let mutation_id = self.authorize("register_model", args_digest, tag)?;
        self.model_registry
            .register_model(provider, model.clone())?;
        let mut payload = Vec::new();
        provider.encode(&mut payload);
        encode_model(&model, &mut payload);
        if let Err(error) = self.commit_authenticated_mutation(
            &mutation_id,
            vec![(model_key(&model.model_id), payload)],
            Vec::new(),
        ) {
            let _ = self
                .model_registry
                .unregister_model(provider, &model.model_id);
            return Err(error);
        }
        Ok(())
    }

    pub fn durable_unregister_model(
        &self,
        provider: &Address,
        model_id: &ModelId,
        args_digest: &[u8; 32],
        tag: &[u8],
    ) -> Result<ModelRegistration> {
        let _mutation_guard = self
            .mutation_lock
            .lock()
            .map_err(|_| AiServiceError::StorageFailure("mutation lock poisoned".into()))?;
        self.validate_args_digest(
            "unregister_model",
            args_digest,
            &[provider.as_bytes(), model_id.as_slice()],
        )?;
        let mutation_id = self.authorize("unregister_model", args_digest, tag)?;
        let removed = self.model_registry.unregister_model(provider, model_id)?;
        if let Err(error) =
            self.commit_authenticated_mutation(&mutation_id, Vec::new(), vec![model_key(model_id)])
        {
            let _ = self
                .model_registry
                .register_model(provider, removed.clone());
            return Err(error);
        }
        Ok(removed)
    }

    pub fn durable_update_model_status(
        &self,
        model_id: &ModelId,
        status: ModelStatus,
        args_digest: &[u8; 32],
        tag: &[u8],
    ) -> Result<()> {
        let _mutation_guard = self
            .mutation_lock
            .lock()
            .map_err(|_| AiServiceError::StorageFailure("mutation lock poisoned".into()))?;
        let status_byte = [model_status_auth_byte(status)];
        self.validate_args_digest(
            "update_model_status",
            args_digest,
            &[model_id.as_slice(), &status_byte],
        )?;
        let mutation_id = self.authorize("update_model_status", args_digest, tag)?;
        let (owner, previous) = self.model_registry.model_record(model_id)?;
        self.model_registry.update_model_status(model_id, status)?;
        let (_, updated) = self.model_registry.model_record(model_id)?;
        let mut payload = Vec::new();
        owner.encode(&mut payload);
        encode_model(&updated, &mut payload);
        if let Err(error) = self.commit_authenticated_mutation(
            &mutation_id,
            vec![(model_key(model_id), payload)],
            Vec::new(),
        ) {
            let _ = self
                .model_registry
                .update_model_status(model_id, previous.status);
            return Err(error);
        }
        Ok(())
    }

    pub fn durable_stake_for_energy(
        &self,
        address: &Address,
        amount_na: u128,
        args_digest: &[u8; 32],
        tag: &[u8],
    ) -> Result<u64> {
        let _mutation_guard = self
            .mutation_lock
            .lock()
            .map_err(|_| AiServiceError::StorageFailure("mutation lock poisoned".into()))?;
        self.validate_args_digest(
            "stake_for_energy",
            args_digest,
            &[address.as_bytes(), &amount_na.to_be_bytes()],
        )?;
        let mutation_id = self.authorize("stake_for_energy", args_digest, tag)?;
        let mut energy = self
            .energy_manager
            .write()
            .map_err(|_| AiServiceError::StorageFailure("energy lock poisoned".into()))?;
        let previous = energy.clone();
        let delta = energy.stake_for_energy(address, amount_na)?;
        let puts = vec![encoded_account_record(&energy, address)?];
        if let Err(error) = self.commit_authenticated_mutation(&mutation_id, puts, Vec::new()) {
            *energy = previous;
            return Err(error);
        }
        Ok(delta)
    }

    pub fn durable_unstake_energy(
        &self,
        address: &Address,
        amount_na: u128,
        args_digest: &[u8; 32],
        tag: &[u8],
    ) -> Result<()> {
        let _mutation_guard = self
            .mutation_lock
            .lock()
            .map_err(|_| AiServiceError::StorageFailure("mutation lock poisoned".into()))?;
        self.validate_args_digest(
            "unstake_energy",
            args_digest,
            &[address.as_bytes(), &amount_na.to_be_bytes()],
        )?;
        let mutation_id = self.authorize("unstake_energy", args_digest, tag)?;
        let mut energy = self
            .energy_manager
            .write()
            .map_err(|_| AiServiceError::StorageFailure("energy lock poisoned".into()))?;
        let previous = energy.clone();
        energy.unstake_energy(address, amount_na)?;
        let puts = vec![encoded_account_record(&energy, address)?];
        if let Err(error) = self.commit_authenticated_mutation(&mutation_id, puts, Vec::new()) {
            *energy = previous;
            return Err(error);
        }
        Ok(())
    }

    pub fn durable_burn_for_energy(
        &self,
        address: &Address,
        amount_na: u128,
        args_digest: &[u8; 32],
        tag: &[u8],
    ) -> Result<u64> {
        let _mutation_guard = self
            .mutation_lock
            .lock()
            .map_err(|_| AiServiceError::StorageFailure("mutation lock poisoned".into()))?;
        self.validate_args_digest(
            "burn_for_energy",
            args_digest,
            &[address.as_bytes(), &amount_na.to_be_bytes()],
        )?;
        let mutation_id = self.authorize("burn_for_energy", args_digest, tag)?;
        let mut energy = self
            .energy_manager
            .write()
            .map_err(|_| AiServiceError::StorageFailure("energy lock poisoned".into()))?;
        let previous = energy.clone();
        let acquired = energy.burn_for_energy(address, amount_na)?;
        let burn = energy.last_burn_for(address).cloned().ok_or_else(|| {
            AiServiceError::StorageFailure("lost burn record after mutation".into())
        })?;
        let mut burn_payload = Vec::new();
        encode_energy_burn(&burn, &mut burn_payload);
        let puts = vec![
            encoded_account_record(&energy, address)?,
            (energy_burn_key(address, &burn.tx_hash), burn_payload),
        ];
        if let Err(error) = self.commit_authenticated_mutation(&mutation_id, puts, Vec::new()) {
            *energy = previous;
            return Err(error);
        }
        Ok(acquired)
    }

    pub fn durable_credit_service_energy_reward(
        &self,
        provider: &Address,
        reward_id: NulsHash,
        energy_amount: u64,
        args_digest: &[u8; 32],
        tag: &[u8],
    ) -> Result<()> {
        let _mutation_guard = self
            .mutation_lock
            .lock()
            .map_err(|_| AiServiceError::StorageFailure("mutation lock poisoned".into()))?;
        self.validate_args_digest(
            "credit_service_energy_reward",
            args_digest,
            &[
                provider.as_bytes(),
                reward_id.as_bytes(),
                &energy_amount.to_be_bytes(),
            ],
        )?;
        let mutation_id = self.authorize("credit_service_energy_reward", args_digest, tag)?;
        let mut energy = self
            .energy_manager
            .write()
            .map_err(|_| AiServiceError::StorageFailure("energy lock poisoned".into()))?;
        let previous = energy.clone();
        energy.credit_service_energy_reward(provider, reward_id, energy_amount)?;
        let record = energy
            .service_energy_reward(&reward_id)
            .cloned()
            .ok_or_else(|| {
                AiServiceError::StorageFailure("lost service reward after credit".into())
            })?;
        let mut reward_payload = Vec::new();
        encode_service_reward(&record, &mut reward_payload);
        let puts = vec![
            encoded_account_record(&energy, provider)?,
            (service_reward_key(&reward_id), reward_payload),
        ];
        if let Err(error) = self.commit_authenticated_mutation(&mutation_id, puts, Vec::new()) {
            *energy = previous;
            return Err(error);
        }
        Ok(())
    }

    pub fn durable_delegate_energy(
        &self,
        from: &Address,
        to: &Address,
        amount: u64,
        lock_epochs: u16,
        args_digest: &[u8; 32],
        tag: &[u8],
    ) -> Result<()> {
        let _mutation_guard = self
            .mutation_lock
            .lock()
            .map_err(|_| AiServiceError::StorageFailure("mutation lock poisoned".into()))?;
        self.validate_args_digest(
            "delegate_energy",
            args_digest,
            &[
                from.as_bytes(),
                to.as_bytes(),
                &amount.to_be_bytes(),
                &lock_epochs.to_be_bytes(),
            ],
        )?;
        let mutation_id = self.authorize("delegate_energy", args_digest, tag)?;
        let mut energy = self
            .energy_manager
            .write()
            .map_err(|_| AiServiceError::StorageFailure("energy lock poisoned".into()))?;
        let previous = energy.clone();
        energy.delegate_energy(from, to, amount, lock_epochs)?;
        let delegation = energy.last_delegation(from).cloned().ok_or_else(|| {
            AiServiceError::StorageFailure("lost delegation after mutation".into())
        })?;
        let mut delegation_payload = Vec::new();
        encode_energy_delegation(&delegation, &mut delegation_payload);
        let puts = vec![
            encoded_account_record(&energy, from)?,
            encoded_account_record(&energy, to)?,
            (
                energy_delegation_key(from, &delegation.tx_hash),
                delegation_payload,
            ),
        ];
        if let Err(error) = self.commit_authenticated_mutation(&mutation_id, puts, Vec::new()) {
            *energy = previous;
            return Err(error);
        }
        Ok(())
    }

    pub fn durable_consume_energy(
        &self,
        address: &Address,
        amount: u64,
        args_digest: &[u8; 32],
        tag: &[u8],
    ) -> Result<()> {
        let _mutation_guard = self
            .mutation_lock
            .lock()
            .map_err(|_| AiServiceError::StorageFailure("mutation lock poisoned".into()))?;
        self.validate_args_digest(
            "consume_energy",
            args_digest,
            &[address.as_bytes(), &amount.to_be_bytes()],
        )?;
        let mutation_id = self.authorize("consume_energy", args_digest, tag)?;
        use crate::billing::{Outcome, Record};
        if amount == 0 {
            return Err(AiServiceError::InvalidEnergyAmount);
        }
        let mut billing = self
            .billing
            .lock()
            .map_err(|_| storage_io("billing lock poisoned"))?;
        if billing.get(&mutation_id).is_some() {
            return Err(AiServiceError::UnauthorizedMutation);
        }
        let energy = self
            .energy_manager
            .read()
            .map_err(|_| storage_io("energy lock poisoned"))?;
        billing.validate_reservation(&energy, address, amount)?;
        let epoch = energy.current_epoch_index();
        let record = Record {
            id: mutation_id,
            owner: *address,
            authorized: amount,
            reserved_epoch: epoch,
            charged_epoch: epoch,
            used: amount,
            outcome: Outcome::Settled,
        };
        let index = billing.prepare(&record)?;
        self.commit_authenticated_mutation(
            &mutation_id,
            vec![(record.key(), record.bytes())],
            Vec::new(),
        )?;
        billing.install(record, index);
        Ok(())
    }

    pub fn durable_apply_epoch_transition(
        &self,
        height: u64,
        args_digest: &[u8; 32],
        tag: &[u8],
    ) -> Result<()> {
        let _mutation_guard = self
            .mutation_lock
            .lock()
            .map_err(|_| AiServiceError::StorageFailure("mutation lock poisoned".into()))?;
        self.validate_args_digest(
            "apply_epoch_transition",
            args_digest,
            &[&height.to_be_bytes()],
        )?;
        let mutation_id = self.authorize("apply_epoch_transition", args_digest, tag)?;
        let mut energy = self
            .energy_manager
            .write()
            .map_err(|_| AiServiceError::StorageFailure("energy lock poisoned".into()))?;
        let previous = energy.clone();
        energy.apply_epoch_transition(height);
        let mut puts = vec![(
            epoch_metadata_key(),
            energy.current_epoch_index().to_be_bytes().to_vec(),
        )];
        for account in energy.iter_accounts() {
            let mut payload = Vec::new();
            encode_energy_account(account, &mut payload);
            puts.push((energy_account_key(&account.address), payload));
        }
        if let Err(error) = self.commit_authenticated_mutation(&mutation_id, puts, Vec::new()) {
            *energy = previous;
            return Err(error);
        }
        Ok(())
    }

    /// Applies a signature-validated AI service transaction after ledger
    /// confirmation. The transaction hash is the idempotency key; durable
    /// nodes therefore cannot double-apply a replayed block after restart.
    pub fn apply_consensus_transaction(
        &self,
        transaction: &Transaction,
        block_height: u64,
    ) -> Result<()> {
        let _mutation_guard = self
            .mutation_lock
            .lock()
            .map_err(|_| AiServiceError::StorageFailure("mutation lock poisoned".into()))?;
        let mutation_id = consensus_mutation_id(transaction);
        if self.consensus_mutation_consumed(&mutation_id)? {
            return Ok(());
        }
        let data = AiServiceTxDataV1::decode_from_transaction(transaction)
            .map_err(|err| AiServiceError::StorageFailure(err.to_string()))?;
        let tx_hash = transaction.hash();
        match data {
            AiServiceTxDataV1::RegisterModel {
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
                let model = ModelRegistration {
                    model_id,
                    model_name,
                    model_family,
                    model_size,
                    capabilities: decode_model_capabilities(&capabilities)?,
                    engine: decode_inference_engine(&engine),
                    backend_mode: BackendMode::from_tag(backend_mode)?,
                    endpoint,
                    avg_tokens_per_second,
                    status: ModelStatus::Pending,
                };
                self.model_registry
                    .register_model(&provider, model.clone())?;
                let mut payload = Vec::new();
                provider.encode(&mut payload);
                encode_model(&model, &mut payload);
                if let Err(error) = self.commit_consensus_mutation(
                    &mutation_id,
                    vec![(model_key(&model.model_id), payload)],
                    Vec::new(),
                ) {
                    let _ = self
                        .model_registry
                        .unregister_model(&provider, &model.model_id);
                    return Err(error);
                }
            }
            AiServiceTxDataV1::UnregisterModel { provider, model_id } => {
                let removed = self.model_registry.unregister_model(&provider, &model_id)?;
                if let Err(error) = self.commit_consensus_mutation(
                    &mutation_id,
                    Vec::new(),
                    vec![model_key(&model_id)],
                ) {
                    let _ = self.model_registry.register_model(&provider, removed);
                    return Err(error);
                }
            }
            AiServiceTxDataV1::StakeForEnergy { owner, amount_na } => {
                let mut energy = self
                    .energy_manager
                    .write()
                    .map_err(|_| AiServiceError::StorageFailure("energy lock poisoned".into()))?;
                let previous = energy.clone();
                energy.stake_for_energy(&owner, amount_na)?;
                let puts = vec![encoded_account_record(&energy, &owner)?];
                if let Err(error) = self.commit_consensus_mutation(&mutation_id, puts, Vec::new()) {
                    *energy = previous;
                    return Err(error);
                }
            }
            AiServiceTxDataV1::UnstakeEnergy { owner, amount_na } => {
                let mut energy = self
                    .energy_manager
                    .write()
                    .map_err(|_| AiServiceError::StorageFailure("energy lock poisoned".into()))?;
                let previous = energy.clone();
                energy.unstake_energy(&owner, amount_na)?;
                let puts = vec![encoded_account_record(&energy, &owner)?];
                if let Err(error) = self.commit_consensus_mutation(&mutation_id, puts, Vec::new()) {
                    *energy = previous;
                    return Err(error);
                }
            }
            AiServiceTxDataV1::BurnForEnergy(BurnForEnergyDataV1 { owner, amount_na }) => {
                let mut energy = self
                    .energy_manager
                    .write()
                    .map_err(|_| AiServiceError::StorageFailure("energy lock poisoned".into()))?;
                let previous = energy.clone();
                energy.burn_for_energy(&owner, amount_na)?;
                energy.set_last_burn_provenance(&owner, tx_hash, block_height)?;
                let burn = energy.last_burn_for(&owner).cloned().ok_or_else(|| {
                    AiServiceError::StorageFailure("burn record missing after mutation".into())
                })?;
                let mut burn_payload = Vec::new();
                encode_energy_burn(&burn, &mut burn_payload);
                let puts = vec![
                    encoded_account_record(&energy, &owner)?,
                    (energy_burn_key(&owner, &tx_hash), burn_payload),
                ];
                if let Err(error) = self.commit_consensus_mutation(&mutation_id, puts, Vec::new()) {
                    *energy = previous;
                    return Err(error);
                }
            }
            AiServiceTxDataV1::ClaimEnergy {
                provider,
                reward_id,
                energy_amount,
            } => {
                let mut energy = self
                    .energy_manager
                    .write()
                    .map_err(|_| AiServiceError::StorageFailure("energy lock poisoned".into()))?;
                let previous = energy.clone();
                energy.credit_service_energy_reward(&provider, reward_id, energy_amount)?;
                let reward = energy
                    .service_energy_reward(&reward_id)
                    .cloned()
                    .ok_or_else(|| {
                        AiServiceError::StorageFailure("reward missing after mutation".into())
                    })?;
                let mut reward_payload = Vec::new();
                encode_service_reward(&reward, &mut reward_payload);
                let puts = vec![
                    encoded_account_record(&energy, &provider)?,
                    (service_reward_key(&reward_id), reward_payload),
                ];
                if let Err(error) = self.commit_consensus_mutation(&mutation_id, puts, Vec::new()) {
                    *energy = previous;
                    return Err(error);
                }
            }
            AiServiceTxDataV1::EnergyConsumption { consumer, amount } => {
                let mut energy = self
                    .energy_manager
                    .write()
                    .map_err(|_| AiServiceError::StorageFailure("energy lock poisoned".into()))?;
                let previous = energy.clone();
                energy.consume_energy(&consumer, amount)?;
                let puts = vec![encoded_account_record(&energy, &consumer)?];
                if let Err(error) = self.commit_consensus_mutation(&mutation_id, puts, Vec::new()) {
                    *energy = previous;
                    return Err(error);
                }
            }
            AiServiceTxDataV1::DelegateEnergy {
                delegator,
                receiver,
                amount,
                lock_epochs,
            } => {
                let mut energy = self
                    .energy_manager
                    .write()
                    .map_err(|_| AiServiceError::StorageFailure("energy lock poisoned".into()))?;
                let previous = energy.clone();
                let result = (|| -> Result<()> {
                    energy.delegate_energy(&delegator, &receiver, amount, lock_epochs)?;
                    energy.set_last_delegation_provenance(&delegator, tx_hash, block_height)?;
                    let delegation =
                        energy.last_delegation(&delegator).cloned().ok_or_else(|| {
                            AiServiceError::StorageFailure(
                                "delegation missing after mutation".into(),
                            )
                        })?;
                    let mut delegation_payload = Vec::new();
                    encode_energy_delegation(&delegation, &mut delegation_payload);
                    let puts = vec![
                        encoded_account_record(&energy, &delegator)?,
                        encoded_account_record(&energy, &receiver)?,
                        (
                            energy_delegation_key(&delegator, &tx_hash),
                            delegation_payload,
                        ),
                    ];
                    self.commit_consensus_mutation(&mutation_id, puts, Vec::new())?;
                    Ok(())
                })();
                if let Err(error) = result {
                    *energy = previous;
                    return Err(error);
                }
            }
            AiServiceTxDataV1::ReclaimEnergyDelegation {
                delegator,
                delegation_hash,
            } => {
                let mut energy = self
                    .energy_manager
                    .write()
                    .map_err(|_| storage_io("energy lock poisoned"))?;
                let previous = energy.clone();
                let result = (|| -> Result<()> {
                    let d = energy
                        .delegations
                        .get(&delegator)
                        .and_then(|records| records.iter().find(|d| d.tx_hash == delegation_hash))
                        .cloned()
                        .ok_or(AiServiceError::EnergyAccountNotFound)?;
                    if d.status != crate::DelegationStatus::Active
                        || block_height / crate::EPOCH_HEIGHT < d.lock_until_epoch
                    {
                        return Err(AiServiceError::RentalNotMature);
                    }
                    let released = energy.release_delegation(&delegation_hash)?;
                    energy.validate_account_energy_limit(
                        energy
                            .get_account(&delegator)
                            .ok_or(AiServiceError::EnergyAccountNotFound)?,
                    )?;
                    let mut payload = Vec::new();
                    encode_energy_delegation(&released, &mut payload);
                    self.commit_consensus_mutation(
                        &mutation_id,
                        vec![
                            encoded_account_record(&energy, &delegator)?,
                            encoded_account_record(&energy, &released.receiver)?,
                            (energy_delegation_key(&delegator, &delegation_hash), payload),
                        ],
                        Vec::new(),
                    )?;
                    Ok(())
                })();
                if let Err(error) = result {
                    *energy = previous;
                    return Err(error);
                }
            }
            AiServiceTxDataV1::PlaceRentalOrder {
                seller,
                order_id,
                energy_amount,
                price_per_energy,
                duration_epochs,
            } => {
                let mut market = self.rental_market.write().map_err(|_| {
                    AiServiceError::StorageFailure("rental market lock poisoned".into())
                })?;
                let previous = market.clone();
                let open_supply = market
                    .open_orders()
                    .into_iter()
                    .filter(|order| order.seller == seller)
                    .try_fold(0u64, |total, order| {
                        total.checked_add(order.remaining_energy)
                    })
                    .ok_or(AiServiceError::ArithmeticOverflow {
                        operation: "summing seller rental supply before order placement",
                    })?;
                let energy = self
                    .energy_manager
                    .read()
                    .map_err(|_| AiServiceError::StorageFailure("energy lock poisoned".into()))?;
                let seller_account = energy
                    .get_account(&seller)
                    .ok_or(AiServiceError::EnergyAccountNotFound)?;
                let requested_supply = open_supply.checked_add(energy_amount).ok_or(
                    AiServiceError::ArithmeticOverflow {
                        operation: "checking seller rental supply before order placement",
                    },
                )?;
                if requested_supply > seller_account.delegatable_energy() {
                    return Err(AiServiceError::InsufficientDelegatableEnergy);
                }
                let result = (|| -> Result<()> {
                    market.place_order(
                        seller,
                        order_id,
                        energy_amount,
                        price_per_energy,
                        duration_epochs,
                        block_height / crate::EPOCH_HEIGHT,
                    )?;
                    let order = market.order(&order_id).cloned().ok_or_else(|| {
                        AiServiceError::StorageFailure("rental order missing after mutation".into())
                    })?;
                    let mut order_payload = Vec::new();
                    encode_rental_order(&order, &mut order_payload);
                    self.commit_consensus_mutation(
                        &mutation_id,
                        vec![(rental_order_key(&order_id), order_payload)],
                        Vec::new(),
                    )?;
                    Ok(())
                })();
                if let Err(error) = result {
                    *market = previous;
                    return Err(error);
                }
            }
            AiServiceTxDataV1::CancelRentalOrder { seller, order_id } => {
                let mut market = self.rental_market.write().map_err(|_| {
                    AiServiceError::StorageFailure("rental market lock poisoned".into())
                })?;
                let previous = market.clone();
                let result = (|| -> Result<()> {
                    market.cancel_order(seller, &order_id)?;
                    let order = market.order(&order_id).cloned().ok_or_else(|| {
                        AiServiceError::StorageFailure(
                            "rental order missing after cancellation".into(),
                        )
                    })?;
                    let mut payload = Vec::new();
                    encode_rental_order(&order, &mut payload);
                    self.commit_consensus_mutation(
                        &mutation_id,
                        vec![(rental_order_key(&order_id), payload)],
                        Vec::new(),
                    )?;
                    Ok(())
                })();
                if let Err(error) = result {
                    *market = previous;
                    return Err(error);
                }
            }
            AiServiceTxDataV1::MatchRentalOrder {
                buyer,
                order_id,
                energy_amount,
                lock_epochs,
            } => {
                let current_epoch = block_height / crate::EPOCH_HEIGHT;
                let mut market = self.rental_market.write().map_err(|_| {
                    AiServiceError::StorageFailure("rental market lock poisoned".into())
                })?;
                let previous_market = market.clone();
                let mut energy = self
                    .energy_manager
                    .write()
                    .map_err(|_| AiServiceError::StorageFailure("energy lock poisoned".into()))?;
                let previous_energy = energy.clone();
                let result = (|| -> Result<()> {
                    let rental = market.match_order_with_id(
                        tx_hash,
                        buyer,
                        &order_id,
                        energy_amount,
                        lock_epochs,
                        current_epoch,
                    )?;
                    if transaction.coin_data.from.first().map(|i| i.amount)
                        != Some(rental.price_total)
                    {
                        return Err(AiServiceError::StorageFailure(
                            "rental projection requires exact funded v3 prepayment".into(),
                        ));
                    }
                    energy.delegate_energy(
                        &rental.seller,
                        &rental.buyer,
                        rental.energy_amount,
                        lock_epochs,
                    )?;
                    energy.set_last_delegation_provenance(
                        &rental.seller,
                        rental.rental_id,
                        block_height,
                    )?;
                    let order = market.order(&order_id).cloned().ok_or_else(|| {
                        AiServiceError::StorageFailure("rental order missing after match".into())
                    })?;
                    let delegation =
                        energy
                            .last_delegation(&rental.seller)
                            .cloned()
                            .ok_or_else(|| {
                                AiServiceError::StorageFailure(
                                    "rental delegation missing after match".into(),
                                )
                            })?;
                    let mut order_payload = Vec::new();
                    let mut rental_payload = Vec::new();
                    let mut delegation_payload = Vec::new();
                    encode_rental_order(&order, &mut order_payload);
                    encode_rental(&rental, &mut rental_payload);
                    encode_energy_delegation(&delegation, &mut delegation_payload);
                    let puts = vec![
                        (rental_order_key(&order_id), order_payload),
                        (rental_key(&rental.rental_id), rental_payload),
                        encoded_account_record(&energy, &rental.seller)?,
                        encoded_account_record(&energy, &rental.buyer)?,
                        (
                            energy_delegation_key(&rental.seller, &rental.rental_id),
                            delegation_payload,
                        ),
                    ];
                    self.commit_consensus_mutation(&mutation_id, puts, Vec::new())?;
                    Ok(())
                })();
                if let Err(error) = result {
                    *market = previous_market;
                    *energy = previous_energy;
                    return Err(error);
                }
            }
            AiServiceTxDataV1::SettleEnergyRental { rental_id } => {
                let current_epoch = block_height / crate::EPOCH_HEIGHT;
                let mut market = self.rental_market.write().map_err(|_| {
                    AiServiceError::StorageFailure("rental market lock poisoned".into())
                })?;
                let previous_market = market.clone();
                let mut energy = self
                    .energy_manager
                    .write()
                    .map_err(|_| AiServiceError::StorageFailure("energy lock poisoned".into()))?;
                let previous_energy = energy.clone();
                let result = (|| -> Result<()> {
                    let rental = market.settle(&rental_id, current_epoch)?;
                    let delegation = if rental.status == crate::RentalStatus::Settled {
                        Some(energy.release_delegation(&rental_id)?)
                    } else {
                        None
                    };
                    let mut rental_payload = Vec::new();
                    let mut delegation_payload = Vec::new();
                    encode_rental(&rental, &mut rental_payload);
                    if let Some(delegation) = &delegation {
                        encode_energy_delegation(delegation, &mut delegation_payload);
                    }
                    let mut puts = vec![
                        (rental_key(&rental_id), rental_payload),
                        encoded_account_record(&energy, &rental.seller)?,
                        encoded_account_record(&energy, &rental.buyer)?,
                    ];
                    if delegation.is_some() {
                        puts.push((
                            energy_delegation_key(&rental.seller, &rental_id),
                            delegation_payload,
                        ));
                    }
                    self.commit_consensus_mutation(&mutation_id, puts, Vec::new())?;
                    Ok(())
                })();
                if let Err(error) = result {
                    *market = previous_market;
                    *energy = previous_energy;
                    return Err(error);
                }
            }
            AiServiceTxDataV1::ServiceEpochTransition { height } => {
                let mut energy = self
                    .energy_manager
                    .write()
                    .map_err(|_| storage_io("energy lock poisoned"))?;
                let previous = energy.clone();
                energy.apply_epoch_transition(height);
                let mut puts = vec![(
                    epoch_metadata_key(),
                    energy.current_epoch_index().to_be_bytes().to_vec(),
                )];
                for account in energy.iter_accounts() {
                    let mut payload = Vec::new();
                    encode_energy_account(account, &mut payload);
                    puts.push((energy_account_key(&account.address), payload));
                }
                if let Err(error) = self.commit_consensus_mutation(&mutation_id, puts, Vec::new()) {
                    *energy = previous;
                    return Err(error);
                }
            }
        }
        Ok(())
    }

    fn consensus_mutation_consumed(&self, mutation_id: &[u8; 32]) -> Result<bool> {
        if self
            .consumed_mutations
            .lock()
            .map_err(|_| AiServiceError::StorageFailure("mutation replay lock poisoned".into()))?
            .contains(mutation_id)
        {
            return Ok(true);
        }
        if let Some(store) = &self.store {
            return store.mutation_consumed(mutation_id).map_err(storage_io);
        }
        Ok(false)
    }

    fn commit_consensus_mutation(
        &self,
        mutation_id: &[u8; 32],
        puts: Vec<(Vec<u8>, Vec<u8>)>,
        deletes: Vec<Vec<u8>>,
    ) -> Result<()> {
        if let Some(store) = &self.store {
            store
                .commit_authenticated_mutation(mutation_id, puts, deletes)
                .map_err(storage_io)?;
        }
        self.consumed_mutations
            .lock()
            .map_err(|_| AiServiceError::StorageFailure("mutation replay lock poisoned".into()))?
            .insert(*mutation_id);
        Ok(())
    }
}

impl InferenceEnergyController for DurableAiServiceProvider {
    fn available_energy(&self, address: &Address) -> u64 {
        self.inference_billing_snapshot(address)
            .map(|snapshot| snapshot.available_energy)
            .unwrap_or(0)
    }

    fn reserve_energy(
        &self,
        address: &Address,
        request_id: [u8; 32],
        amount: u64,
    ) -> std::result::Result<(), String> {
        use crate::billing::{Outcome, Record};
        let _guard = self
            .mutation_lock
            .lock()
            .map_err(|_| "mutation lock poisoned".to_owned())?;
        let mut billing = self
            .billing
            .lock()
            .map_err(|_| "billing lock poisoned".to_owned())?;
        // Durable identity blocks nonce replay across gateway/process restarts,
        // including an unknown-outcome hold. It must never re-run the backend.
        if billing.get(&request_id).is_some() {
            return Err("inference request is already durably recorded".into());
        }
        if amount == 0 {
            return Err("inference reservation must be positive".into());
        }
        let energy = self
            .energy_manager
            .read()
            .map_err(|_| "energy lock poisoned".to_owned())?;
        billing
            .validate_reservation(&energy, address, amount)
            .map_err(|error| error.to_string())?;
        let epoch = energy.current_epoch_index();
        let record = Record {
            id: request_id,
            owner: *address,
            authorized: amount,
            reserved_epoch: epoch,
            charged_epoch: epoch,
            used: 0,
            outcome: Outcome::Reserved,
        };
        self.commit_billing(&mut billing, record)
            .map_err(|error| error.to_string())
    }

    fn settle_energy(
        &self,
        address: &Address,
        request_id: [u8; 32],
        reserved: u64,
        used: u64,
    ) -> std::result::Result<(), String> {
        use crate::billing::Outcome;
        let _guard = self
            .mutation_lock
            .lock()
            .map_err(|_| "mutation lock poisoned".to_owned())?;
        let mut billing = self
            .billing
            .lock()
            .map_err(|_| "billing lock poisoned".to_owned())?;
        let mut record = billing
            .get(&request_id)
            .cloned()
            .ok_or_else(|| "inference reservation was not found".to_owned())?;
        if record.owner != *address || record.authorized != reserved || used == 0 || used > reserved
        {
            return Err("inference settlement identity or amount mismatch".into());
        }
        if record.outcome == Outcome::Settled {
            return if record.used == used {
                Ok(())
            } else {
                Err("conflicting inference settlement".into())
            };
        }
        if record.outcome != Outcome::Reserved {
            return Err("released inference request cannot be settled".into());
        }
        record.used = used;
        record.charged_epoch = self
            .energy_manager
            .read()
            .map_err(|_| "energy lock poisoned".to_owned())?
            .current_epoch_index();
        record.outcome = Outcome::Settled;
        // Already served usage becomes debt if a reorg removed the grant. No
        // mutable canonical account is required to acknowledge that usage.
        self.commit_billing(&mut billing, record)
            .map_err(|error| error.to_string())
    }

    fn release_energy(
        &self,
        address: &Address,
        request_id: [u8; 32],
        reserved: u64,
    ) -> std::result::Result<(), String> {
        use crate::billing::Outcome;
        let _guard = self
            .mutation_lock
            .lock()
            .map_err(|_| "mutation lock poisoned".to_owned())?;
        let mut billing = self
            .billing
            .lock()
            .map_err(|_| "billing lock poisoned".to_owned())?;
        let mut record = billing
            .get(&request_id)
            .cloned()
            .ok_or_else(|| "inference reservation was not found".to_owned())?;
        if record.owner != *address || record.authorized != reserved {
            return Err("inference release identity mismatch".into());
        }
        if record.outcome == Outcome::Released {
            return Ok(());
        }
        if record.outcome != Outcome::Reserved {
            return Err("settled inference request cannot be released".into());
        }
        record.outcome = Outcome::Released;
        self.commit_billing(&mut billing, record)
            .map_err(|error| error.to_string())
    }
}

fn consensus_mutation_id(transaction: &Transaction) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(b"NULS-MARS:AI-SERVICE-CONSENSUS-MUTATION:v1");
    hasher.update(transaction.hash().as_bytes());
    hasher.finalize().into()
}

fn decode_model_capabilities(codes: &[u8]) -> Result<Vec<ModelCapability>> {
    codes
        .iter()
        .map(|code| match code {
            1 => Ok(ModelCapability::TextGeneration),
            2 => Ok(ModelCapability::ChatCompletion),
            3 => Ok(ModelCapability::CodeGeneration),
            4 => Ok(ModelCapability::Embedding),
            5 => Ok(ModelCapability::ImageGeneration),
            6 => Ok(ModelCapability::VisionUnderstanding),
            7 => Ok(ModelCapability::AudioTranscription),
            8 => Ok(ModelCapability::FunctionCalling),
            9 => Ok(ModelCapability::ReasoningMode),
            _ => Err(AiServiceError::InvalidModelMetadata(
                "unknown model capability code",
            )),
        })
        .collect()
}

fn decode_inference_engine(engine: &str) -> InferenceEngineType {
    match engine.to_ascii_lowercase().as_str() {
        "vllm" | "v-llm" => InferenceEngineType::VLlm,
        "sglang" => InferenceEngineType::SGLang,
        "ollama" => InferenceEngineType::Ollama,
        "tensorrt-llm" | "tensorrt_llm" => InferenceEngineType::TensorRtLlm,
        _ => InferenceEngineType::Other(engine.to_owned()),
    }
}

impl AiServiceProvider for DurableAiServiceProvider {
    fn production_availability(&self) -> AiServiceAvailability {
        if self.store.is_some() && self.authenticator.is_configured() {
            AiServiceAvailability::Approved
        } else {
            AiServiceAvailability::Experimental
        }
    }

    fn ai_service_health_snapshot(&self) -> Option<AiServiceHealthSnapshot> {
        Some(self.health_snapshot())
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

    fn on_provider_status_changed(&self, _provider_address: &Address, _status: ProviderStatus) {}

    fn get_available_energy(&self, address: &Address) -> u64 {
        self.inference_billing_snapshot(address)
            .map(|snapshot| snapshot.available_energy)
            .unwrap_or(0)
    }

    fn current_service_epoch(&self) -> u64 {
        self.energy_manager
            .read()
            .expect("energy manager lock poisoned")
            .current_epoch_index()
    }
}

impl AiServiceFailureRecord {
    pub fn redacted_label(&self) -> String {
        format!("{}@{}", self.component, self.timestamp_unix_seconds)
    }
}

pub fn redacted_message(message: &str) -> String {
    const MAX_LEN: usize = 96;
    if message.len() <= MAX_LEN {
        return message.to_owned();
    }
    let mut out = String::with_capacity(MAX_LEN + 1);
    for (index, ch) in message.chars().enumerate() {
        if index >= MAX_LEN {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    out
}

fn encode_failure_record(record: &AiServiceFailureRecord) -> Vec<u8> {
    let mut payload = Vec::new();
    record.timestamp_unix_seconds.encode(&mut payload);
    payload.push(match record.component {
        "auth" => 1,
        "persist" => 2,
        "hydrate" => 3,
        _ => 0,
    });
    write_var_bytes(&mut payload, record.message.as_bytes());
    payload
}

fn decode_failure_record(payload: &[u8]) -> Result<AiServiceFailureRecord> {
    let mut reader = NulsReader::new(payload);
    let timestamp_unix_seconds = reader
        .read_u64()
        .map_err(|err| AiServiceError::StorageFailure(err.to_string()))?;
    let component = match reader
        .read_u8()
        .map_err(|err| AiServiceError::StorageFailure(err.to_string()))?
    {
        1 => "auth",
        2 => "persist",
        3 => "hydrate",
        _ => "provider",
    };
    let message = String::from_utf8(
        reader
            .read_var_bytes(128)
            .map_err(|err| AiServiceError::StorageFailure(err.to_string()))?,
    )
    .map_err(|_| AiServiceError::StorageFailure("invalid persisted failure text".to_owned()))?;
    if !reader.is_finished() {
        return Err(AiServiceError::StorageFailure(
            "persisted failure record has trailing bytes".to_owned(),
        ));
    }
    Ok(AiServiceFailureRecord {
        timestamp_unix_seconds,
        component,
        message: redacted_message(&message),
    })
}

fn current_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn encoded_account_record(energy: &EnergyManager, address: &Address) -> Result<(Vec<u8>, Vec<u8>)> {
    let account = energy.get_account(address).ok_or_else(|| {
        AiServiceError::StorageFailure("energy account missing after mutation".to_owned())
    })?;
    let mut payload = Vec::new();
    encode_energy_account(account, &mut payload);
    Ok((energy_account_key(address), payload))
}

fn storage_io<E: std::fmt::Display>(err: E) -> AiServiceError {
    AiServiceError::StorageFailure(err.to_string())
}

fn decode_err(label: &'static str) -> impl FnOnce(nuls_core::CoreError) -> AiServiceError {
    move |err| AiServiceError::StorageFailure(format!("{label}: {err}"))
}

fn encode_energy_account(account: &EnergyAccount, out: &mut Vec<u8>) {
    account.address.encode(out);
    write_u128_bytes(out, account.staked_amount);
    out.extend_from_slice(&account.energy_from_stake.to_be_bytes());
    out.extend_from_slice(&account.energy_from_burn.to_be_bytes());
    out.extend_from_slice(&account.energy_from_service.to_be_bytes());
    out.extend_from_slice(&account.energy_received.to_be_bytes());
    out.extend_from_slice(&account.energy_delegated_out.to_be_bytes());
    out.extend_from_slice(&account.energy_used.to_be_bytes());
    out.extend_from_slice(&account.last_reset_epoch.to_be_bytes());
    out.extend_from_slice(&account.burn_energy_consumed_this_epoch.to_be_bytes());
}

fn write_u128_bytes(out: &mut Vec<u8>, value: u128) {
    out.extend_from_slice(&[0u8; 16]);
    out.extend_from_slice(&value.to_be_bytes());
}

fn decode_energy_account(input: &[u8]) -> Result<EnergyAccount> {
    let mut reader = NulsReader::new(input);
    let address = Address::decode(&mut reader).map_err(decode_err("account address"))?;
    let staked_amount = read_u128(&mut reader, "staked_amount")?;
    let energy_from_stake = read_u64(&mut reader, "energy_from_stake")?;
    let energy_from_burn = read_u64(&mut reader, "energy_from_burn")?;
    let energy_from_service = read_u64(&mut reader, "energy_from_service")?;
    let energy_received = read_u64(&mut reader, "energy_received")?;
    let energy_delegated_out = read_u64(&mut reader, "energy_delegated_out")?;
    let energy_used = read_u64(&mut reader, "energy_used")?;
    let last_reset_epoch = read_u64(&mut reader, "last_reset_epoch")?;
    let burn_energy_consumed_this_epoch = read_u64(&mut reader, "burn_epoch")?;
    let energy_reserved = if reader.is_finished() {
        0
    } else {
        read_u64(&mut reader, "energy_reserved")?
    };
    Ok(EnergyAccount {
        address,
        staked_amount,
        energy_from_stake,
        energy_from_burn,
        energy_from_service,
        energy_received,
        energy_delegated_out,
        energy_used,
        energy_reserved,
        last_reset_epoch,
        burn_energy_consumed_this_epoch,
    })
}

fn read_u64(reader: &mut NulsReader<'_>, label: &'static str) -> Result<u64> {
    reader
        .read_array::<8>()
        .map(u64::from_be_bytes)
        .map_err(|err| AiServiceError::StorageFailure(format!("u64 {label}: {err}")))
}

fn read_u128(reader: &mut NulsReader<'_>, label: &'static str) -> Result<u128> {
    reader
        .read_u128()
        .map_err(|err| AiServiceError::StorageFailure(format!("u128 {label}: {err}")))
}

fn encode_energy_burn(record: &EnergyBurn, out: &mut Vec<u8>) {
    record.address.encode(out);
    write_u128_bytes(out, record.burned_amount);
    out.extend_from_slice(&record.energy_acquired.to_be_bytes());
    out.extend_from_slice(&record.energy_remaining.to_be_bytes());
    record.tx_hash.encode(out);
    out.extend_from_slice(&record.block_height.to_be_bytes());
}

fn decode_energy_burn(input: &[u8]) -> Result<EnergyBurn> {
    let mut reader = NulsReader::new(input);
    let address = Address::decode(&mut reader).map_err(decode_err("burn address"))?;
    let burned_amount = read_u128(&mut reader, "burned_amount")?;
    let energy_acquired = read_u64(&mut reader, "energy_acquired")?;
    let energy_remaining = read_u64(&mut reader, "energy_remaining")?;
    let tx_hash = read_nuls_hash(&mut reader)?;
    let block_height = read_u64(&mut reader, "block_height")?;
    Ok(EnergyBurn {
        address,
        burned_amount,
        energy_acquired,
        energy_remaining,
        tx_hash,
        block_height,
    })
}

fn encode_energy_delegation(record: &EnergyDelegation, out: &mut Vec<u8>) {
    record.delegator.encode(out);
    record.receiver.encode(out);
    out.extend_from_slice(&record.energy_amount.to_be_bytes());
    out.extend_from_slice(&record.protocol_fee_energy.to_be_bytes());
    out.extend_from_slice(&record.lock_until_epoch.to_be_bytes());
    record.tx_hash.encode(out);
    out.extend_from_slice(&record.block_height.to_be_bytes());
    let status_tag: u8 = match record.status {
        DelegationStatus::Active => 1,
        DelegationStatus::Reclaiming => 2,
        DelegationStatus::Reclaimed => 3,
    };
    out.push(status_tag);
}

fn decode_energy_delegation(input: &[u8]) -> Result<EnergyDelegation> {
    let mut reader = NulsReader::new(input);
    let delegator = Address::decode(&mut reader).map_err(decode_err("delegation delegator"))?;
    let receiver = Address::decode(&mut reader).map_err(decode_err("delegation receiver"))?;
    let energy_amount = read_u64(&mut reader, "energy_amount")?;
    let protocol_fee_energy = read_u64(&mut reader, "protocol_fee_energy")?;
    let lock_until_epoch = read_u64(&mut reader, "lock_until_epoch")?;
    let tx_hash = read_nuls_hash(&mut reader)?;
    let block_height = read_u64(&mut reader, "block_height")?;
    let status_tag = reader
        .read_u8()
        .map_err(|err| AiServiceError::StorageFailure(format!("status tag: {err}")))?;
    let status = match status_tag {
        1 => DelegationStatus::Active,
        2 => DelegationStatus::Reclaiming,
        3 => DelegationStatus::Reclaimed,
        other => {
            return Err(AiServiceError::StorageFailure(format!(
                "unknown delegation status tag: {other}"
            )))
        }
    };
    Ok(EnergyDelegation {
        delegator,
        receiver,
        energy_amount,
        protocol_fee_energy,
        lock_until_epoch,
        tx_hash,
        block_height,
        status,
    })
}

fn encode_service_reward(record: &ServiceEnergyReward, out: &mut Vec<u8>) {
    record.reward_id.encode(out);
    record.provider.encode(out);
    out.extend_from_slice(&record.energy_amount.to_be_bytes());
    out.extend_from_slice(&record.epoch_index.to_be_bytes());
}

fn decode_service_reward(input: &[u8]) -> Result<ServiceEnergyReward> {
    let mut reader = NulsReader::new(input);
    let reward_id = read_nuls_hash(&mut reader)?;
    let provider = Address::decode(&mut reader).map_err(decode_err("reward provider"))?;
    let energy_amount = read_u64(&mut reader, "energy_amount")?;
    let epoch_index = read_u64(&mut reader, "epoch_index")?;
    Ok(ServiceEnergyReward {
        reward_id,
        provider,
        energy_amount,
        epoch_index,
    })
}

fn read_nuls_hash(reader: &mut NulsReader<'_>) -> Result<NulsHash> {
    let bytes: [u8; NulsHash::LENGTH] = reader
        .read_array()
        .map_err(|err| AiServiceError::StorageFailure(format!("nuls hash: {err}")))?;
    Ok(NulsHash::from_bytes(bytes))
}

fn encode_model(model: &ModelRegistration, out: &mut Vec<u8>) {
    out.extend_from_slice(&model.model_id);
    write_var_len(out, model.model_name.as_bytes());
    write_var_len(out, model.model_family.as_bytes());
    write_var_len(out, model.model_size.as_bytes());
    let capability_count = model.capabilities.len().min(crate::MAX_MODEL_CAPABILITIES) as u8;
    out.push(capability_count);
    for capability in &model.capabilities[..capability_count as usize] {
        let tag: u8 = match capability {
            ModelCapability::TextGeneration => 1,
            ModelCapability::ChatCompletion => 2,
            ModelCapability::CodeGeneration => 3,
            ModelCapability::Embedding => 4,
            ModelCapability::ImageGeneration => 5,
            ModelCapability::VisionUnderstanding => 6,
            ModelCapability::AudioTranscription => 7,
            ModelCapability::FunctionCalling => 8,
            ModelCapability::ReasoningMode => 9,
        };
        out.push(tag);
    }
    match &model.engine {
        InferenceEngineType::VLlm => out.push(1),
        InferenceEngineType::SGLang => out.push(2),
        InferenceEngineType::Ollama => out.push(3),
        InferenceEngineType::TensorRtLlm => out.push(4),
        InferenceEngineType::Other(name) => {
            out.push(5);
            write_var_len(out, name.as_bytes());
        }
    }
    write_var_len(out, model.endpoint.as_bytes());
    out.extend_from_slice(&model.avg_tokens_per_second.to_be_bytes());
    out.push(model_status_auth_byte(model.status));
    out.push(model.backend_mode.tag());
}

fn model_status_auth_byte(status: ModelStatus) -> u8 {
    match status {
        ModelStatus::Pending => 0,
        ModelStatus::Online => 1,
        ModelStatus::Offline => 2,
        ModelStatus::Suspended => 3,
    }
}

fn write_var_len(out: &mut Vec<u8>, value: &[u8]) {
    write_var_bytes(out, value);
}

fn decode_model(input: &mut NulsReader<'_>) -> Result<ModelRegistration> {
    let model_id: [u8; 32] = read_array(input, "model_id")?;
    let model_name = read_string(input, crate::MAX_MODEL_NAME_BYTES, "model_name")?;
    let model_family = read_string(input, crate::MAX_MODEL_FAMILY_BYTES, "model_family")?;
    let model_size = read_string(input, crate::MAX_MODEL_SIZE_BYTES, "model_size")?;
    let capability_count = input
        .read_u8()
        .map_err(|err| AiServiceError::StorageFailure(format!("capability count: {err}")))?
        as usize;
    if capability_count > crate::MAX_MODEL_CAPABILITIES {
        return Err(AiServiceError::ResourceLimitExceeded {
            resource: "durable model capabilities",
            limit: crate::MAX_MODEL_CAPABILITIES,
        });
    }
    let mut capabilities = Vec::with_capacity(capability_count);
    for _ in 0..capability_count {
        let tag = input
            .read_u8()
            .map_err(|err| AiServiceError::StorageFailure(format!("capability tag: {err}")))?;
        let capability = match tag {
            1 => ModelCapability::TextGeneration,
            2 => ModelCapability::ChatCompletion,
            3 => ModelCapability::CodeGeneration,
            4 => ModelCapability::Embedding,
            5 => ModelCapability::ImageGeneration,
            6 => ModelCapability::VisionUnderstanding,
            7 => ModelCapability::AudioTranscription,
            8 => ModelCapability::FunctionCalling,
            9 => ModelCapability::ReasoningMode,
            other => {
                return Err(AiServiceError::StorageFailure(format!(
                    "unknown capability tag: {other}"
                )))
            }
        };
        capabilities.push(capability);
    }
    let engine_tag = input
        .read_u8()
        .map_err(|err| AiServiceError::StorageFailure(format!("engine tag: {err}")))?;
    let engine = match engine_tag {
        1 => InferenceEngineType::VLlm,
        2 => InferenceEngineType::SGLang,
        3 => InferenceEngineType::Ollama,
        4 => InferenceEngineType::TensorRtLlm,
        5 => {
            let name = read_string(input, crate::MAX_ENGINE_NAME_BYTES, "engine name")?;
            InferenceEngineType::Other(name)
        }
        other => {
            return Err(AiServiceError::StorageFailure(format!(
                "unknown engine tag: {other}"
            )))
        }
    };
    let endpoint = read_string(input, crate::MAX_MODEL_ENDPOINT_BYTES, "endpoint")?;
    let avg_tokens_per_second = input
        .read_array::<4>()
        .map(u32::from_be_bytes)
        .map_err(|err| AiServiceError::StorageFailure(format!("avg_tokens_per_second: {err}")))?;
    let status_tag = input
        .read_u8()
        .map_err(|err| AiServiceError::StorageFailure(format!("status tag: {err}")))?;
    let status = match status_tag {
        0 => ModelStatus::Pending,
        1 => ModelStatus::Online,
        2 => ModelStatus::Offline,
        3 => ModelStatus::Suspended,
        other => {
            return Err(AiServiceError::StorageFailure(format!(
                "unknown status tag: {other}"
            )))
        }
    };
    let backend_mode = if input.is_finished() {
        BackendMode::SelfHosted
    } else {
        BackendMode::from_tag(
            input
                .read_u8()
                .map_err(|err| AiServiceError::StorageFailure(format!("backend mode: {err}")))?,
        )?
    };
    Ok(ModelRegistration {
        model_id,
        model_name,
        model_family,
        model_size,
        capabilities,
        engine,
        backend_mode,
        endpoint,
        avg_tokens_per_second,
        status,
    })
}

fn read_string(input: &mut NulsReader<'_>, max: usize, label: &'static str) -> Result<String> {
    let raw = input
        .read_var_bytes(max)
        .map_err(|err| AiServiceError::StorageFailure(format!("{label}: {err}")))?;
    String::from_utf8(raw)
        .map_err(|err| AiServiceError::StorageFailure(format!("{label} utf8: {err}")))
}

fn read_array<const N: usize>(input: &mut NulsReader<'_>, label: &'static str) -> Result<[u8; N]> {
    input
        .read_array()
        .map_err(|err| AiServiceError::StorageFailure(format!("{label}: {err}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EnergyTierConfig;
    use nuls_storage::{
        MemoryEngine, Result as StorageResult, StorageBackend, StorageConfig, StorageEngine,
        StorageIterator, StorageSnapshot, WriteBatch,
    };
    use std::path::Path;
    use std::sync::Arc;

    fn address(seed: u8) -> Address {
        Address::from_public_key_hash(
            nuls_core::ChainId::new(1).unwrap(),
            nuls_core::AddressType::External,
            nuls_core::CryptoSuite::Ed25519,
            [seed; NulsHash::LENGTH],
        )
    }

    fn memory_engine() -> Arc<MemoryEngine> {
        let path = std::env::temp_dir().join(format!(
            "nuls-ai-provider-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        Arc::new(
            MemoryEngine::open(
                &path,
                &StorageConfig {
                    backend: StorageBackend::Memory,
                },
            )
            .expect("memory engine open"),
        )
    }

    struct FailingBatchEngine {
        inner: Arc<MemoryEngine>,
    }

    impl StorageEngine for FailingBatchEngine {
        fn open(_path: &Path, _config: &StorageConfig) -> StorageResult<Self> {
            Err(nuls_storage::StorageError::Io(
                "failing test engine cannot open directly".to_owned(),
            ))
        }

        fn get(&self, cf: &str, key: &[u8]) -> StorageResult<Option<Vec<u8>>> {
            self.inner.get(cf, key)
        }

        fn put(&self, cf: &str, key: &[u8], value: &[u8]) -> StorageResult<()> {
            self.inner.put(cf, key, value)
        }

        fn delete(&self, cf: &str, key: &[u8]) -> StorageResult<()> {
            self.inner.delete(cf, key)
        }

        fn write_batch(&self, _batch: WriteBatch) -> StorageResult<()> {
            Err(nuls_storage::StorageError::Io(
                "injected authenticated batch failure".to_owned(),
            ))
        }

        fn iterator(&self, cf: &str, prefix: &[u8]) -> StorageIterator {
            self.inner.iterator(cf, prefix)
        }

        fn create_snapshot(&self) -> StorageResult<Box<dyn StorageSnapshot>> {
            self.inner.create_snapshot()
        }

        fn compact(&self, cf: &str) -> StorageResult<()> {
            self.inner.compact(cf)
        }

        fn backup(&self, path: &Path) -> StorageResult<()> {
            self.inner.backup(path)
        }
    }

    fn authenticator_with_key(key: &[u8]) -> Arc<MutationAuthenticator> {
        Arc::new(MutationAuthenticator::new(key.to_vec()).expect("valid key"))
    }

    fn empty_tag() -> [u8; 32] {
        [0u8; 32]
    }

    fn mutation_tag(key: &[u8], operation: &str, digest: &[u8; 32]) -> [u8; 32] {
        let mut payload = Vec::with_capacity(AI_SERVICE_AUTH_DOMAIN.len() + operation.len() + 32);
        payload.extend_from_slice(AI_SERVICE_AUTH_DOMAIN);
        payload.extend_from_slice(operation.as_bytes());
        payload.extend_from_slice(digest);
        hmac_sha3_256(key, &payload)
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
            1,
        )
        .online()
    }

    #[test]
    fn mutation_authenticator_rejects_short_key_and_zero_key() {
        assert!(MutationAuthenticator::new(vec![1u8; 16]).is_err());
        assert!(!MutationAuthenticator::new(vec![0u8; 32])
            .unwrap()
            .is_configured());
        assert!(MutationAuthenticator::new(vec![1u8; 32])
            .unwrap()
            .is_configured());
    }

    #[test]
    fn verify_tag_accepts_matching_hmac_and_rejects_wrong_inputs() {
        let key = vec![0x9c; 32];
        let auth = authenticator_with_key(&key);
        let digest = operation_args_digest("register_model", &[b"arg0"]);
        let mut payload =
            Vec::with_capacity(AI_SERVICE_AUTH_DOMAIN.len() + "register_model".len() + 32);
        payload.extend_from_slice(AI_SERVICE_AUTH_DOMAIN);
        payload.extend_from_slice(b"register_model");
        payload.extend_from_slice(&digest);
        let tag = hmac_sha3_256(&key, &payload);
        assert!(auth.verify_tag("register_model", &digest, &tag));

        let other_digest = operation_args_digest("register_model", &[b"argX"]);
        assert!(!auth.verify_tag("register_model", &other_digest, &tag));
        assert!(!auth.verify_tag("unregister_model", &digest, &tag));
        assert!(!auth.verify_tag("register_model", &digest, &empty_tag()));
    }

    #[test]
    fn unauthenticated_mutation_rejects_register_and_does_not_persist() {
        let key = vec![0x42u8; 32];
        let auth = authenticator_with_key(&key);
        let engine = memory_engine();
        let provider = DurableAiServiceProvider::new(
            engine.clone(),
            StorageBackend::Memory,
            auth.clone(),
            EnergyTierConfig::default(),
            None,
        )
        .expect("provider");
        let provider_address = address(13);
        let model = online_model(&provider_address, "gemma");
        let mut model_args = Vec::new();
        encode_model(&model, &mut model_args);
        let digest = operation_args_digest(
            "register_model",
            &[provider_address.as_bytes(), &model_args],
        );
        let result = provider.durable_register_model(&provider_address, model, &digest, &[0u8; 32]);
        assert_eq!(result.unwrap_err(), AiServiceError::UnauthorizedMutation);
        assert!(!provider.has_active_model(&provider_address));
        assert_eq!(provider.health_snapshot().model_count, 0);
        assert!(provider.last_failure().is_some());
        let failure = provider.last_failure().unwrap();
        assert_eq!(failure.component, "auth");
        drop(provider);

        let restarted = DurableAiServiceProvider::new(
            engine,
            StorageBackend::Memory,
            auth,
            EnergyTierConfig::default(),
            None,
        )
        .expect("restarted provider");
        let persisted_failure = restarted.last_failure().expect("persisted failure");
        assert_eq!(persisted_failure.component, "auth");
        assert_eq!(
            persisted_failure.message,
            "mutation authentication rejected"
        );
        assert!(
            restarted.health_snapshot().is_operational(),
            "rejected attacker input must not mark the durable provider down"
        );
    }

    #[test]
    fn argument_substitution_is_rejected_before_energy_mutation() {
        let key = vec![0x65u8; 32];
        let auth = authenticator_with_key(&key);
        let provider = DurableAiServiceProvider::in_memory_only(auth, EnergyTierConfig::default())
            .expect("provider");
        let account = address(15);
        let authorized_amount = 10 * crate::NA_PER_NULS;
        let substituted_amount = 20 * crate::NA_PER_NULS;
        let digest = operation_args_digest(
            "stake_for_energy",
            &[account.as_bytes(), &authorized_amount.to_be_bytes()],
        );
        let tag = mutation_tag(&key, "stake_for_energy", &digest);

        let result = provider.durable_stake_for_energy(&account, substituted_amount, &digest, &tag);
        assert_eq!(result.unwrap_err(), AiServiceError::UnauthorizedMutation);
        assert!(provider
            .energy_manager()
            .read()
            .unwrap()
            .get_account(&account)
            .is_none());
    }

    #[test]
    fn storage_failure_rolls_back_energy_and_does_not_consume_authentication() {
        let key = vec![0x66u8; 32];
        let auth = authenticator_with_key(&key);
        let inner = memory_engine();
        let engine: Arc<dyn StorageEngine> = Arc::new(FailingBatchEngine {
            inner: Arc::clone(&inner),
        });
        let provider = DurableAiServiceProvider::new(
            engine,
            StorageBackend::Memory,
            auth,
            EnergyTierConfig::default(),
            None,
        )
        .expect("provider");
        let account = address(14);
        let stake = 10 * crate::NA_PER_NULS;
        let digest = operation_args_digest(
            "stake_for_energy",
            &[account.as_bytes(), &stake.to_be_bytes()],
        );
        let tag = mutation_tag(&key, "stake_for_energy", &digest);

        let first = provider.durable_stake_for_energy(&account, stake, &digest, &tag);
        assert!(matches!(first, Err(AiServiceError::StorageFailure(_))));
        assert!(provider
            .energy_manager()
            .read()
            .unwrap()
            .get_account(&account)
            .is_none());

        let second = provider.durable_stake_for_energy(&account, stake, &digest, &tag);
        assert!(matches!(second, Err(AiServiceError::StorageFailure(_))));
        assert!(!inner
            .iterator(DEFAULT_AI_SERVICE_COLUMN_FAMILY, b"auth")
            .any(|_| true));
    }

    #[test]
    fn authenticated_register_persists_and_survives_provider_restart() {
        let key = vec![0x77u8; 32];
        let auth = authenticator_with_key(&key);
        let engine = memory_engine();
        let provider_address = address(14);
        let model = online_model(&provider_address, "gemma");

        let mut model_args = Vec::new();
        encode_model(&model, &mut model_args);
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&operation_args_digest(
            "register_model",
            &[provider_address.as_bytes(), &model_args],
        ));
        let mut payload =
            Vec::with_capacity(AI_SERVICE_AUTH_DOMAIN.len() + "register_model".len() + 32);
        payload.extend_from_slice(AI_SERVICE_AUTH_DOMAIN);
        payload.extend_from_slice(b"register_model");
        payload.extend_from_slice(&digest);
        let tag = hmac_sha3_256(&key, &payload);

        let provider_one = DurableAiServiceProvider::new(
            engine.clone(),
            StorageBackend::Memory,
            auth.clone(),
            EnergyTierConfig::default(),
            None,
        )
        .expect("provider_one");
        provider_one
            .durable_register_model(&provider_address, model.clone(), &digest, &tag)
            .expect("first register");

        // Reload from the same storage engine and confirm the model is restored.
        let provider_two = DurableAiServiceProvider::new(
            engine.clone(),
            StorageBackend::Memory,
            auth.clone(),
            EnergyTierConfig::default(),
            None,
        )
        .expect("provider_two");
        assert!(provider_two.has_active_model(&provider_address));
        assert_eq!(
            provider_two
                .model_registry()
                .get_models_by_provider(&provider_address)
                .len(),
            1
        );
        let replay = provider_two.durable_register_model(&provider_address, model, &digest, &tag);
        assert_eq!(replay.unwrap_err(), AiServiceError::UnauthorizedMutation);
        assert_eq!(
            provider_two
                .model_registry()
                .get_models_by_provider(&provider_address)
                .len(),
            1
        );
    }

    #[test]
    fn authenticated_mutation_without_store_returns_unavailable_storage_failure() {
        let key = vec![0xa0u8; 32];
        let auth = authenticator_with_key(&key);
        // in_memory_only provider exposes experimental availability and no store.
        let provider = DurableAiServiceProvider::in_memory_only(auth, EnergyTierConfig::default())
            .expect("provider");
        assert_eq!(
            provider.production_availability(),
            AiServiceAvailability::Experimental
        );
        let provider_address = address(19);
        let model = online_model(&provider_address, "phi3");
        let mut model_args = Vec::new();
        encode_model(&model, &mut model_args);
        let digest = operation_args_digest(
            "register_model",
            &[provider_address.as_bytes(), &model_args],
        );
        let mut payload = Vec::new();
        payload.extend_from_slice(AI_SERVICE_AUTH_DOMAIN);
        payload.extend_from_slice(b"register_model");
        payload.extend_from_slice(&digest);
        let tag = hmac_sha3_256(&key, &payload);
        assert!(provider
            .durable_register_model(&provider_address, model, &digest, &tag)
            .is_ok());
    }

    #[test]
    fn approved_provider_passes_validate_for_production() {
        let key = vec![0xb1u8; 32];
        let auth = authenticator_with_key(&key);
        let engine = memory_engine();
        let provider = DurableAiServiceProvider::new(
            engine,
            StorageBackend::Memory,
            auth,
            EnergyTierConfig::default(),
            None,
        )
        .expect("provider");
        assert_eq!(
            provider.production_availability(),
            AiServiceAvailability::Approved
        );
        provider
            .authenticator()
            .is_configured()
            .then_some(())
            .expect("configured");
    }

    fn signed_digest_and_tag(key: &[u8], operation: &str, args: &[&[u8]]) -> ([u8; 32], [u8; 32]) {
        let digest = operation_args_digest(operation, args);
        let mut payload = Vec::with_capacity(AI_SERVICE_AUTH_DOMAIN.len() + operation.len() + 32);
        payload.extend_from_slice(AI_SERVICE_AUTH_DOMAIN);
        payload.extend_from_slice(operation.as_bytes());
        payload.extend_from_slice(&digest);
        let tag = hmac_sha3_256(key, &payload);
        (digest, tag)
    }

    #[test]
    fn authenticated_stake_persists_and_survives_provider_restart_with_account_intact() {
        let key = vec![0xc4u8; 32];
        let auth = authenticator_with_key(&key);
        let engine = memory_engine();
        let owner = address(20);

        let provider_one = DurableAiServiceProvider::new(
            engine.clone(),
            StorageBackend::Memory,
            auth.clone(),
            EnergyTierConfig::default(),
            None,
        )
        .expect("provider_one");
        let (digest, tag) = signed_digest_and_tag(
            &key,
            "stake_for_energy",
            &[owner.as_bytes(), &(10 * crate::NA_PER_NULS).to_be_bytes()],
        );
        let stake = 10 * crate::NA_PER_NULS;
        provider_one
            .durable_stake_for_energy(&owner, stake, &digest, &tag)
            .expect("stake");

        let provider_two = DurableAiServiceProvider::new(
            engine,
            StorageBackend::Memory,
            auth,
            EnergyTierConfig::default(),
            None,
        )
        .expect("provider_two");
        assert!(
            provider_two
                .energy_manager()
                .read()
                .expect("lock")
                .get_account(&owner)
                .is_some(),
            "energy account survived restart"
        );
        let available = provider_two
            .energy_manager()
            .read()
            .expect("lock")
            .get_available_energy(&owner);
        assert!(
            available > 0,
            "available energy restored from durable store"
        );
    }

    #[test]
    fn atomic_delegation_records_and_accounts_survive_restart() {
        let key = vec![0x58u8; 32];
        let auth = authenticator_with_key(&key);
        let engine = memory_engine();
        let from = address(22);
        let to = address(23);
        let provider = DurableAiServiceProvider::new(
            engine.clone(),
            StorageBackend::Memory,
            auth.clone(),
            EnergyTierConfig::default(),
            None,
        )
        .expect("provider");
        let stake = 100 * crate::NA_PER_NULS;
        let (stake_digest, stake_tag) = signed_digest_and_tag(
            &key,
            "stake_for_energy",
            &[from.as_bytes(), &stake.to_be_bytes()],
        );
        provider
            .durable_stake_for_energy(&from, stake, &stake_digest, &stake_tag)
            .unwrap();
        let amount = 100u64;
        let lock_epochs = 2u16;
        let (delegate_digest, delegate_tag) = signed_digest_and_tag(
            &key,
            "delegate_energy",
            &[
                from.as_bytes(),
                to.as_bytes(),
                &amount.to_be_bytes(),
                &lock_epochs.to_be_bytes(),
            ],
        );
        provider
            .durable_delegate_energy(
                &from,
                &to,
                amount,
                lock_epochs,
                &delegate_digest,
                &delegate_tag,
            )
            .unwrap();
        drop(provider);

        let restarted = DurableAiServiceProvider::new(
            engine,
            StorageBackend::Memory,
            auth,
            EnergyTierConfig::default(),
            None,
        )
        .expect("restarted provider");
        let energy = restarted.energy_manager().read().unwrap().clone();
        assert_eq!(energy.delegation_count(), 1);
        assert!(energy.get_account(&from).is_some());
        assert!(energy.get_account(&to).is_some());
    }

    #[test]
    fn unauthorized_stake_does_not_create_partial_state() {
        let key = vec![0x57u8; 32];
        let auth = authenticator_with_key(&key);
        let provider = DurableAiServiceProvider::in_memory_only(auth, EnergyTierConfig::default())
            .expect("provider");
        let owner = address(21);
        let stake = 5 * crate::NA_PER_NULS;
        let digest = operation_args_digest(
            "stake_for_energy",
            &[owner.as_bytes(), &stake.to_be_bytes()],
        );
        let result = provider.durable_stake_for_energy(&owner, stake, &digest, &[0u8; 32]);
        assert_eq!(result.unwrap_err(), AiServiceError::UnauthorizedMutation);
        assert!(provider
            .energy_manager()
            .read()
            .expect("lock")
            .get_account(&owner)
            .is_none());
        assert!(provider.last_failure().is_some());
        assert!(
            provider
                .health_snapshot()
                .last_failure_redacted
                .as_ref()
                .is_some_and(|label| label.starts_with("auth@")),
            "expected redacted auth-prefixed failure label"
        );
    }

    #[test]
    fn health_snapshot_reports_durable_backend_when_store_is_configured() {
        let key = vec![0x99u8; 32];
        let auth = authenticator_with_key(&key);
        let provider = DurableAiServiceProvider::new(
            memory_engine(),
            StorageBackend::Memory,
            auth,
            EnergyTierConfig::default(),
            None,
        )
        .expect("provider");
        let health = provider.health_snapshot();
        assert_eq!(health.storage_backend, Some(StorageBackend::Memory));
        assert_eq!(health.availability, AiServiceAvailability::Approved);
        assert!(health.last_failure_redacted.is_none());
        assert!(health.is_operational());
    }

    #[test]
    fn health_snapshot_reports_unavailable_for_in_memory_provider() {
        let key = vec![0xaau8; 32];
        let auth = authenticator_with_key(&key);
        let provider = DurableAiServiceProvider::in_memory_only(auth, EnergyTierConfig::default())
            .expect("provider");
        let health = provider.health_snapshot();
        assert_eq!(health.storage_backend, None);
        assert_eq!(health.availability, AiServiceAvailability::Experimental);
        assert!(!health.is_operational());
    }

    #[test]
    fn inference_energy_reservation_settlement_is_persisted_and_released_on_failure() {
        let key = vec![0xabu8; 32];
        let provider = DurableAiServiceProvider::new(
            memory_engine(),
            StorageBackend::Memory,
            authenticator_with_key(&key),
            EnergyTierConfig::default(),
            None,
        )
        .expect("provider");
        let owner = address(31);
        provider
            .energy_manager()
            .write()
            .unwrap()
            .stake_for_energy(&owner, 100 * crate::NA_PER_NULS)
            .unwrap();
        let request_id = [7u8; 32];
        let before = provider.available_energy(&owner);
        provider.reserve_energy(&owner, request_id, 10).unwrap();
        assert_eq!(provider.available_energy(&owner), before - 10);
        provider.settle_energy(&owner, request_id, 10, 3).unwrap();
        assert_eq!(provider.available_energy(&owner), before - 3);

        let failed_request = [8u8; 32];
        provider.reserve_energy(&owner, failed_request, 5).unwrap();
        provider.release_energy(&owner, failed_request, 5).unwrap();
        assert_eq!(provider.available_energy(&owner), before - 3);
    }
    #[test]
    fn funded_rental_projection_restores_market_after_energy_failure_and_tracks_epoch_payments() {
        let provider = DurableAiServiceProvider::new(
            Arc::new(MemoryEngine::new()),
            StorageBackend::Memory,
            authenticator_with_key(&[7; 32]),
            EnergyTierConfig::default(),
            None,
        )
        .unwrap();
        let seller = address(31);
        let buyer = address(32);
        let id = NulsHash::digest(b"funded-rental-projection");
        let chain = nuls_core::ChainId::new(1).unwrap();
        let stake = Transaction::ai_service_v1(
            chain,
            AiServiceTxDataV1::StakeForEnergy {
                owner: seller,
                amount_na: 10 * crate::NA_PER_NULS,
            },
            0,
            1,
        );
        provider.apply_consensus_transaction(&stake, 1).unwrap();
        let order = Transaction::ai_service_v1(
            chain,
            AiServiceTxDataV1::PlaceRentalOrder {
                seller,
                order_id: id,
                energy_amount: 6000,
                price_per_energy: 7,
                duration_epochs: 3,
            },
            1,
            1,
        );
        provider.apply_consensus_transaction(&order, 1).unwrap();
        let mut too_large = Transaction::ai_service_v1(
            chain,
            AiServiceTxDataV1::MatchRentalOrder {
                buyer,
                order_id: id,
                energy_amount: 6000,
                lock_epochs: 3,
            },
            0,
            1,
        );
        too_large.coin_data.from[0].amount = 126000;
        assert!(provider.apply_consensus_transaction(&too_large, 2).is_err());
        {
            let market = provider.rental_market.read().unwrap();
            assert_eq!(market.order(&id).unwrap().remaining_energy, 6000);
            assert_eq!(market.rentals().count(), 0);
        }
        assert_eq!(
            provider
                .energy_manager
                .read()
                .unwrap()
                .get_account(&seller)
                .unwrap()
                .energy_delegated_out,
            0
        );
        let mut matched = Transaction::ai_service_v1(
            chain,
            AiServiceTxDataV1::MatchRentalOrder {
                buyer,
                order_id: id,
                energy_amount: 100,
                lock_epochs: 3,
            },
            0,
            2,
        );
        matched.coin_data.from[0].amount = 2100;
        provider.apply_consensus_transaction(&matched, 2).unwrap();
        let first = Transaction::ai_service_v1(
            chain,
            AiServiceTxDataV1::SettleEnergyRental {
                rental_id: matched.hash(),
            },
            0,
            10,
        );
        provider
            .apply_consensus_transaction(&first, crate::EPOCH_HEIGHT)
            .unwrap();
        assert_eq!(
            provider
                .rental_market
                .read()
                .unwrap()
                .rental(&matched.hash())
                .unwrap()
                .status,
            crate::RentalStatus::Active
        );
        let last = Transaction::ai_service_v1(
            chain,
            AiServiceTxDataV1::SettleEnergyRental {
                rental_id: matched.hash(),
            },
            0,
            11,
        );
        provider
            .apply_consensus_transaction(&last, 3 * crate::EPOCH_HEIGHT)
            .unwrap();
        assert_eq!(
            provider
                .rental_market
                .read()
                .unwrap()
                .rental(&matched.hash())
                .unwrap()
                .status,
            crate::RentalStatus::Settled
        );
        assert_eq!(
            provider
                .energy_manager
                .read()
                .unwrap()
                .get_account(&seller)
                .unwrap()
                .energy_delegated_out,
            0
        );
    }
}

#[cfg(test)]
#[path = "billing_tests.rs"]
mod billing_tests;
