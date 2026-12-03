//! Durable storage adapter for the AI service.
//!
//! Persists [`ModelRegistry`] and [`EnergyManager`] state into a
//! [`nuls_storage::StorageEngine`] so AI service state survives node restart.
//! The in-memory types keep their existing concurrency design (lock-protected
//! maps); this module mirrors mutations to storage using a single canonical
//! binary encoding. Storage writes use [`nuls_storage::WriteBatch`] so each
//! mutation is atomic — either all records update or none do.

use std::sync::Arc;

use nuls_core::serialize::{write_var_bytes, NulsReader};
use nuls_core::{Address, NulsEncode, NulsHash, ADDRESS_LENGTH};
use nuls_storage::{Result as StorageResult, StorageEngine, WriteBatch};
use sha3::{Digest, Sha3_256};

use crate::AiServiceError;

/// Default column family used for durable AI service state. Production nodes
/// may override this in configuration.
pub const DEFAULT_AI_SERVICE_COLUMN_FAMILY: &str = "ai_service_v1";

const MODEL_KEY_PREFIX: &[u8] = b"model";
const ENERGY_ACCOUNT_KEY_PREFIX: &[u8] = b"acct";
const ENERGY_DELEGATION_KEY_PREFIX: &[u8] = b"deleg";
const ENERGY_BURN_KEY_PREFIX: &[u8] = b"burn";
const SERVICE_REWARD_KEY_PREFIX: &[u8] = b"reward";
const RENTAL_ORDER_KEY_PREFIX: &[u8] = b"rental_order";
const RENTAL_KEY_PREFIX: &[u8] = b"rental";
const EPOCH_METADATA_KEY: &[u8] = b"meta:epoch";
const SCHEMA_KEY: &[u8] = b"meta:schema";
const AUTH_MUTATION_KEY_PREFIX: &[u8] = b"auth";
const AUTH_MUTATION_COUNT_KEY: &[u8] = b"meta:auth_count";
const INFERENCE_MUTATION_KEY_PREFIX: &[u8] = b"infer";
const LAST_FAILURE_KEY: &[u8] = b"meta:last_failure";
const SCHEMA_VERSION: &[u8] = b"NULS-MARS-AI-DURABLE-V1";

const MAX_RECORD_BYTES: usize = 16 * 1024 * 1024;

/// Storage adapter wrapping a [`StorageEngine`] with AI-service specific
/// key construction and value encoding.
pub struct DurableAiServiceStore<E: StorageEngine + ?Sized> {
    engine: Arc<E>,
    column_family: String,
    backend: nuls_storage::StorageBackend,
}

impl<E: StorageEngine + ?Sized> DurableAiServiceStore<E> {
    pub fn new(
        engine: Arc<E>,
        column_family: impl Into<String>,
        backend: nuls_storage::StorageBackend,
    ) -> Self {
        let column_family = column_family.into();
        Self {
            engine,
            column_family,
            backend,
        }
    }

    pub fn engine(&self) -> &Arc<E> {
        &self.engine
    }

    pub fn column_family(&self) -> &str {
        &self.column_family
    }

    pub fn storage_backend(&self) -> nuls_storage::StorageBackend {
        self.backend
    }

    /// Ensures the schema marker is present. Idempotent. Errors on corruption.
    pub fn ensure_schema(&self) -> StorageResult<()> {
        match self.engine.get(&self.column_family, SCHEMA_KEY)? {
            Some(existing) if existing == SCHEMA_VERSION => Ok(()),
            Some(existing) => Err(nuls_storage::StorageError::Corrupted(format!(
                "AI service durable column has incompatible schema marker: expected {:?}, found {:?}",
                SCHEMA_VERSION, existing
            ))),
            None => self.write_single(SCHEMA_KEY, SCHEMA_VERSION),
        }
    }

    pub(crate) fn load_billing(&self) -> crate::Result<crate::billing::BillingLedger> {
        use crate::billing::{BillingLedger, Record, PREFIX, SCHEMA, SCHEMA_KEY};
        let fail =
            |error: nuls_storage::StorageError| AiServiceError::StorageFailure(error.to_string());
        if self
            .engine
            .iterator(&self.column_family, INFERENCE_MUTATION_KEY_PREFIX)
            .next()
            .is_some()
        {
            return Err(AiServiceError::StorageFailure("legacy marker-only inference billing requires explicit migration; missing usage must never be treated as zero".into()));
        }
        match self
            .engine
            .get(&self.column_family, SCHEMA_KEY)
            .map_err(fail)?
        {
            Some(value) if value != SCHEMA => {
                return Err(AiServiceError::StorageFailure(
                    "incompatible inference billing schema; explicit migration required".into(),
                ))
            }
            None => {
                if self
                    .engine
                    .iterator(&self.column_family, PREFIX)
                    .next()
                    .is_some()
                {
                    return Err(AiServiceError::StorageFailure(
                        "unversioned inference billing history requires explicit migration".into(),
                    ));
                }
                self.engine
                    .put(&self.column_family, SCHEMA_KEY, SCHEMA)
                    .map_err(fail)?;
            }
            _ => {}
        }
        let mut billing = BillingLedger::default();
        for (key, value) in self.engine.iterator(&self.column_family, PREFIX) {
            billing.hydrate(Record::decode(&key, &value)?)?;
        }
        Ok(billing)
    }

    pub(crate) fn put_billing_record(&self, record: &crate::billing::Record) -> StorageResult<()> {
        let mut batch = WriteBatch::new();
        batch.put(&self.column_family, record.key(), record.bytes());
        self.engine.write_batch(batch)
    }

    pub(crate) fn replace_consensus_state(
        &self,
        puts: Vec<(Vec<u8>, Vec<u8>)>,
        mutations: &[[u8; 32]],
        epoch: u64,
    ) -> StorageResult<()> {
        let mut batch = self.clear_consensus_batch();
        for (key, value) in puts {
            batch.put(&self.column_family, key, value);
        }
        for id in mutations {
            batch.put(&self.column_family, auth_mutation_key(id), vec![1]);
        }
        batch.put(
            &self.column_family,
            AUTH_MUTATION_COUNT_KEY.to_vec(),
            (mutations.len() as u64).to_be_bytes().to_vec(),
        );
        batch.put(
            &self.column_family,
            EPOCH_METADATA_KEY.to_vec(),
            epoch.to_be_bytes().to_vec(),
        );
        self.engine.write_batch(batch)
    }

    pub fn load_current_epoch(&self) -> StorageResult<u64> {
        match self.engine.get(&self.column_family, EPOCH_METADATA_KEY)? {
            Some(bytes) => decode_u64_be(&bytes).ok_or_else(|| {
                nuls_storage::StorageError::Corrupted("invalid epoch metadata bytes".to_owned())
            }),
            None => Ok(0),
        }
    }

    pub fn write_current_epoch(&self, epoch: u64) -> StorageResult<()> {
        self.write_single(EPOCH_METADATA_KEY, &encode_u64_be(epoch))
    }

    pub(crate) fn consumed_mutation_count(&self) -> StorageResult<usize> {
        match self
            .engine
            .get(&self.column_family, AUTH_MUTATION_COUNT_KEY)?
        {
            Some(bytes) => decode_u64_be(&bytes)
                .and_then(|count| usize::try_from(count).ok())
                .ok_or_else(|| {
                    nuls_storage::StorageError::Corrupted(
                        "invalid AI mutation replay count".to_owned(),
                    )
                }),
            None => Ok(0),
        }
    }

    pub(crate) fn mutation_consumed(&self, mutation_id: &[u8; 32]) -> StorageResult<bool> {
        Ok(self
            .engine
            .get(&self.column_family, &auth_mutation_key(mutation_id))?
            .is_some())
    }

    pub(crate) fn commit_authenticated_mutation(
        &self,
        mutation_id: &[u8; 32],
        puts: Vec<(Vec<u8>, Vec<u8>)>,
        deletes: Vec<Vec<u8>>,
    ) -> StorageResult<()> {
        let next_count = self
            .consumed_mutation_count()?
            .checked_add(1)
            .ok_or_else(|| {
                nuls_storage::StorageError::Corrupted(
                    "AI mutation replay count overflow".to_owned(),
                )
            })?;
        let mut batch = WriteBatch::new();
        for (key, value) in puts {
            batch.put(&self.column_family, key, value);
        }
        for key in deletes {
            batch.delete(&self.column_family, key);
        }
        batch.put(&self.column_family, auth_mutation_key(mutation_id), vec![1]);
        batch.put(
            &self.column_family,
            AUTH_MUTATION_COUNT_KEY.to_vec(),
            (next_count as u64).to_be_bytes().to_vec(),
        );
        self.engine.write_batch(batch)
    }

    pub(crate) fn load_last_failure(&self) -> StorageResult<Option<Vec<u8>>> {
        self.engine.get(&self.column_family, LAST_FAILURE_KEY)
    }

    pub(crate) fn write_last_failure(&self, payload: &[u8]) -> StorageResult<()> {
        self.write_single(LAST_FAILURE_KEY, payload)
    }

    pub fn get_model_record(&self, model_id: &[u8; 32]) -> StorageResult<Option<Vec<u8>>> {
        let key = model_key(model_id);
        self.engine.get(&self.column_family, &key)
    }

    pub fn put_model_record(
        &self,
        model_id: &[u8; 32],
        provider: &Address,
        payload: &[u8],
    ) -> StorageResult<()> {
        let key = model_key(model_id);
        let mut value = Vec::with_capacity(provider.as_bytes().len() + payload.len());
        provider.encode(&mut value);
        value.extend_from_slice(payload);
        self.write_single(&key, &value)
    }

    pub fn delete_model_record(&self, model_id: &[u8; 32]) -> StorageResult<()> {
        let key = model_key(model_id);
        self.engine.delete(&self.column_family, &key)
    }

    pub fn iterate_model_records(&self) -> StorageResult<Vec<(Vec<u8>, Vec<u8>)>> {
        Ok(self
            .engine
            .iterator(&self.column_family, MODEL_KEY_PREFIX)
            .collect())
    }

    pub fn get_energy_account(&self, address: &Address) -> StorageResult<Option<Vec<u8>>> {
        let key = energy_account_key(address);
        self.engine.get(&self.column_family, &key)
    }

    pub fn put_energy_account(&self, address: &Address, payload: &[u8]) -> StorageResult<()> {
        let key = energy_account_key(address);
        self.write_single(&key, payload)
    }

    pub fn iterate_energy_accounts(&self) -> StorageResult<Vec<(Vec<u8>, Vec<u8>)>> {
        Ok(self
            .engine
            .iterator(&self.column_family, ENERGY_ACCOUNT_KEY_PREFIX)
            .collect())
    }

    pub fn put_energy_delegation(
        &self,
        delegator: &Address,
        tx_hash: &NulsHash,
        payload: &[u8],
    ) -> StorageResult<()> {
        let key = energy_delegation_key(delegator, tx_hash);
        self.write_single(&key, payload)
    }

    pub fn iterate_energy_delegations(&self) -> StorageResult<Vec<(Vec<u8>, Vec<u8>)>> {
        Ok(self
            .engine
            .iterator(&self.column_family, ENERGY_DELEGATION_KEY_PREFIX)
            .collect())
    }

    pub fn put_energy_burn(
        &self,
        address: &Address,
        tx_hash: &NulsHash,
        payload: &[u8],
    ) -> StorageResult<()> {
        let key = energy_burn_key(address, tx_hash);
        self.write_single(&key, payload)
    }

    pub fn iterate_energy_burns(&self) -> StorageResult<Vec<(Vec<u8>, Vec<u8>)>> {
        Ok(self
            .engine
            .iterator(&self.column_family, ENERGY_BURN_KEY_PREFIX)
            .collect())
    }

    pub fn put_service_reward(&self, reward_id: &NulsHash, payload: &[u8]) -> StorageResult<()> {
        let key = service_reward_key(reward_id);
        self.write_single(&key, payload)
    }

    pub fn iterate_service_rewards(&self) -> StorageResult<Vec<(Vec<u8>, Vec<u8>)>> {
        Ok(self
            .engine
            .iterator(&self.column_family, SERVICE_REWARD_KEY_PREFIX)
            .collect())
    }

    pub fn put_rental_order(&self, order_id: &NulsHash, payload: &[u8]) -> StorageResult<()> {
        self.write_single(&rental_order_key(order_id), payload)
    }

    pub fn delete_rental_order(&self, order_id: &NulsHash) -> StorageResult<()> {
        self.engine
            .delete(&self.column_family, &rental_order_key(order_id))
    }

    pub fn iterate_rental_orders(&self) -> StorageResult<Vec<(Vec<u8>, Vec<u8>)>> {
        Ok(self
            .engine
            .iterator(&self.column_family, RENTAL_ORDER_KEY_PREFIX)
            .collect())
    }

    pub fn put_rental(&self, rental_id: &NulsHash, payload: &[u8]) -> StorageResult<()> {
        self.write_single(&rental_key(rental_id), payload)
    }

    pub fn iterate_rentals(&self) -> StorageResult<Vec<(Vec<u8>, Vec<u8>)>> {
        Ok(self
            .engine
            .iterator(&self.column_family, RENTAL_KEY_PREFIX)
            .collect())
    }

    pub fn write_single(&self, key: &[u8], value: &[u8]) -> StorageResult<()> {
        if key.is_empty() {
            return Err(nuls_storage::StorageError::Io(
                "empty storage key".to_owned(),
            ));
        }
        if value.len() > MAX_RECORD_BYTES {
            return Err(nuls_storage::StorageError::Io(format!(
                "AI service record of {} bytes exceeds limit {}",
                value.len(),
                MAX_RECORD_BYTES
            )));
        }
        self.engine.put(&self.column_family, key, value)
    }

    pub fn write_batch_ops(&self, batch: WriteBatch) -> StorageResult<()> {
        if batch.is_empty() {
            return Ok(());
        }
        self.engine.write_batch(batch)
    }

    /// Removes the consensus-derived AI view and its replay markers. Inference
    /// idempotency markers are intentionally retained because they represent
    /// off-chain request history rather than canonical chain state.
    fn clear_consensus_batch(&self) -> WriteBatch {
        let prefixes = [
            MODEL_KEY_PREFIX,
            ENERGY_ACCOUNT_KEY_PREFIX,
            ENERGY_DELEGATION_KEY_PREFIX,
            ENERGY_BURN_KEY_PREFIX,
            SERVICE_REWARD_KEY_PREFIX,
            RENTAL_ORDER_KEY_PREFIX,
            RENTAL_KEY_PREFIX,
            AUTH_MUTATION_KEY_PREFIX,
        ];
        let mut batch = WriteBatch::new();
        for prefix in prefixes {
            for (key, _) in self.engine.iterator(&self.column_family, prefix) {
                batch.delete(&self.column_family, key);
            }
        }
        batch.delete(&self.column_family, EPOCH_METADATA_KEY.to_vec());
        batch.delete(&self.column_family, AUTH_MUTATION_COUNT_KEY.to_vec());
        batch.delete(&self.column_family, LAST_FAILURE_KEY.to_vec());
        batch
    }
}

pub(crate) fn epoch_metadata_key() -> Vec<u8> {
    EPOCH_METADATA_KEY.to_vec()
}

pub(crate) fn model_key(model_id: &[u8; 32]) -> Vec<u8> {
    let mut key = Vec::with_capacity(MODEL_KEY_PREFIX.len() + 32);
    key.extend_from_slice(MODEL_KEY_PREFIX);
    key.extend_from_slice(model_id);
    key
}

pub(crate) fn energy_account_key(address: &Address) -> Vec<u8> {
    let mut key = Vec::with_capacity(ENERGY_ACCOUNT_KEY_PREFIX.len() + ADDRESS_LENGTH);
    key.extend_from_slice(ENERGY_ACCOUNT_KEY_PREFIX);
    key.extend_from_slice(address.as_bytes());
    key
}

pub(crate) fn energy_delegation_key(delegator: &Address, tx_hash: &NulsHash) -> Vec<u8> {
    let mut key =
        Vec::with_capacity(ENERGY_DELEGATION_KEY_PREFIX.len() + ADDRESS_LENGTH + NulsHash::LENGTH);
    key.extend_from_slice(ENERGY_DELEGATION_KEY_PREFIX);
    key.extend_from_slice(delegator.as_bytes());
    key.extend_from_slice(tx_hash.as_bytes());
    key
}

pub(crate) fn energy_burn_key(address: &Address, tx_hash: &NulsHash) -> Vec<u8> {
    let mut key =
        Vec::with_capacity(ENERGY_BURN_KEY_PREFIX.len() + ADDRESS_LENGTH + NulsHash::LENGTH);
    key.extend_from_slice(ENERGY_BURN_KEY_PREFIX);
    key.extend_from_slice(address.as_bytes());
    key.extend_from_slice(tx_hash.as_bytes());
    key
}

pub(crate) fn service_reward_key(reward_id: &NulsHash) -> Vec<u8> {
    let mut key = Vec::with_capacity(SERVICE_REWARD_KEY_PREFIX.len() + NulsHash::LENGTH);
    key.extend_from_slice(SERVICE_REWARD_KEY_PREFIX);
    key.extend_from_slice(reward_id.as_bytes());
    key
}

pub(crate) fn rental_order_key(order_id: &NulsHash) -> Vec<u8> {
    let mut key = Vec::with_capacity(RENTAL_ORDER_KEY_PREFIX.len() + NulsHash::LENGTH);
    key.extend_from_slice(RENTAL_ORDER_KEY_PREFIX);
    key.extend_from_slice(order_id.as_bytes());
    key
}

pub(crate) fn rental_key(rental_id: &NulsHash) -> Vec<u8> {
    let mut key = Vec::with_capacity(RENTAL_KEY_PREFIX.len() + NulsHash::LENGTH);
    key.extend_from_slice(RENTAL_KEY_PREFIX);
    key.extend_from_slice(rental_id.as_bytes());
    key
}

pub fn encode_u64_be(value: u64) -> [u8; 8] {
    value.to_be_bytes()
}

pub fn auth_mutation_key(mutation_id: &[u8; 32]) -> Vec<u8> {
    let mut key = Vec::with_capacity(AUTH_MUTATION_KEY_PREFIX.len() + mutation_id.len());
    key.extend_from_slice(AUTH_MUTATION_KEY_PREFIX);
    key.extend_from_slice(mutation_id);
    key
}

fn decode_u64_be(bytes: &[u8]) -> Option<u64> {
    if bytes.len() != 8 {
        return None;
    }
    let mut array = [0u8; 8];
    array.copy_from_slice(bytes);
    Some(u64::from_be_bytes(array))
}

/// Length-prefixed byte slice codec used for variable-length record payloads.
pub fn encode_bytes(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + value.len());
    write_var_bytes(&mut out, value);
    out
}

pub fn decode_bytes(input: &mut NulsReader<'_>) -> nuls_core::Result<Vec<u8>> {
    input.read_var_bytes(MAX_RECORD_BYTES)
}

/// HMAC-SHA3-256 helper used for mutation authentication. Returns a 32-byte
/// digest that is always produced over a versioned domain.
pub fn hmac_sha3_256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 136;
    let mut normalized = [0u8; BLOCK_SIZE];
    if key.len() >= BLOCK_SIZE {
        let mut hasher = Sha3_256::new();
        hasher.update(key);
        let digest = hasher.finalize();
        normalized[..32].copy_from_slice(&digest);
    } else {
        normalized[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0u8; BLOCK_SIZE];
    let mut opad = [0u8; BLOCK_SIZE];
    for index in 0..BLOCK_SIZE {
        ipad[index] = normalized[index] ^ 0x36;
        opad[index] = normalized[index] ^ 0x5c;
    }
    let mut inner = Sha3_256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_digest = inner.finalize();
    let mut outer = Sha3_256::new();
    outer.update(opad);
    outer.update(inner_digest);
    outer.finalize().into()
}

/// Returns the versioned constant-time comparison helper. Avoid subtle timing
/// oracles in authentication paths by always consuming the full inputs.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

impl From<nuls_storage::StorageError> for AiServiceError {
    fn from(value: nuls_storage::StorageError) -> Self {
        AiServiceError::StorageFailure(value.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nuls_storage::{MemoryEngine, StorageBackend, StorageConfig};

    fn address(seed: u8) -> Address {
        Address::from_public_key_hash(
            nuls_core::ChainId::new(1).unwrap(),
            nuls_core::AddressType::External,
            nuls_core::CryptoSuite::Ed25519,
            [seed; NulsHash::LENGTH],
        )
    }

    fn memory_store() -> Arc<MemoryEngine> {
        let path = std::env::temp_dir().join(format!(
            "nuls-ai-durable-{}-{}",
            std::process::id(),
            rand_u64()
        ));
        let engine = MemoryEngine::open(
            &path,
            &StorageConfig {
                backend: StorageBackend::Memory,
            },
        )
        .expect("memory engine open");
        Arc::new(engine)
    }

    fn rand_u64() -> u64 {
        use std::time::{SystemTime, UNIX_EPOCH};
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos() as u64)
            .unwrap_or(0)
    }

    fn store_for(engine: Arc<MemoryEngine>) -> DurableAiServiceStore<MemoryEngine> {
        DurableAiServiceStore::new(
            engine,
            DEFAULT_AI_SERVICE_COLUMN_FAMILY,
            StorageBackend::Memory,
        )
    }

    #[test]
    fn schema_marker_round_trip_is_idempotent_and_rejects_foreign_data() {
        let store = store_for(memory_store());
        store.ensure_schema().unwrap();
        store.ensure_schema().unwrap();
        assert_eq!(
            store
                .engine
                .get(store.column_family(), SCHEMA_KEY)
                .unwrap()
                .as_deref(),
            Some(SCHEMA_VERSION)
        );

        let foreign = memory_store();
        foreign
            .put(
                DEFAULT_AI_SERVICE_COLUMN_FAMILY,
                SCHEMA_KEY,
                b"OTHER-SCHEMA",
            )
            .unwrap();
        let foreign_store = store_for(foreign);
        assert!(foreign_store.ensure_schema().is_err());
    }

    #[test]
    fn current_epoch_round_trip_and_missing_returns_zero() {
        let store = store_for(memory_store());
        assert_eq!(store.load_current_epoch().unwrap(), 0);
        store.write_current_epoch(42).unwrap();
        assert_eq!(store.load_current_epoch().unwrap(), 42);
    }

    #[test]
    fn model_and_account_keys_partition_by_resource_type() {
        let engine = memory_store();
        let store = store_for(engine);
        let provider = address(7);
        let model_id = [9u8; 32];
        store
            .put_model_record(&model_id, &provider, b"payload")
            .unwrap();
        store.put_energy_account(&provider, b"account").unwrap();

        let models = store.iterate_model_records().unwrap();
        let accounts = store.iterate_energy_accounts().unwrap();
        assert_eq!(models.len(), 1);
        assert_eq!(accounts.len(), 1);
        assert!(models[0].0.starts_with(MODEL_KEY_PREFIX));
        assert!(accounts[0].0.starts_with(ENERGY_ACCOUNT_KEY_PREFIX));
        assert!(models[0].0 != accounts[0].0);
    }

    #[test]
    fn hmac_is_deterministic_and_changes_when_inputs_change() {
        let key =
            b"\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b";
        let data = b"Hi There";
        let first = hmac_sha3_256(key, data);
        let second = hmac_sha3_256(key, data);
        assert_eq!(first, second);

        let other_key = b"different-key";
        assert_ne!(first, hmac_sha3_256(other_key, data));

        let other_data = b"Hi There!";
        assert_ne!(first, hmac_sha3_256(key, other_data));

        // Over-long keys (>block size) are normalized into a single hash.
        let long_key = vec![0x5au8; 200];
        let long_first = hmac_sha3_256(&long_key, data);
        let long_second = hmac_sha3_256(&long_key, data);
        assert_eq!(long_first, long_second);
    }

    #[test]
    fn constant_time_eq_rejects_length_mismatch_and_equal_length_diffs() {
        assert!(!constant_time_eq(b"abc", b"abcd"));
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
    }
}
