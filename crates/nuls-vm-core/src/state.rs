use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use nuls_core::Address;
use nuls_storage::{StorageEngine, StorageError, StorageIterator, WriteBatch};
use thiserror::Error;

pub const CONTRACT_STATE_CF: &str = "contract_state";

pub type StateIterator = StorageIterator;
pub type StateResult<T> = std::result::Result<T, StateAccessorError>;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum StateAccessorError {
    #[error("state accessor is read-only")]
    ReadOnly,
    #[error("state accessor lock poisoned")]
    LockPoisoned,
    #[error("invalid state range: start key must be <= end key")]
    InvalidRange,
    #[error("storage failed: {0}")]
    Storage(String),
    #[error("state accessor does not provide atomic batch commits")]
    AtomicCommitUnsupported,
}

impl From<StorageError> for StateAccessorError {
    fn from(value: StorageError) -> Self {
        Self::Storage(value.to_string())
    }
}

pub trait StateAccessor: Send + Sync {
    fn contract_address(&self) -> &Address;

    fn is_read_only(&self) -> bool {
        false
    }

    fn get(&self, key: &[u8]) -> StateResult<Option<Vec<u8>>>;
    fn put(&self, key: &[u8], value: &[u8]) -> StateResult<()>;
    fn delete(&self, key: &[u8]) -> StateResult<()>;

    /// Applies every mutation as one durable operation.
    ///
    /// A buffered execution must never fall back to a sequence of `put` and
    /// `delete` calls: a failure after the first write would otherwise expose
    /// a partial contract effect. Implementations which cannot provide this
    /// guarantee fail closed instead of silently weakening atomicity.
    fn apply_atomic(&self, _mutations: &[StateMutation]) -> StateResult<()> {
        Err(StateAccessorError::AtomicCommitUnsupported)
    }

    fn exists(&self, key: &[u8]) -> StateResult<bool> {
        Ok(self.get(key)?.is_some())
    }

    fn iter_contract_state(&self) -> StateResult<StateIterator>;
    fn iter_by_prefix(&self, key_prefix: &[u8]) -> StateResult<StateIterator>;
    fn iter_range(&self, start_key: &[u8], end_key: &[u8]) -> StateResult<StateIterator>;
}

/// A logical state change used by [`StateAccessor::apply_atomic`]. The order
/// is significant when a key occurs more than once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateMutation {
    pub key: Vec<u8>,
    pub value: Option<Vec<u8>>,
}

pub struct StorageBackedStateAccessor {
    engine: Arc<dyn StorageEngine>,
    contract_address: Address,
    read_only: bool,
}

impl StorageBackedStateAccessor {
    pub fn new(engine: Arc<dyn StorageEngine>, contract_address: Address) -> Self {
        Self {
            engine,
            contract_address,
            read_only: false,
        }
    }

    pub fn new_read_only(engine: Arc<dyn StorageEngine>, contract_address: Address) -> Self {
        Self {
            engine,
            contract_address,
            read_only: true,
        }
    }

    fn namespaced_key(contract_address: &Address, key: &[u8]) -> Vec<u8> {
        let mut full_key = Vec::with_capacity(contract_address.as_bytes().len() + key.len());
        full_key.extend_from_slice(contract_address.as_bytes());
        full_key.extend_from_slice(key);
        full_key
    }

    fn contract_prefix(&self) -> Vec<u8> {
        self.contract_address.as_bytes().to_vec()
    }
}

impl fmt::Debug for StorageBackedStateAccessor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StorageBackedStateAccessor")
            .field("contract_address", &self.contract_address)
            .field("read_only", &self.read_only)
            .field("column_family", &CONTRACT_STATE_CF)
            .finish()
    }
}

impl StateAccessor for StorageBackedStateAccessor {
    fn contract_address(&self) -> &Address {
        &self.contract_address
    }

    fn is_read_only(&self) -> bool {
        self.read_only
    }

    fn get(&self, key: &[u8]) -> StateResult<Option<Vec<u8>>> {
        self.engine
            .get(
                CONTRACT_STATE_CF,
                &Self::namespaced_key(&self.contract_address, key),
            )
            .map_err(Into::into)
    }

    fn put(&self, key: &[u8], value: &[u8]) -> StateResult<()> {
        if self.read_only {
            return Err(StateAccessorError::ReadOnly);
        }
        self.engine
            .put(
                CONTRACT_STATE_CF,
                &Self::namespaced_key(&self.contract_address, key),
                value,
            )
            .map_err(Into::into)
    }

    fn delete(&self, key: &[u8]) -> StateResult<()> {
        if self.read_only {
            return Err(StateAccessorError::ReadOnly);
        }
        self.engine
            .delete(
                CONTRACT_STATE_CF,
                &Self::namespaced_key(&self.contract_address, key),
            )
            .map_err(Into::into)
    }

    fn apply_atomic(&self, mutations: &[StateMutation]) -> StateResult<()> {
        if self.read_only {
            return Err(StateAccessorError::ReadOnly);
        }
        if mutations.is_empty() {
            return Ok(());
        }
        let mut batch = WriteBatch::new();
        for mutation in mutations {
            let key = Self::namespaced_key(&self.contract_address, &mutation.key);
            match &mutation.value {
                Some(value) => batch.put(CONTRACT_STATE_CF, key, value.clone()),
                None => batch.delete(CONTRACT_STATE_CF, key),
            }
        }
        self.engine.write_batch(batch).map_err(Into::into)
    }

    fn iter_contract_state(&self) -> StateResult<StateIterator> {
        let prefix = self.contract_prefix();
        let contract_address = self.contract_address;
        let iter = self.engine.iterator(CONTRACT_STATE_CF, &prefix).filter_map(
            move |(full_key, value)| {
                full_key
                    .strip_prefix(contract_address.as_bytes())
                    .map(|logical_key| (logical_key.to_vec(), value))
            },
        );
        Ok(Box::new(iter))
    }

    fn iter_by_prefix(&self, key_prefix: &[u8]) -> StateResult<StateIterator> {
        let full_prefix = Self::namespaced_key(&self.contract_address, key_prefix);
        let contract_address = self.contract_address;
        let iter = self
            .engine
            .iterator(CONTRACT_STATE_CF, &full_prefix)
            .filter_map(move |(full_key, value)| {
                full_key
                    .strip_prefix(contract_address.as_bytes())
                    .map(|logical_key| (logical_key.to_vec(), value))
            });
        Ok(Box::new(iter))
    }

    fn iter_range(&self, start_key: &[u8], end_key: &[u8]) -> StateResult<StateIterator> {
        if start_key > end_key {
            return Err(StateAccessorError::InvalidRange);
        }
        let start = start_key.to_vec();
        let end = end_key.to_vec();
        let iter = self.iter_contract_state()?.filter(move |(key, _)| {
            key.as_slice() >= start.as_slice() && key.as_slice() < end.as_slice()
        });
        Ok(Box::new(iter))
    }
}

pub type BufferedMutation = StateMutation;

pub struct BufferedStateAccessor {
    inner: Arc<dyn StateAccessor>,
    mutations: Mutex<Vec<BufferedMutation>>,
    allow_writes: bool,
    allow_commit: bool,
}

impl BufferedStateAccessor {
    pub fn new(inner: Arc<dyn StateAccessor>) -> Self {
        Self {
            allow_writes: !inner.is_read_only(),
            allow_commit: !inner.is_read_only(),
            inner,
            mutations: Mutex::new(Vec::new()),
        }
    }

    /// Creates a writable overlay on top of a read-only canonical accessor.
    /// Reads observe pending writes, but committing the overlay always fails.
    /// This is the only mode suitable for contract simulation.
    pub fn new_simulation(inner: Arc<dyn StateAccessor>) -> Self {
        Self {
            inner,
            mutations: Mutex::new(Vec::new()),
            allow_writes: true,
            allow_commit: false,
        }
    }

    pub fn savepoint(&self) -> StateResult<usize> {
        self.mutations
            .lock()
            .map(|mutations| mutations.len())
            .map_err(|_| StateAccessorError::LockPoisoned)
    }

    pub fn rollback(&self) -> StateResult<()> {
        self.mutations
            .lock()
            .map(|mut mutations| mutations.clear())
            .map_err(|_| StateAccessorError::LockPoisoned)
    }

    pub fn rollback_to(&self, savepoint: usize) -> StateResult<()> {
        self.mutations
            .lock()
            .map(|mut mutations| {
                mutations.truncate(savepoint);
            })
            .map_err(|_| StateAccessorError::LockPoisoned)
    }

    pub fn pending_mutation_count(&self) -> StateResult<usize> {
        self.mutations
            .lock()
            .map(|mutations| mutations.len())
            .map_err(|_| StateAccessorError::LockPoisoned)
    }

    pub fn commit(&self) -> StateResult<()> {
        if !self.allow_commit {
            return Err(StateAccessorError::ReadOnly);
        }
        let mut pending = self
            .mutations
            .lock()
            .map_err(|_| StateAccessorError::LockPoisoned)?;
        // Keep the pending set until the durable batch succeeds. This makes a
        // retry safe after a storage error and, unlike the former loop of
        // individual writes, cannot reveal a prefix of an execution effect.
        self.inner.apply_atomic(&pending)?;
        pending.clear();
        Ok(())
    }

    fn pending_snapshot(&self) -> StateResult<Vec<BufferedMutation>> {
        self.mutations
            .lock()
            .map(|mutations| mutations.clone())
            .map_err(|_| StateAccessorError::LockPoisoned)
    }

    fn merged_entries(
        &self,
        base: StateIterator,
        include: impl Fn(&[u8]) -> bool,
    ) -> StateResult<BTreeMap<Vec<u8>, Vec<u8>>> {
        let mut entries = base.collect::<BTreeMap<Vec<u8>, Vec<u8>>>();
        for mutation in self.pending_snapshot()? {
            if !include(&mutation.key) {
                continue;
            }
            match mutation.value {
                Some(value) => {
                    entries.insert(mutation.key, value);
                }
                None => {
                    entries.remove(&mutation.key);
                }
            }
        }
        Ok(entries)
    }
}

impl fmt::Debug for BufferedStateAccessor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let pending = self.pending_mutation_count().unwrap_or_default();
        f.debug_struct("BufferedStateAccessor")
            .field("contract_address", self.inner.contract_address())
            .field("read_only", &self.inner.is_read_only())
            .field("pending_mutation_count", &pending)
            .finish()
    }
}

impl StateAccessor for BufferedStateAccessor {
    fn contract_address(&self) -> &Address {
        self.inner.contract_address()
    }

    fn is_read_only(&self) -> bool {
        !self.allow_writes
    }

    fn get(&self, key: &[u8]) -> StateResult<Option<Vec<u8>>> {
        if let Some(mutation) = self
            .pending_snapshot()?
            .into_iter()
            .rev()
            .find(|mutation| mutation.key.as_slice() == key)
        {
            return Ok(mutation.value);
        }
        self.inner.get(key)
    }

    fn put(&self, key: &[u8], value: &[u8]) -> StateResult<()> {
        if self.is_read_only() {
            return Err(StateAccessorError::ReadOnly);
        }
        self.mutations
            .lock()
            .map(|mut mutations| {
                mutations.push(BufferedMutation {
                    key: key.to_vec(),
                    value: Some(value.to_vec()),
                });
            })
            .map_err(|_| StateAccessorError::LockPoisoned)
    }

    fn delete(&self, key: &[u8]) -> StateResult<()> {
        if self.is_read_only() {
            return Err(StateAccessorError::ReadOnly);
        }
        self.mutations
            .lock()
            .map(|mut mutations| {
                mutations.push(BufferedMutation {
                    key: key.to_vec(),
                    value: None,
                });
            })
            .map_err(|_| StateAccessorError::LockPoisoned)
    }

    fn apply_atomic(&self, mutations: &[StateMutation]) -> StateResult<()> {
        if self.is_read_only() {
            return Err(StateAccessorError::ReadOnly);
        }
        let mut pending = self
            .mutations
            .lock()
            .map_err(|_| StateAccessorError::LockPoisoned)?;
        pending.extend(mutations.iter().cloned());
        Ok(())
    }

    fn iter_contract_state(&self) -> StateResult<StateIterator> {
        let entries = self.merged_entries(self.inner.iter_contract_state()?, |_| true)?;
        Ok(Box::new(entries.into_iter()))
    }

    fn iter_by_prefix(&self, key_prefix: &[u8]) -> StateResult<StateIterator> {
        let prefix = key_prefix.to_vec();
        let entries = self.merged_entries(self.inner.iter_by_prefix(&prefix)?, |key| {
            key.starts_with(&prefix)
        })?;
        Ok(Box::new(entries.into_iter()))
    }

    fn iter_range(&self, start_key: &[u8], end_key: &[u8]) -> StateResult<StateIterator> {
        if start_key > end_key {
            return Err(StateAccessorError::InvalidRange);
        }
        let start = start_key.to_vec();
        let end = end_key.to_vec();
        let entries = self.merged_entries(self.inner.iter_range(&start, &end)?, |key| {
            key >= start.as_slice() && key < end.as_slice()
        })?;
        Ok(Box::new(entries.into_iter()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nuls_core::{AddressType, ChainId, CryptoSuite};
    use nuls_storage::{MemoryEngine, StorageEngine};

    fn address(seed: u8) -> Address {
        Address::from_public_key(
            ChainId::new(1).unwrap(),
            AddressType::External,
            CryptoSuite::PqStandard,
            [seed; 32],
        )
    }

    fn state_accessor_for(
        contract_address: Address,
    ) -> (Arc<dyn StorageEngine>, StorageBackedStateAccessor) {
        let engine: Arc<dyn StorageEngine> = Arc::new(MemoryEngine::new());
        let accessor = StorageBackedStateAccessor::new(Arc::clone(&engine), contract_address);
        (engine, accessor)
    }

    #[test]
    fn storage_backed_accessor_namespaces_contract_state() {
        let (engine, accessor) = state_accessor_for(address(11));

        accessor.put(b"slot:one", b"value-1").unwrap();
        accessor.put(b"slot:two", b"value-2").unwrap();

        let mut raw_entries = engine
            .iterator(CONTRACT_STATE_CF, accessor.contract_address().as_bytes())
            .collect::<Vec<_>>();
        raw_entries.sort();
        assert_eq!(raw_entries.len(), 2);
        assert!(raw_entries[0]
            .0
            .starts_with(accessor.contract_address().as_bytes()));

        let mut logical_entries = accessor.iter_contract_state().unwrap().collect::<Vec<_>>();
        logical_entries.sort();
        assert_eq!(
            logical_entries,
            vec![
                (b"slot:one".to_vec(), b"value-1".to_vec()),
                (b"slot:two".to_vec(), b"value-2".to_vec())
            ]
        );
    }

    #[test]
    fn buffered_accessor_supports_commit_and_read_your_own_writes() {
        let (_engine, accessor) = state_accessor_for(address(12));
        accessor.put(b"persisted", b"base").unwrap();

        let buffered = BufferedStateAccessor::new(Arc::new(accessor));
        assert_eq!(buffered.get(b"persisted").unwrap(), Some(b"base".to_vec()));

        buffered.put(b"persisted", b"updated").unwrap();
        buffered.put(b"new", b"value").unwrap();
        assert_eq!(
            buffered.get(b"persisted").unwrap(),
            Some(b"updated".to_vec())
        );
        assert_eq!(buffered.get(b"new").unwrap(), Some(b"value".to_vec()));

        buffered.commit().unwrap();
        assert_eq!(buffered.pending_mutation_count().unwrap(), 0);
        assert_eq!(
            buffered.get(b"persisted").unwrap(),
            Some(b"updated".to_vec())
        );
        assert_eq!(buffered.get(b"new").unwrap(), Some(b"value".to_vec()));
    }

    #[test]
    fn buffered_accessor_rejects_non_atomic_inner_commit_and_keeps_pending_effects() {
        struct NonAtomicAccessor {
            contract_address: Address,
        }

        impl StateAccessor for NonAtomicAccessor {
            fn contract_address(&self) -> &Address {
                &self.contract_address
            }

            fn get(&self, _key: &[u8]) -> StateResult<Option<Vec<u8>>> {
                Ok(None)
            }

            fn put(&self, _key: &[u8], _value: &[u8]) -> StateResult<()> {
                Ok(())
            }

            fn delete(&self, _key: &[u8]) -> StateResult<()> {
                Ok(())
            }

            fn iter_contract_state(&self) -> StateResult<StateIterator> {
                Ok(Box::new(std::iter::empty()))
            }

            fn iter_by_prefix(&self, _key_prefix: &[u8]) -> StateResult<StateIterator> {
                Ok(Box::new(std::iter::empty()))
            }

            fn iter_range(&self, _start_key: &[u8], _end_key: &[u8]) -> StateResult<StateIterator> {
                Ok(Box::new(std::iter::empty()))
            }
        }

        let buffered = BufferedStateAccessor::new(Arc::new(NonAtomicAccessor {
            contract_address: address(18),
        }));
        buffered.put(b"first", b"one").unwrap();
        buffered.delete(b"second").unwrap();

        assert_eq!(
            buffered.commit(),
            Err(StateAccessorError::AtomicCommitUnsupported)
        );
        assert_eq!(buffered.pending_mutation_count().unwrap(), 2);
        assert_eq!(buffered.get(b"first").unwrap(), Some(b"one".to_vec()));
    }

    #[test]
    fn buffered_accessor_commits_multi_key_effect_as_one_storage_batch() {
        let (_engine, accessor) = state_accessor_for(address(19));
        accessor.put(b"existing", b"old").unwrap();
        let buffered = BufferedStateAccessor::new(Arc::new(accessor));

        buffered.put(b"existing", b"new").unwrap();
        buffered.put(b"created", b"value").unwrap();
        buffered.delete(b"missing").unwrap();
        buffered.commit().unwrap();

        assert_eq!(buffered.pending_mutation_count().unwrap(), 0);
        assert_eq!(buffered.get(b"existing").unwrap(), Some(b"new".to_vec()));
        assert_eq!(buffered.get(b"created").unwrap(), Some(b"value".to_vec()));
    }

    #[test]
    fn buffered_accessor_rollback_to_savepoint_discards_tail_changes() {
        let (_engine, accessor) = state_accessor_for(address(13));
        let buffered = BufferedStateAccessor::new(Arc::new(accessor));

        buffered.put(b"a", b"1").unwrap();
        let savepoint = buffered.savepoint().unwrap();
        buffered.put(b"b", b"2").unwrap();
        buffered.delete(b"a").unwrap();

        buffered.rollback_to(savepoint).unwrap();
        assert_eq!(buffered.get(b"a").unwrap(), Some(b"1".to_vec()));
        assert_eq!(buffered.get(b"b").unwrap(), None);

        buffered.rollback().unwrap();
        assert_eq!(buffered.get(b"a").unwrap(), None);
    }

    #[test]
    fn buffered_accessor_iter_prefix_and_range_merge_pending_changes() {
        let (_engine, accessor) = state_accessor_for(address(14));
        accessor.put(b"acct:1", b"10").unwrap();
        accessor.put(b"acct:2", b"20").unwrap();
        accessor.put(b"other:1", b"x").unwrap();

        let buffered = BufferedStateAccessor::new(Arc::new(accessor));
        buffered.put(b"acct:3", b"30").unwrap();
        buffered.delete(b"acct:2").unwrap();

        let mut prefix_entries = buffered
            .iter_by_prefix(b"acct:")
            .unwrap()
            .collect::<Vec<_>>();
        prefix_entries.sort();
        assert_eq!(
            prefix_entries,
            vec![
                (b"acct:1".to_vec(), b"10".to_vec()),
                (b"acct:3".to_vec(), b"30".to_vec())
            ]
        );

        let mut range_entries = buffered
            .iter_range(b"acct:1", b"acct:9")
            .unwrap()
            .collect::<Vec<_>>();
        range_entries.sort();
        assert_eq!(range_entries, prefix_entries);
    }

    #[test]
    fn read_only_accessor_rejects_writes() {
        let engine: Arc<dyn StorageEngine> = Arc::new(MemoryEngine::new());
        let accessor = StorageBackedStateAccessor::new_read_only(engine, address(15));

        assert!(matches!(
            accessor.put(b"key", b"value"),
            Err(StateAccessorError::ReadOnly)
        ));
        assert!(matches!(
            accessor.delete(b"key"),
            Err(StateAccessorError::ReadOnly)
        ));
    }

    #[test]
    fn simulation_overlay_accepts_ephemeral_writes_and_rejects_commit() {
        let (_engine, accessor) = state_accessor_for(address(18));
        let read_only: Arc<dyn StateAccessor> =
            Arc::new(StorageBackedStateAccessor::new_read_only(
                accessor.engine.clone(),
                *accessor.contract_address(),
            ));
        let simulation = BufferedStateAccessor::new_simulation(read_only);

        simulation.put(b"ephemeral", b"value").unwrap();
        assert_eq!(
            simulation.get(b"ephemeral").unwrap(),
            Some(b"value".to_vec())
        );
        assert_eq!(simulation.commit(), Err(StateAccessorError::ReadOnly));
    }
}
