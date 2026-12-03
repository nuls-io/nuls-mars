use super::*;
use nuls_core::ChainId;
use nuls_crypto::{CryptoRegistry, KeyPair, PqHighEngine};
use nuls_storage::{MemoryEngine, StorageIterator, StorageSnapshot, WriteBatch};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

fn provider(engine: Arc<dyn StorageEngine>) -> DurableAiServiceProvider {
    DurableAiServiceProvider::new(
        engine,
        StorageBackend::Memory,
        Arc::new(MutationAuthenticator::new(vec![42; 32]).unwrap()),
        EnergyTierConfig::default(),
        None,
    )
    .unwrap()
}
fn grant() -> (Address, Transaction) {
    let key = KeyPair::from_pq_high_seed([31; 32]);
    let chain = ChainId::new(1).unwrap();
    let owner = key.address(chain);
    let mut tx = Transaction::ai_service_v1(
        chain,
        AiServiceTxDataV1::StakeForEnergy {
            owner,
            amount_na: 100 * crate::NA_PER_NULS,
        },
        0,
        1,
    );
    tx.sign(&PqHighEngine, &key).unwrap();
    tx.verify_authorization_with_registry(&CryptoRegistry::new())
        .unwrap();
    (owner, tx)
}
fn epoch(height: u64) -> Transaction {
    Transaction::ai_service_v1(
        ChainId::new(1).unwrap(),
        AiServiceTxDataV1::ServiceEpochTransition { height },
        0,
        height,
    )
}

#[test]
fn settled_inference_usage_survives_reconcile_restart_and_removed_grants() {
    let engine = Arc::new(MemoryEngine::new());
    let (owner, tx) = grant();
    let service = provider(engine.clone());
    service.apply_consensus_transaction(&tx, 1).unwrap();
    let original = service.available_energy(&owner);
    service.reserve_energy(&owner, [1; 32], 10).unwrap();
    service.settle_energy(&owner, [1; 32], 10, 3).unwrap();
    assert_eq!(service.available_energy(&owner), original - 3);
    // Local billing never changes the canonical energy projection.
    assert_eq!(
        service
            .energy_manager()
            .read()
            .unwrap()
            .get_available_energy(&owner),
        original
    );
    service
        .reconcile_consensus_transactions(&[(tx.clone(), 1)])
        .unwrap();
    assert_eq!(service.available_energy(&owner), original - 3);
    drop(service);
    let service = provider(engine.clone());
    assert_eq!(service.available_energy(&owner), original - 3);
    service
        .reconcile_consensus_transactions(&[(tx.clone(), 1)])
        .unwrap();
    assert_eq!(service.available_energy(&owner), original - 3);
    assert!(service.reserve_energy(&owner, [1; 32], 10).is_err());
    assert!(service.settle_energy(&owner, [1; 32], 10, 4).is_err());
    service.settle_energy(&owner, [1; 32], 10, 3).unwrap();
    assert_eq!(service.available_energy(&owner), original - 3);
    service.reconcile_consensus_transactions(&[]).unwrap();
    let snapshot = service.inference_billing_snapshot(&owner).unwrap();
    assert_eq!((snapshot.available_energy, snapshot.debt_energy), (0, 3));
    service
        .reconcile_consensus_transactions(&[(tx, 1)])
        .unwrap();
    assert_eq!(service.available_energy(&owner), original - 3);
}

#[test]
fn holds_survive_crash_reconcile_and_both_epoch_entry_points() {
    let engine = Arc::new(MemoryEngine::new());
    let (owner, tx) = grant();
    let service = provider(engine.clone());
    service.apply_consensus_transaction(&tx, 1).unwrap();
    service.reserve_energy(&owner, [2; 32], 10).unwrap();
    service
        .reconcile_consensus_transactions(&[(tx.clone(), 1)])
        .unwrap();
    assert_eq!(
        service
            .inference_billing_snapshot(&owner)
            .unwrap()
            .reserved_energy,
        10
    );
    drop(service);
    let service = provider(engine);
    assert!(service.reserve_energy(&owner, [2; 32], 10).is_err());
    let transition = epoch(crate::EPOCH_HEIGHT);
    service
        .reconcile_consensus_transactions(&[(tx.clone(), 1), (transition, crate::EPOCH_HEIGHT)])
        .unwrap();
    assert_eq!(
        service
            .inference_billing_snapshot(&owner)
            .unwrap()
            .reserved_energy,
        10
    );
    let height = crate::EPOCH_HEIGHT * 2;
    let digest = operation_args_digest("apply_epoch_transition", &[&height.to_be_bytes()]);
    let tag = tag("apply_epoch_transition", &digest);
    service
        .durable_apply_epoch_transition(height, &digest, &tag)
        .unwrap();
    assert_eq!(
        service
            .inference_billing_snapshot(&owner)
            .unwrap()
            .reserved_energy,
        10
    );
    // A trusted recovery caller can resolve a persisted uncertain outcome;
    // it is neither silently refunded nor charged beyond signed authorization.
    service.settle_energy(&owner, [2; 32], 10, 4).unwrap();
    let snapshot = service.inference_billing_snapshot(&owner).unwrap();
    assert_eq!(
        (
            snapshot.epoch,
            snapshot.settled_energy,
            snapshot.reserved_energy
        ),
        (2, 4, 0)
    );
    service
        .reconcile_consensus_transactions(&[(tx.clone(), 1)])
        .unwrap();
    assert_eq!(
        service
            .inference_billing_snapshot(&owner)
            .unwrap()
            .settled_energy,
        4
    );
    service
        .reconcile_consensus_transactions(&[
            (tx, 1),
            (epoch(crate::EPOCH_HEIGHT * 3), crate::EPOCH_HEIGHT * 3),
        ])
        .unwrap();
    assert_eq!(
        service
            .inference_billing_snapshot(&owner)
            .unwrap()
            .settled_energy,
        0
    );
}

fn tag(op: &str, digest: &[u8; 32]) -> [u8; 32] {
    let mut bytes = AI_SERVICE_AUTH_DOMAIN.to_vec();
    bytes.extend_from_slice(op.as_bytes());
    bytes.extend_from_slice(digest);
    hmac_sha3_256(&[42; 32], &bytes)
}

#[test]
fn conflicting_identity_release_or_settlement_cannot_destroy_a_hold() {
    let service = provider(Arc::new(MemoryEngine::new()));
    let (owner, tx) = grant();
    service.apply_consensus_transaction(&tx, 1).unwrap();
    service.reserve_energy(&owner, [3; 32], 10).unwrap();
    let foreign = KeyPair::from_pq_high_seed([32; 32]).address(ChainId::new(1).unwrap());
    assert!(service.settle_energy(&foreign, [3; 32], 10, 3).is_err());
    assert!(service.release_energy(&owner, [3; 32], 9).is_err());
    assert!(service.settle_energy(&owner, [3; 32], 10, 11).is_err());
    assert_eq!(
        service
            .inference_billing_snapshot(&owner)
            .unwrap()
            .reserved_energy,
        10
    );
    service.release_energy(&owner, [3; 32], 10).unwrap();
    service.release_energy(&owner, [3; 32], 10).unwrap();
    assert!(service.settle_energy(&owner, [3; 32], 10, 1).is_err());
    assert_eq!(
        service
            .inference_billing_snapshot(&owner)
            .unwrap()
            .reserved_energy,
        0
    );
}

struct FailBatch {
    inner: MemoryEngine,
    fail: AtomicBool,
}
impl StorageEngine for FailBatch {
    fn open(_: &Path, _: &nuls_storage::StorageConfig) -> nuls_storage::Result<Self> {
        unreachable!()
    }
    fn get(&self, c: &str, k: &[u8]) -> nuls_storage::Result<Option<Vec<u8>>> {
        self.inner.get(c, k)
    }
    fn put(&self, c: &str, k: &[u8], v: &[u8]) -> nuls_storage::Result<()> {
        self.inner.put(c, k, v)
    }
    fn delete(&self, c: &str, k: &[u8]) -> nuls_storage::Result<()> {
        self.inner.delete(c, k)
    }
    fn write_batch(&self, b: WriteBatch) -> nuls_storage::Result<()> {
        if self.fail.load(Ordering::SeqCst) {
            Err(nuls_storage::StorageError::Io(
                "injected billing write failure".into(),
            ))
        } else {
            self.inner.write_batch(b)
        }
    }
    fn iterator(&self, c: &str, p: &[u8]) -> StorageIterator {
        self.inner.iterator(c, p)
    }
    fn create_snapshot(&self) -> nuls_storage::Result<Box<dyn StorageSnapshot>> {
        self.inner.create_snapshot()
    }
    fn compact(&self, c: &str) -> nuls_storage::Result<()> {
        self.inner.compact(c)
    }
    fn backup(&self, p: &Path) -> nuls_storage::Result<()> {
        self.inner.backup(p)
    }
}

#[test]
fn failed_reserve_settle_and_reconcile_preserve_last_durable_view_and_can_retry() {
    let engine = Arc::new(FailBatch {
        inner: MemoryEngine::new(),
        fail: AtomicBool::new(false),
    });
    let service = provider(engine.clone());
    let (owner, tx) = grant();
    service.apply_consensus_transaction(&tx, 1).unwrap();
    let before = service.available_energy(&owner);
    engine.fail.store(true, Ordering::SeqCst);
    assert!(service.reserve_energy(&owner, [4; 32], 10).is_err());
    assert!(service
        .inference_billing_request(&[4; 32])
        .unwrap()
        .is_none());
    engine.fail.store(false, Ordering::SeqCst);
    service.reserve_energy(&owner, [4; 32], 10).unwrap();
    engine.fail.store(true, Ordering::SeqCst);
    assert!(service.settle_energy(&owner, [4; 32], 10, 3).is_err());
    assert_eq!(
        service
            .inference_billing_snapshot(&owner)
            .unwrap()
            .reserved_energy,
        10
    );
    assert!(service.reconcile_consensus_transactions(&[]).is_err());
    assert_eq!(service.available_energy(&owner), before - 10);
    engine.fail.store(false, Ordering::SeqCst);
    service.settle_energy(&owner, [4; 32], 10, 3).unwrap();
    assert_eq!(service.available_energy(&owner), before - 3);
}

#[test]
fn legacy_marker_only_or_corrupted_billing_requires_explicit_recovery() {
    let engine = Arc::new(MemoryEngine::new());
    let service = provider(engine.clone());
    drop(service);
    engine
        .put(DEFAULT_AI_SERVICE_COLUMN_FAMILY, b"infer-legacy", &[1])
        .unwrap();
    assert!(DurableAiServiceProvider::new(
        engine,
        StorageBackend::Memory,
        Arc::new(MutationAuthenticator::new(vec![42; 32]).unwrap()),
        EnergyTierConfig::default(),
        None
    )
    .err()
    .unwrap()
    .to_string()
    .contains("explicit migration"));
    let engine = Arc::new(MemoryEngine::new());
    let service = provider(engine.clone());
    drop(service);
    engine
        .put(
            DEFAULT_AI_SERVICE_COLUMN_FAMILY,
            &[crate::billing::PREFIX, &[7; 32]].concat(),
            b"truncated",
        )
        .unwrap();
    assert!(DurableAiServiceProvider::new(
        engine,
        StorageBackend::Memory,
        Arc::new(MutationAuthenticator::new(vec![42; 32]).unwrap()),
        EnergyTierConfig::default(),
        None
    )
    .is_err());
}

#[test]
fn concurrent_billing_and_canonical_rebuild_never_refund_or_double_charge() {
    let service = Arc::new(provider(Arc::new(MemoryEngine::new())));
    let (owner, tx) = grant();
    service.apply_consensus_transaction(&tx, 1).unwrap();
    let mut workers = Vec::new();
    for lane in 1..=2 {
        let service = service.clone();
        workers.push(std::thread::spawn(move || {
            for index in 1..=20 {
                let mut id = [0; 32];
                id[0] = lane;
                id[1] = index;
                service.reserve_energy(&owner, id, 10).unwrap();
                service.settle_energy(&owner, id, 10, 3).unwrap();
            }
        }));
    }
    let copy = service.clone();
    workers.push(std::thread::spawn(move || {
        for _ in 0..20 {
            copy.reconcile_consensus_transactions(&[(tx.clone(), 1)])
                .unwrap();
        }
    }));
    for worker in workers {
        worker.join().unwrap();
    }
    let snapshot = service.inference_billing_snapshot(&owner).unwrap();
    assert_eq!(
        (
            snapshot.settled_energy,
            snapshot.reserved_energy,
            snapshot.available_energy
        ),
        (120, 0, 99_880)
    );
}

#[test]
fn operator_local_consumption_is_journaled_and_burn_cap_is_reserved_before_backend() {
    let service = provider(Arc::new(MemoryEngine::new()));
    let (owner, tx) = grant();
    service.apply_consensus_transaction(&tx, 1).unwrap();
    let amount = 3u64;
    let digest =
        operation_args_digest("consume_energy", &[owner.as_bytes(), &amount.to_be_bytes()]);
    service
        .durable_consume_energy(&owner, amount, &digest, &tag("consume_energy", &digest))
        .unwrap();
    service
        .reconcile_consensus_transactions(&[(tx, 1)])
        .unwrap();
    assert_eq!(service.available_energy(&owner), 99_997);
    assert!(service
        .durable_consume_energy(&owner, amount, &digest, &tag("consume_energy", &digest))
        .is_err());
    // Burn-only balances advertise a total, but cannot bypass their epoch cap
    // by reserving a large inference and releasing it after a failed debit.
    let other = KeyPair::from_pq_high_seed([33; 32]).address(ChainId::new(1).unwrap());
    service
        .energy_manager()
        .write()
        .unwrap()
        .burn_for_energy(&other, 100 * crate::NA_PER_NULS)
        .unwrap();
    let available = service.available_energy(&other);
    assert!(service.reserve_energy(&other, [9; 32], available).is_err());
    assert!(service
        .inference_billing_request(&[9; 32])
        .unwrap()
        .is_none());
}

#[test]
fn durable_energy_and_model_numeric_encodings_survive_restart_without_endian_changes() {
    let (owner, _) = grant();
    let mut account = EnergyAccount::empty(owner);
    account.staked_amount = 100 * crate::NA_PER_NULS;
    account.energy_from_stake = 100_000;
    account.energy_from_burn = 257;
    account.energy_from_service = 19;
    account.energy_received = 23;
    account.energy_delegated_out = 29;
    account.energy_used = 31;
    account.last_reset_epoch = 37;
    account.burn_energy_consumed_this_epoch = 41;
    let mut bytes = Vec::new();
    encode_energy_account(&account, &mut bytes);
    assert_eq!(decode_energy_account(&bytes).unwrap(), account);
    let burn = EnergyBurn {
        address: owner,
        burned_amount: 100 * crate::NA_PER_NULS,
        energy_acquired: 257,
        energy_remaining: 19,
        tx_hash: NulsHash::digest(b"billing-burn"),
        block_height: 513,
    };
    let mut bytes = Vec::new();
    encode_energy_burn(&burn, &mut bytes);
    assert_eq!(decode_energy_burn(&bytes).unwrap(), burn);
    let delegation = EnergyDelegation {
        delegator: owner,
        receiver: owner,
        energy_amount: 257,
        protocol_fee_energy: 19,
        lock_until_epoch: 23,
        tx_hash: NulsHash::digest(b"billing-delegation"),
        block_height: 513,
        status: DelegationStatus::Active,
    };
    let mut bytes = Vec::new();
    encode_energy_delegation(&delegation, &mut bytes);
    assert_eq!(decode_energy_delegation(&bytes).unwrap(), delegation);
    let reward = ServiceEnergyReward {
        reward_id: NulsHash::digest(b"billing-reward"),
        provider: owner,
        energy_amount: 257,
        epoch_index: 513,
    };
    let mut bytes = Vec::new();
    encode_service_reward(&reward, &mut bytes);
    assert_eq!(decode_service_reward(&bytes).unwrap(), reward);
    let model = ModelRegistration::new(
        &owner,
        "restart-model",
        "tiny",
        "135m",
        vec![ModelCapability::ChatCompletion],
        InferenceEngineType::Other("real-backend".into()),
        "https://model.example",
        257,
    )
    .online();
    let mut bytes = Vec::new();
    encode_model(&model, &mut bytes);
    assert_eq!(decode_model(&mut NulsReader::new(&bytes)).unwrap(), model);
}

#[test]
fn uncertain_work_recovery_is_authenticated_bounded_and_idempotent_on_disk() {
    let engine = Arc::new(MemoryEngine::new());
    let service = provider(engine.clone());
    let (owner, tx) = grant();
    service.apply_consensus_transaction(&tx, 1).unwrap();
    service.reserve_energy(&owner, [11; 32], 10).unwrap();
    drop(service);
    let service = provider(engine);
    let id = [11; 32];
    let reserved = 10u64;
    let used = 3u64;
    let epoch = 0u64;
    let digest = operation_args_digest(
        "resolve_inference_request",
        &[
            owner.as_bytes(),
            &id,
            &reserved.to_be_bytes(),
            &used.to_be_bytes(),
            &epoch.to_be_bytes(),
        ],
    );
    assert!(service
        .durable_resolve_inference_request(&owner, id, reserved, used, epoch, &digest, &[0; 32])
        .is_err());
    assert!(service
        .durable_resolve_inference_request(
            &owner,
            id,
            reserved,
            used + 1,
            epoch,
            &digest,
            &tag("resolve_inference_request", &digest)
        )
        .is_err());
    assert_eq!(
        service
            .inference_billing_snapshot(&owner)
            .unwrap()
            .reserved_energy,
        10
    );
    service
        .durable_resolve_inference_request(
            &owner,
            id,
            reserved,
            used,
            epoch,
            &digest,
            &tag("resolve_inference_request", &digest),
        )
        .unwrap();
    assert!(service
        .durable_resolve_inference_request(
            &owner,
            id,
            reserved,
            used,
            epoch,
            &digest,
            &tag("resolve_inference_request", &digest)
        )
        .is_err());
    let snapshot = service.inference_billing_snapshot(&owner).unwrap();
    assert_eq!(
        (
            snapshot.settled_energy,
            snapshot.reserved_energy,
            snapshot.available_energy
        ),
        (3, 0, 99_997)
    );
}
