//! Admission before peer callbacks, including cryptographic verification.
//!
//! Budgets survive reconnects and identity rotation. This supplements wire
//! limits: authentication proves key possession, not permission to use
//! unlimited CPU. Rejected work is never queued on a handler thread.

use super::*;
use std::cell::{Cell, RefCell};
use std::io;
use std::rc::{Rc, Weak};

const MAX_ACTIVE_CALLBACKS: usize = 4;
const MAX_WORK_KEYS: usize = MAX_TRACKED_INBOUND_IPS;
const SOURCE_CAPACITY: u64 = 512;
const GLOBAL_CAPACITY: u64 = 1024;
const REFILL_INTERVAL: Duration = Duration::from_secs(5);
const BYTES_PER_UNIT: usize = 16 * 1024;

#[derive(Debug)]
struct Bucket {
    units: u64,
    refill_at: Instant,
}

impl Bucket {
    fn new(capacity: u64, now: Instant) -> Self {
        Self {
            units: capacity,
            refill_at: now,
        }
    }

    fn refill(&mut self, capacity: u64, now: Instant) {
        if now.saturating_duration_since(self.refill_at) >= REFILL_INTERVAL {
            self.units = capacity;
            self.refill_at = now;
        }
    }
}

struct State {
    active: usize,
    global: Bucket,
    ips: HashMap<IpAddr, Bucket>,
    peers: HashMap<PeerId, Bucket>,
}

pub(super) struct InboundWorkLimiter {
    state: Arc<Mutex<State>>,
}

impl InboundWorkLimiter {
    pub(super) fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(State {
                active: 0,
                global: Bucket::new(GLOBAL_CAPACITY, Instant::now()),
                ips: HashMap::new(),
                peers: HashMap::new(),
            })),
        }
    }

    pub(super) fn acquire(
        &self,
        remote_ip: IpAddr,
        peer: PeerId,
        payload: &MessagePayload,
    ) -> Result<Option<WorkBudget<'_>>> {
        let Some(units) = work_units(payload) else {
            return Ok(None);
        };
        self.acquire_units(remote_ip, peer, units, Instant::now())
            .map(Some)
    }

    fn acquire_units(
        &self,
        remote_ip: IpAddr,
        peer: PeerId,
        units: u64,
        now: Instant,
    ) -> Result<WorkBudget<'_>> {
        self.charge_units(remote_ip, peer, units, now)?;
        Ok(WorkBudget { limiter: self })
    }

    fn charge_units(
        &self,
        remote_ip: IpAddr,
        peer: PeerId,
        units: u64,
        now: Instant,
    ) -> Result<()> {
        Self::charge_source(&self.state, remote_ip, peer, units, now)
    }

    pub(super) fn charge_frame(
        &self,
        remote_ip: IpAddr,
        peer: PeerId,
        payload_bytes: usize,
    ) -> Result<()> {
        self.charge_units(remote_ip, peer, byte_units(payload_bytes), Instant::now())
    }

    fn charge_source(
        shared: &Arc<Mutex<State>>,
        remote_ip: IpAddr,
        peer: PeerId,
        units: u64,
        now: Instant,
    ) -> Result<()> {
        let remote_ip = canonical_inbound_ip(remote_ip);
        let mut state = shared
            .lock()
            .map_err(|_| NetworkError::Io("inbound callback admission lock poisoned".to_owned()))?;
        state.global.refill(GLOBAL_CAPACITY, now);
        if units > state.global.units || units > SOURCE_CAPACITY {
            return Err(NetworkError::InvalidCommand(
                "inbound callback work budget exceeded; retry later".to_owned(),
            ));
        }
        // Never evict a depleted budget merely because the attacker rotates
        // identities. An expired bucket can be removed without granting any
        // more allowance than its ordinary refill would have granted.
        if !state.ips.contains_key(&remote_ip) && state.ips.len() >= MAX_WORK_KEYS {
            state.ips.retain(|_, bucket| {
                now.saturating_duration_since(bucket.refill_at) < REFILL_INTERVAL
            });
        }
        if !state.peers.contains_key(&peer) && state.peers.len() >= MAX_WORK_KEYS {
            state.peers.retain(|_, bucket| {
                now.saturating_duration_since(bucket.refill_at) < REFILL_INTERVAL
            });
        }
        if (!state.ips.contains_key(&remote_ip) && state.ips.len() >= MAX_WORK_KEYS)
            || (!state.peers.contains_key(&peer) && state.peers.len() >= MAX_WORK_KEYS)
        {
            return Err(NetworkError::InvalidCommand(
                "inbound callback source capacity reached; retry later".to_owned(),
            ));
        }
        let ip = state
            .ips
            .entry(remote_ip)
            .or_insert_with(|| Bucket::new(SOURCE_CAPACITY, now));
        ip.refill(SOURCE_CAPACITY, now);
        if units > ip.units {
            return Err(NetworkError::InvalidCommand(
                "inbound callback IP work budget exceeded; retry later".to_owned(),
            ));
        }
        let identity = state
            .peers
            .entry(peer)
            .or_insert_with(|| Bucket::new(SOURCE_CAPACITY, now));
        identity.refill(SOURCE_CAPACITY, now);
        if units > identity.units {
            return Err(NetworkError::InvalidCommand(
                "inbound callback peer work budget exceeded; retry later".to_owned(),
            ));
        }
        state
            .ips
            .get_mut(&remote_ip)
            .expect("checked IP bucket")
            .units -= units;
        state
            .peers
            .get_mut(&peer)
            .expect("checked peer bucket")
            .units -= units;
        state.global.units -= units;
        Ok(())
    }

    fn acquire_slot(&self) -> Result<CallbackPermit> {
        self.acquire_slot_for(false)
    }

    fn acquire_slot_for(&self, has_source_budget: bool) -> Result<CallbackPermit> {
        check_callback_leases().map_err(io_error_to_network)?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| NetworkError::Io("inbound callback admission lock poisoned".to_owned()))?;
        if state.active >= MAX_ACTIVE_CALLBACKS {
            return Err(NetworkError::InvalidCommand(
                "inbound callback concurrency limit reached; retry later".to_owned(),
            ));
        }
        state.active += 1;
        let lease = Rc::new(CallbackLease {
            state: Arc::clone(&self.state),
            has_source_budget,
            status: Cell::new(LeaseStatus::Active),
        });
        CALLBACK_LEASES.with(|leases| {
            let mut leases = leases.borrow_mut();
            leases.retain(|lease| lease.strong_count() != 0);
            leases.push(Rc::downgrade(&lease));
        });
        Ok(CallbackPermit { lease })
    }

    pub(super) fn run<T>(&self, callback: impl FnOnce() -> Result<T>) -> Result<T> {
        let slot = self.acquire_slot()?;
        let result = callback();
        if slot.lease.status.get() == LeaseStatus::Failed {
            return Err(io_error_to_network(resume_error()));
        }
        result
    }

    fn run_for_source<T>(&self, callback: impl FnOnce() -> Result<T>) -> Result<T> {
        let slot = self.acquire_slot_for(true)?;
        let result = callback();
        if slot.lease.status.get() == LeaseStatus::Failed {
            return Err(io_error_to_network(resume_error()));
        }
        result
    }
}

pub(super) struct WorkBudget<'a> {
    limiter: &'a InboundWorkLimiter,
}

impl WorkBudget<'_> {
    pub(super) fn run<T>(&self, callback: impl FnOnce() -> Result<T>) -> Result<T> {
        self.limiter.run_for_source(callback)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LeaseStatus {
    Active,
    Paused,
    Failed,
    Released,
}

struct CallbackLease {
    state: Arc<Mutex<State>>,
    has_source_budget: bool,
    status: Cell<LeaseStatus>,
}

thread_local! {
    // Rc keeps permits on their callback thread; Weak avoids extending their
    // lifetime. The shared counter itself remains Send + Sync through Arc.
    static CALLBACK_LEASES: RefCell<Vec<Weak<CallbackLease>>> = const { RefCell::new(Vec::new()) };
}

struct CallbackPermit {
    lease: Rc<CallbackLease>,
}

impl Drop for CallbackPermit {
    fn drop(&mut self) {
        if self.lease.status.replace(LeaseStatus::Released) == LeaseStatus::Active {
            release_slot(&self.lease);
        }
        CALLBACK_LEASES.with(|leases| {
            leases.borrow_mut().retain(|weak| {
                weak.upgrade()
                    .is_some_and(|lease| !Rc::ptr_eq(&lease, &self.lease))
            });
        });
    }
}

fn release_slot(lease: &CallbackLease) {
    let mut state = lease
        .state
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    debug_assert!(state.active > 0);
    state.active = state.active.saturating_sub(1);
}

fn resume_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::WouldBlock,
        "inbound callback slot unavailable after network I/O; retry later",
    )
}

fn check_callback_leases() -> io::Result<()> {
    CALLBACK_LEASES.with(|leases| {
        if leases
            .borrow()
            .iter()
            .filter_map(Weak::upgrade)
            .any(|lease| lease.status.get() == LeaseStatus::Failed)
        {
            return Err(resume_error());
        }
        Ok(())
    })
}

struct CallbackIoPause {
    leases: Vec<Rc<CallbackLease>>,
    completed: bool,
}

impl CallbackIoPause {
    fn new() -> io::Result<Self> {
        check_callback_leases()?;
        let leases = CALLBACK_LEASES.with(|registered| {
            registered
                .borrow()
                .iter()
                .filter_map(Weak::upgrade)
                .filter(|lease| lease.status.get() == LeaseStatus::Active)
                .collect::<Vec<_>>()
        });
        for lease in &leases {
            release_slot(lease);
            lease.status.set(LeaseStatus::Paused);
        }
        Ok(Self {
            leases,
            completed: false,
        })
    }

    fn fail_closed(&self) {
        for lease in &self.leases {
            match lease.status.get() {
                LeaseStatus::Active => {
                    release_slot(lease);
                    lease.status.set(LeaseStatus::Failed);
                }
                LeaseStatus::Paused => lease.status.set(LeaseStatus::Failed),
                LeaseStatus::Failed | LeaseStatus::Released => {}
            }
        }
    }

    fn resume(&mut self) -> io::Result<()> {
        self.completed = true;
        for lease in &self.leases {
            if lease.status.get() != LeaseStatus::Paused {
                continue;
            }
            let admitted = lease
                .state
                .lock()
                .map(|mut state| {
                    if state.active >= MAX_ACTIVE_CALLBACKS {
                        false
                    } else {
                        state.active += 1;
                        lease.status.set(LeaseStatus::Active);
                        true
                    }
                })
                .unwrap_or(false);
            if !admitted {
                self.fail_closed();
                return Err(resume_error());
            }
        }
        Ok(())
    }
}

impl Drop for CallbackIoPause {
    fn drop(&mut self) {
        if !self.completed {
            if thread::panicking() {
                // The callback is unwinding; do not reserve slots or panic a
                // second time while its permits are being destroyed.
                self.fail_closed();
            } else {
                let _ = self.resume();
            }
        }
    }
}

/// Release callback CPU slots only while waiting for synchronous network I/O.
/// Tokens and deadlines remain charged. Resume never queues behind another
/// callback. Trusted callbacks must stop validation on an I/O error; the outer
/// `run` also rejects a swallowed resume error and later library work fails.
pub(crate) fn with_callback_io<T>(operation: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    let mut pause = CallbackIoPause::new()?;
    let result = operation();
    pause.resume()?;
    result
}

/// Charge nested message bodies against the global bucket before allocating
/// or decoding them. The surrounding handler has already charged its source.
pub(crate) fn charge_callback_frame(payload_bytes: usize) -> io::Result<()> {
    let states = CALLBACK_LEASES.with(|leases| {
        leases
            .borrow()
            .iter()
            .filter_map(Weak::upgrade)
            .filter(|lease| lease.status.get() == LeaseStatus::Active)
            .filter(|lease| lease.has_source_budget)
            .map(|lease| Arc::clone(&lease.state))
            .fold(Vec::<Arc<Mutex<State>>>::new(), |mut states, state| {
                if !states.iter().any(|present| Arc::ptr_eq(present, &state)) {
                    states.push(state);
                }
                states
            })
    });
    let units = byte_units(payload_bytes);
    for shared in states {
        let mut state = shared
            .lock()
            .map_err(|_| io::Error::other("inbound callback admission lock poisoned"))?;
        state.global.refill(GLOBAL_CAPACITY, Instant::now());
        if units > state.global.units {
            return Err(resume_error());
        }
        state.global.units -= units;
    }
    Ok(())
}

fn byte_units(bytes: usize) -> u64 {
    1 + bytes.div_ceil(BYTES_PER_UNIT) as u64
}

fn work_units(payload: &MessagePayload) -> Option<u64> {
    Some(match payload {
        MessagePayload::Ping(_)
        | MessagePayload::Pong(_)
        | MessagePayload::GetTime(_)
        | MessagePayload::RespTime(_)
        | MessagePayload::Bye(_) => return None,
        MessagePayload::Transaction(message) => byte_units(message.transaction_data.len()),
        MessagePayload::Block(message) => byte_units(message.block_data.len()),
        MessagePayload::Evidence(message) => byte_units(message.evidence_data.len()),
        MessagePayload::Pbft(message) => byte_units(message.message_data.len()),
        // Cached evidence lookup can itself verify a batch of signatures;
        // charge each requested item before the callback, including repeats.
        MessagePayload::EvidenceInventory(message) => message.evidence_hashes.len().max(1) as u64,
        MessagePayload::GetEvidence(message) => message.evidence_hashes.len().max(1) as u64,
        MessagePayload::TransactionInventory(message) => {
            1 + message.tx_hashes.len().div_ceil(16) as u64
        }
        MessagePayload::GetTransaction(message) => 1 + message.tx_hashes.len().div_ceil(16) as u64,
        MessagePayload::GetBlockTxs(message) => {
            1 + (message.tx_hashes.len() + message.transaction_indices.len()).div_ceil(16) as u64
        }
        MessagePayload::CompactBlock(message) => {
            let bytes = message
                .prefilled_transactions
                .iter()
                .fold(message.block_header.len(), |total, tx| {
                    total.saturating_add(tx.transaction_data.len())
                });
            let identifiers = message
                .tx_hashes
                .len()
                .saturating_mul(NulsHash::LENGTH)
                .saturating_add(message.short_ids.len().saturating_mul(8));
            byte_units(bytes.saturating_add(identifiers))
        }
        MessagePayload::AiModels(message) => byte_units(
            message
                .models
                .iter()
                .fold(0usize, |sum, model| sum.saturating_add(model.len())),
        ),
        MessagePayload::AiModelInventory(message) => message.model_ids.len().max(1) as u64,
        MessagePayload::GetAiModels(message) => message.model_ids.len().max(1) as u64,
        // Includes snapshot providers and inventory/storage callbacks. Every
        // callback enters admission; unknown/no-op messages also cost a unit.
        _ => 1,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(value: u8) -> PeerId {
        PeerId([value; NulsHash::LENGTH])
    }
    fn ip() -> IpAddr {
        "192.0.2.1".parse().unwrap()
    }

    #[test]
    fn callback_concurrency_is_shared_and_released() {
        let limiter = InboundWorkLimiter::new();
        let permits: Vec<_> = (0..MAX_ACTIVE_CALLBACKS)
            .map(|_| limiter.acquire_slot().unwrap())
            .collect();
        assert!(limiter.run(|| Ok(())).is_err());
        drop(permits);
        assert!(limiter.run(|| Ok(())).is_ok());
    }

    #[test]
    fn nested_callback_io_pauses_each_slot_once_without_resetting_tokens() {
        let limiter = InboundWorkLimiter::new();
        let _work = limiter
            .acquire_units(ip(), peer(1), 3, Instant::now())
            .unwrap();
        limiter
            .run(|| {
                limiter.run(|| {
                    assert_eq!(limiter.state.lock().unwrap().active, 2);
                    with_callback_io(|| {
                        assert_eq!(limiter.state.lock().unwrap().active, 0);
                        with_callback_io(|| {
                            assert_eq!(limiter.state.lock().unwrap().active, 0);
                            Ok(())
                        })?;
                        assert_eq!(limiter.state.lock().unwrap().active, 0);
                        Ok(())
                    })
                    .map_err(io_error_to_network)?;
                    assert_eq!(limiter.state.lock().unwrap().active, 2);
                    Ok(())
                })
            })
            .unwrap();
        let state = limiter.state.lock().unwrap();
        assert_eq!(state.active, 0);
        assert_eq!(state.global.units, GLOBAL_CAPACITY - 3);
        assert_eq!(state.ips[&ip()].units, SOURCE_CAPACITY - 3);
        assert_eq!(state.peers[&peer(1)].units, SOURCE_CAPACITY - 3);
    }

    #[test]
    fn stalled_outbound_socket_reads_leave_slots_for_honest_callbacks() {
        use std::sync::mpsc;
        let limiter = Arc::new(InboundWorkLimiter::new());
        let (started_tx, started_rx) = mpsc::channel();
        let mut writers = Vec::new();
        let mut workers = Vec::new();
        for _ in 0..MAX_ACTIVE_CALLBACKS {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let writer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (reader, _) = listener.accept().unwrap();
            reader
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            writers.push(writer);
            let limiter = Arc::clone(&limiter);
            let started_tx = started_tx.clone();
            workers.push(thread::spawn(move || {
                limiter.run(|| {
                    let mut reader =
                        deadline_io::DeadlineTcpStream::new(reader).map_err(io_error_to_network)?;
                    started_tx.send(()).unwrap();
                    reader.read_exact(&mut [0]).map_err(io_error_to_network)
                })
            }));
        }
        for _ in 0..MAX_ACTIVE_CALLBACKS {
            started_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        }
        let wait_until = Instant::now() + Duration::from_secs(1);
        while limiter.state.lock().unwrap().active != 0 {
            assert!(
                Instant::now() < wait_until,
                "outbound read held a callback slot"
            );
            thread::yield_now();
        }
        assert!(limiter.run(|| Ok(())).is_ok());
        for writer in &mut writers {
            writer.write_all(&[1]).unwrap();
        }
        for worker in workers {
            worker.join().unwrap().unwrap();
        }
        assert_eq!(limiter.state.lock().unwrap().active, 0);
    }

    #[test]
    fn callback_io_resume_contention_fails_closed_without_slot_leaks() {
        use std::sync::mpsc;
        let limiter = Arc::new(InboundWorkLimiter::new());
        let (begin_tx, begin_rx) = mpsc::channel();
        let (held_tx, held_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let competing_limiter = Arc::clone(&limiter);
        let competitor = thread::spawn(move || {
            begin_rx.recv().unwrap();
            let permits: Vec<_> = (0..MAX_ACTIVE_CALLBACKS)
                .map(|_| competing_limiter.acquire_slot().unwrap())
                .collect();
            held_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            drop(permits);
        });
        let result = limiter.run(|| {
            let error = with_callback_io(|| {
                begin_tx.send(()).unwrap();
                held_rx.recv_timeout(Duration::from_secs(1)).unwrap();
                Ok(())
            })
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
            // A trusted callback may swallow a missing-transaction fetch error.
            // Its terminal lease must still prohibit more library work and
            // prevent the callback's success result from escaping admission.
            assert!(limiter.run(|| Ok(())).is_err());
            let invoked = Cell::new(false);
            assert!(with_callback_io(|| {
                invoked.set(true);
                Ok(())
            })
            .is_err());
            assert!(!invoked.get());
            Ok(())
        });
        assert!(result.is_err());
        assert_eq!(limiter.state.lock().unwrap().active, MAX_ACTIVE_CALLBACKS);
        release_tx.send(()).unwrap();
        competitor.join().unwrap();
        assert_eq!(limiter.state.lock().unwrap().active, 0);
        assert!(limiter.run(|| Ok(())).is_ok());
    }

    #[test]
    fn callback_io_unwind_releases_paused_slots_and_thread_registration() {
        let limiter = InboundWorkLimiter::new();
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _: Result<()> = limiter.run(|| {
                with_callback_io(|| -> io::Result<()> { panic!("test unwind during I/O") })
                    .map_err(io_error_to_network)
            });
        }));
        assert!(panic.is_err());
        assert_eq!(limiter.state.lock().unwrap().active, 0);
        assert!(limiter.run(|| Ok(())).is_ok());
    }

    #[test]
    fn reconnect_and_identity_rotation_cannot_reset_ip_work() {
        let limiter = InboundWorkLimiter::new();
        let now = Instant::now();
        drop(
            limiter
                .acquire_units(ip(), peer(1), SOURCE_CAPACITY, now)
                .unwrap(),
        );
        assert!(limiter.acquire_units(ip(), peer(1), 1, now).is_err());
        assert!(limiter.acquire_units(ip(), peer(2), 1, now).is_err());
        assert!(limiter
            .acquire_units("::ffff:192.0.2.1".parse().unwrap(), peer(3), 1, now)
            .is_err());
        assert!(limiter
            .acquire_units(ip(), peer(1), 1, now + REFILL_INTERVAL)
            .is_ok());
    }

    #[test]
    fn rotating_both_ip_and_identity_cannot_reset_global_work() {
        let limiter = InboundWorkLimiter::new();
        let now = Instant::now();
        drop(
            limiter
                .acquire_units(ip(), peer(1), SOURCE_CAPACITY, now)
                .unwrap(),
        );
        drop(
            limiter
                .acquire_units("192.0.2.2".parse().unwrap(), peer(2), SOURCE_CAPACITY, now)
                .unwrap(),
        );
        assert!(limiter
            .acquire_units("192.0.2.3".parse().unwrap(), peer(3), 1, now)
            .is_err());
    }

    #[test]
    fn nested_block_charge_does_not_hold_a_slot_and_exhausts_source_allowance() {
        let limiter = InboundWorkLimiter::new();
        let now = Instant::now();
        let nested_units = byte_units(MAX_PAYLOAD_SIZE);
        assert!(limiter
            .charge_units(ip(), peer(0), nested_units, now)
            .is_ok());
        assert!(limiter
            .charge_units(ip(), peer(0), nested_units, now)
            .is_err());
        assert_eq!(limiter.state.lock().unwrap().active, 0);
        assert!(limiter.run(|| Ok(())).is_ok());
        // A complete maximum-size compact hash list remains admissible.
        let compact = MessagePayload::CompactBlock(CompactBlockMessage {
            block_hash: NulsHash::default(),
            height: 1,
            block_header: Vec::new(),
            tx_hashes: vec![NulsHash::default(); MAX_COMPACT_BLOCK_TRANSACTIONS],
            nonce: None,
            short_ids: Vec::new(),
            prefilled_transactions: Vec::new(),
        });
        assert!(work_units(&compact).unwrap() <= SOURCE_CAPACITY);
    }

    #[test]
    fn replayed_transactions_and_cached_evidence_are_charged_before_handler() {
        let limiter = InboundWorkLimiter::new();
        let tx = MessagePayload::Transaction(TransactionMessage {
            transaction_data: vec![0; 4096],
        });
        for _ in 0..SOURCE_CAPACITY / 2 {
            drop(limiter.acquire(ip(), peer(1), &tx).unwrap());
        }
        assert!(limiter.acquire(ip(), peer(1), &tx).is_err());
        let inventory = MessagePayload::EvidenceInventory(EvidenceInventoryMessage {
            evidence_hashes: vec![NulsHash::default(); 33],
        });
        assert_eq!(work_units(&inventory), Some(33));
        assert_eq!(
            work_units(&MessagePayload::Ping(PingMessage { random_code: 1 })),
            None
        );
    }

    #[test]
    fn nested_parent_responses_spend_global_budget_before_decode() {
        let limiter = InboundWorkLimiter::new();
        let now = Instant::now();
        let budget = limiter.acquire_units(ip(), peer(14), 2, now).unwrap();
        let frame_units = byte_units(MAX_PAYLOAD_SIZE);
        let reserved_other_peer = GLOBAL_CAPACITY - 2 - 2 * frame_units;
        drop(
            limiter
                .acquire_units(
                    "192.0.2.2".parse().unwrap(),
                    peer(15),
                    reserved_other_peer,
                    now,
                )
                .unwrap(),
        );
        budget
            .run(|| {
                charge_callback_frame(MAX_PAYLOAD_SIZE).unwrap();
                charge_callback_frame(MAX_PAYLOAD_SIZE).unwrap();
                assert!(charge_callback_frame(MAX_PAYLOAD_SIZE).is_err());
                Ok(())
            })
            .unwrap();
        let state = limiter.state.lock().unwrap();
        assert_eq!(state.active, 0);
        assert_eq!(state.global.units, 0);
        assert_eq!(state.ips.get(&ip()).unwrap().units, SOURCE_CAPACITY - 2);
        assert_eq!(
            state.peers.get(&peer(14)).unwrap().units,
            SOURCE_CAPACITY - 2
        );
    }

    #[test]
    fn runtime_rejects_expensive_inventory_before_callback_and_keeps_valid_route() {
        struct Handler(AtomicUsize);
        impl EvidenceMessageHandler for Handler {
            fn receive_evidence(&self, _bytes: &[u8]) -> Result<()> {
                Ok(())
            }
            fn missing_evidence_from(
                &self,
                _peer: Option<PeerId>,
                hashes: &[NulsHash],
            ) -> Result<Vec<NulsHash>> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(hashes.to_vec())
            }
        }
        let handler = Arc::new(Handler(AtomicUsize::new(0)));
        let config = |id| NodeRuntimeConfig {
            magic_number: DEFAULT_MAGIC_NUMBER,
            chain_id: 1,
            genesis_hash: NulsHash::default(),
            node_id: peer(id),
            protocol_version: DEFAULT_PROTOCOL_VERSION,
            best_height: 0,
            best_hash: NulsHash::default(),
            advertised_addr: PeerAddr::new(TransportType::Tcp, "127.0.0.1", 18001).unwrap(),
            supports_consensus: false,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            max_addresses_per_source: MAX_ADDR_RESPONSE,
            snap_sync_provider: None,
            block_message_handler: None,
            transaction_message_handler: None,
            evidence_message_handler: Some(handler.clone()),
        };
        let receiver = NodeRuntime::start(config(1)).unwrap();
        let sender = NodeRuntime::start(config(2)).unwrap();
        let client = sender.client();
        let (mut stream, codec, _) = client
            .connect_handshaked_stream(receiver.local_addr())
            .unwrap();
        write_message(
            &mut stream,
            &codec,
            &MessagePayload::EvidenceInventory(EvidenceInventoryMessage {
                evidence_hashes: vec![NulsHash::default(); SOURCE_CAPACITY as usize + 1],
            }),
        )
        .unwrap();
        assert!(read_message(&mut stream, &codec).is_err());
        assert_eq!(handler.0.load(Ordering::SeqCst), 0);
        let (mut stream, codec, _) = client
            .connect_handshaked_stream(receiver.local_addr())
            .unwrap();
        write_message(
            &mut stream,
            &codec,
            &MessagePayload::EvidenceInventory(EvidenceInventoryMessage {
                evidence_hashes: vec![NulsHash::default()],
            }),
        )
        .unwrap();
        assert!(matches!(
            read_message(&mut stream, &codec).unwrap(),
            MessagePayload::GetEvidence(_)
        ));
        assert_eq!(handler.0.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn stalled_block_transfers_leave_callback_slots_for_honest_transactions() {
        struct Handler(AtomicUsize);
        impl BlockMessageHandler for Handler {
            fn receive_block(&self, _bytes: &[u8]) -> Result<()> {
                Ok(())
            }
        }
        impl TransactionMessageHandler for Handler {
            fn receive_transaction(&self, _bytes: &[u8]) -> Result<()> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        }
        let handler = Arc::new(Handler(AtomicUsize::new(0)));
        let config = |id| NodeRuntimeConfig {
            magic_number: DEFAULT_MAGIC_NUMBER,
            chain_id: 1,
            genesis_hash: NulsHash::default(),
            node_id: peer(id),
            protocol_version: DEFAULT_PROTOCOL_VERSION,
            best_height: 0,
            best_hash: NulsHash::default(),
            advertised_addr: PeerAddr::new(TransportType::Tcp, "127.0.0.1", 18001).unwrap(),
            supports_consensus: false,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            max_addresses_per_source: MAX_ADDR_RESPONSE,
            snap_sync_provider: None,
            block_message_handler: Some(handler.clone()),
            transaction_message_handler: Some(handler.clone()),
            evidence_message_handler: None,
        };
        let receiver = NodeRuntime::start(config(1)).unwrap();
        let sender = NodeRuntime::start(config(2)).unwrap();
        let client = sender.client();
        let mut stalled = Vec::new();
        for _ in 0..MAX_ACTIVE_CALLBACKS {
            let (mut stream, codec, _) = client
                .connect_handshaked_stream(receiver.local_addr())
                .unwrap();
            write_message(
                &mut stream,
                &codec,
                &MessagePayload::NewBlockHash(NewBlockHashMessage {
                    block_hash: NulsHash::digest([7]),
                    height: 1,
                }),
            )
            .unwrap();
            assert!(matches!(
                read_message(&mut stream, &codec).unwrap(),
                MessagePayload::GetBlock(_)
            ));
            stalled.push(stream);
        }
        let (mut stream, codec, _) = client
            .connect_handshaked_stream(receiver.local_addr())
            .unwrap();
        write_message(
            &mut stream,
            &codec,
            &MessagePayload::Transaction(TransactionMessage {
                transaction_data: vec![1],
            }),
        )
        .unwrap();
        write_message(
            &mut stream,
            &codec,
            &MessagePayload::Ping(PingMessage { random_code: 42 }),
        )
        .unwrap();
        assert!(matches!(
            read_message(&mut stream, &codec).unwrap(),
            MessagePayload::Pong(PongMessage { random_code: 42 })
        ));
        assert_eq!(handler.0.load(Ordering::SeqCst), 1);
        drop(stalled);
    }
}
