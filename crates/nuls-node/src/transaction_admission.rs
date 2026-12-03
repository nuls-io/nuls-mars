//! Bounded admission work, shared by peer and RPC transaction submission.

use super::*;

const MAX_IN_FLIGHT: usize = 4;
const MAX_PEER_BUDGETS: usize = 1024;
const PEER_WORK_CAPACITY: u64 = 64;
const REFILL_PERIOD: Duration = Duration::from_secs(5);

#[derive(Debug, Default)]
pub(super) struct AdmissionState {
    in_flight: HashMap<NulsHash, u64>,
    peers: HashMap<PeerId, PeerBudget>,
}

#[derive(Debug)]
struct PeerBudget {
    units: u64,
    refill_at: Instant,
    last_used: Instant,
}

pub(super) struct ValidationGuard<'a> {
    service: &'a NodeTransactionService,
    hash: NulsHash,
}

impl Drop for ValidationGuard<'_> {
    fn drop(&mut self) {
        // A failed or unwinding validation must never strand its reservation.
        let mut state = self
            .service
            .admission
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        state.in_flight.remove(&self.hash);
    }
}

impl NodeTransactionService {
    pub(super) fn begin_validation(
        &self,
        transaction: &Transaction,
        peer: Option<PeerId>,
    ) -> std::result::Result<Option<ValidationGuard<'_>>, String> {
        let hash = transaction.hash();
        if self
            .pool
            .lock()
            .map_err(|_| "transaction pool lock poisoned")?
            .contains(&hash)
        {
            return Ok(None);
        }
        {
            let pool = self
                .pool
                .lock()
                .map_err(|_| "transaction pool lock poisoned")?;
            let status = pool.status();
            if status.pending_count >= status.max_size
                || status
                    .memory_usage
                    .saturating_add(transaction.serialized_size() as u64)
                    > status.max_memory_bytes
            {
                return Err("transaction pool admission capacity reached; retry later".to_owned());
            }
        }
        let mut state = self
            .admission
            .lock()
            .map_err(|_| "transaction admission lock poisoned")?;
        if state.in_flight.contains_key(&hash)
            || self
                .pool
                .lock()
                .map_err(|_| "transaction pool lock poisoned")?
                .contains(&hash)
        {
            return Ok(None);
        }
        if state.in_flight.len() >= MAX_IN_FLIGHT {
            return Err("transaction validation capacity reached; retry later".to_owned());
        }
        let reserved_bytes = state
            .in_flight
            .values()
            .try_fold(0u64, |total, size| total.checked_add(*size))
            .ok_or("in-flight transaction byte accounting overflow")?;
        let transaction_bytes = transaction.serialized_size() as u64;
        let status = self
            .pool
            .lock()
            .map_err(|_| "transaction pool lock poisoned")?
            .status();
        if status.pending_count.saturating_add(state.in_flight.len()) >= status.max_size
            || status
                .memory_usage
                .saturating_add(reserved_bytes)
                .saturating_add(transaction_bytes)
                > status.max_memory_bytes
        {
            return Err("transaction pool reserved admission capacity reached".to_owned());
        }
        if let Some(peer) = peer {
            let now = Instant::now();
            state
                .peers
                .retain(|_, budget| now.duration_since(budget.last_used) < Duration::from_secs(60));
            if !state.peers.contains_key(&peer) && state.peers.len() >= MAX_PEER_BUDGETS {
                return Err("peer transaction work budget capacity reached".to_owned());
            }
            let gas = transaction
                .contract_gas_fee_caps()
                .map_err(|error| error.to_string())?
                .map(|fees| fees.gas_limit)
                .unwrap_or(0);
            let units = 1 + gas.div_ceil(1_000_000);
            let budget = state.peers.entry(peer).or_insert(PeerBudget {
                units: PEER_WORK_CAPACITY,
                refill_at: now,
                last_used: now,
            });
            if now.duration_since(budget.refill_at) >= REFILL_PERIOD {
                budget.units = PEER_WORK_CAPACITY;
                budget.refill_at = now;
            }
            budget.last_used = now;
            if units > budget.units {
                return Err("peer transaction execution work budget exceeded".to_owned());
            }
            budget.units -= units;
        }
        state.in_flight.insert(hash, transaction_bytes);
        Ok(Some(ValidationGuard {
            service: self,
            hash,
        }))
    }
}
