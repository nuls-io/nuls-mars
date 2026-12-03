//! Bounded single-flight for simultaneous, identical public SQL reads.
//!
//! This is NOT a response cache: a completed entry is immediately removed.
//! A subsequent request always performs admission and fresh database reads.
//! Only existing waiters share the leader's request-time snapshot. No stale
//! healthy response is retained across an outage, restart or reorganisation.

use std::collections::BTreeMap;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::service_http::PublicHttpResponse;

const MAX_FLIGHTS: usize = 16;
const MAX_KEY_BYTES: usize = 4096;
const MAX_WAITERS_PER_FLIGHT: usize = 128;
const MAX_SHARED_BODY: usize = 1024 * 1024;
const WAIT_BUDGET: Duration = Duration::from_secs(5);

#[derive(Default)]
pub(crate) struct ResponseFlights {
    entries: Mutex<BTreeMap<String, Arc<Flight>>>,
}

#[derive(Default)]
struct FlightState {
    finished: bool,
    response: Option<Arc<PublicHttpResponse>>,
    waiters: usize,
}

#[derive(Default)]
struct Flight {
    state: Mutex<FlightState>,
    changed: Condvar,
}

pub(crate) enum Admission<'a> {
    Leader(Leader<'a>),
    Follower(Follower),
    Saturated,
}

pub(crate) struct Leader<'a> {
    pool: &'a ResponseFlights,
    key: String,
    flight: Arc<Flight>,
}

pub(crate) struct Follower {
    flight: Arc<Flight>,
}

impl ResponseFlights {
    pub(crate) fn admit(&self, key: String) -> Admission<'_> {
        if key.len() > MAX_KEY_BYTES {
            return Admission::Saturated;
        }
        let Ok(mut entries) = self.entries.lock() else {
            return Admission::Saturated;
        };
        if let Some(flight) = entries.get(&key) {
            let Ok(mut state) = flight.state.lock() else {
                return Admission::Saturated;
            };
            if state.waiters >= MAX_WAITERS_PER_FLIGHT {
                return Admission::Saturated;
            }
            state.waiters += 1;
            return Admission::Follower(Follower {
                flight: Arc::clone(flight),
            });
        }
        if entries.len() >= MAX_FLIGHTS {
            return Admission::Saturated;
        }
        let flight = Arc::new(Flight::default());
        entries.insert(key.clone(), Arc::clone(&flight));
        Admission::Leader(Leader {
            pool: self,
            key,
            flight,
        })
    }
}

impl Leader<'_> {
    pub(crate) fn complete(self, response: &PublicHttpResponse) {
        // Only successful, bounded payloads are shared. Errors are never
        // retained or converted into successful responses.
        if response.status == 200 && response.body.len() <= MAX_SHARED_BODY {
            if let Ok(mut state) = self.flight.state.lock() {
                state.response = Some(Arc::new(response.clone()));
            }
        }
        // Drop publishes completion and releases the slot even if the caller
        // unwinds before complete (followers then fail closed).
    }
}

impl Drop for Leader<'_> {
    fn drop(&mut self) {
        if let Ok(mut entries) = self.pool.entries.lock() {
            entries.remove(&self.key);
        }
        if let Ok(mut state) = self.flight.state.lock() {
            state.finished = true;
        }
        self.flight.changed.notify_all();
    }
}

impl Follower {
    pub(crate) fn wait(&self) -> Option<PublicHttpResponse> {
        self.wait_for(WAIT_BUDGET)
    }

    fn wait_for(&self, budget: Duration) -> Option<PublicHttpResponse> {
        let deadline = Instant::now().checked_add(budget)?;
        let mut state = self.flight.state.lock().ok()?;
        while !state.finished {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return None;
            }
            let (next, timed) = self.flight.changed.wait_timeout(state, remaining).ok()?;
            state = next;
            if timed.timed_out() && !state.finished {
                return None;
            }
        }
        state
            .response
            .as_ref()
            .map(|response| response.as_ref().clone())
    }
}

impl Drop for Follower {
    fn drop(&mut self) {
        if let Ok(mut state) = self.flight.state.lock() {
            state.waiters = state.waiters.saturating_sub(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leader<'a>(pool: &'a ResponseFlights, key: &str) -> Leader<'a> {
        match pool.admit(key.into()) {
            Admission::Leader(leader) => leader,
            _ => panic!("expected leader"),
        }
    }

    fn follower(pool: &ResponseFlights, key: &str) -> Follower {
        match pool.admit(key.into()) {
            Admission::Follower(follower) => follower,
            _ => panic!("expected follower"),
        }
    }

    #[test]
    fn shares_only_overlapping_success_and_never_retains_completed_response() {
        let pool = ResponseFlights::default();
        let owner = leader(&pool, "chain-a/blocks/sync-1");
        let waiting = follower(&pool, "chain-a/blocks/sync-1");
        let response = PublicHttpResponse {
            status: 200,
            body: "fresh".into(),
        };
        owner.complete(&response);
        assert_eq!(waiting.wait(), Some(response));
        assert!(pool.entries.lock().unwrap().is_empty());
        let next = leader(&pool, "chain-a/blocks/sync-1");
        drop(next);
    }

    #[test]
    fn distinct_chain_generation_and_request_never_join() {
        let pool = ResponseFlights::default();
        let _a = leader(&pool, "chain-a/blocks/sync-1");
        let _b = leader(&pool, "chain-b/blocks/sync-1");
        let _c = leader(&pool, "chain-a/blocks/sync-2");
        let _d = leader(&pool, "chain-a/transactions/sync-1");
        assert_eq!(pool.entries.lock().unwrap().len(), 4);
    }

    #[test]
    fn errors_oversized_results_and_abandoned_leaders_fail_closed() {
        for result in [
            None,
            Some(PublicHttpResponse {
                status: 503,
                body: "unavailable".into(),
            }),
            Some(PublicHttpResponse {
                status: 200,
                body: "x".repeat(MAX_SHARED_BODY + 1),
            }),
        ] {
            let pool = ResponseFlights::default();
            let owner = leader(&pool, "a");
            let waiting = follower(&pool, "a");
            if let Some(response) = result {
                owner.complete(&response);
            } else {
                drop(owner);
            }
            assert_eq!(waiting.wait(), None);
            assert!(pool.entries.lock().unwrap().is_empty());
        }
    }

    #[test]
    fn bounded_admission_and_timeout_release_waiter_slots() {
        let pool = ResponseFlights::default();
        assert!(matches!(
            pool.admit("x".repeat(MAX_KEY_BYTES + 1)),
            Admission::Saturated
        ));
        let owners = (0..MAX_FLIGHTS)
            .map(|i| leader(&pool, &i.to_string()))
            .collect::<Vec<_>>();
        assert!(matches!(pool.admit("extra".into()), Admission::Saturated));
        let waiting = (0..MAX_WAITERS_PER_FLIGHT)
            .map(|_| follower(&pool, "0"))
            .collect::<Vec<_>>();
        assert!(matches!(pool.admit("0".into()), Admission::Saturated));
        assert_eq!(waiting[0].wait_for(Duration::ZERO), None);
        drop(waiting);
        let _new = follower(&pool, "0");
        drop(owners);
    }

    #[test]
    fn panicking_leader_releases_waiters_and_capacity() {
        let pool = ResponseFlights::default();
        let owner = leader(&pool, "a");
        let waiting = follower(&pool, "a");
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _owner = owner;
            panic!("test-only panic outside locks");
        }));
        assert!(result.is_err());
        assert_eq!(waiting.wait(), None);
        assert!(pool.entries.lock().unwrap().is_empty());
    }

    #[test]
    fn concurrent_waiters_are_all_released() {
        let pool = ResponseFlights::default();
        let owner = leader(&pool, "a");
        let waiting = (0..100).map(|_| follower(&pool, "a")).collect::<Vec<_>>();
        std::thread::scope(|scope| {
            let handles = waiting
                .iter()
                .map(|waiter| scope.spawn(move || waiter.wait()))
                .collect::<Vec<_>>();
            owner.complete(&PublicHttpResponse {
                status: 200,
                body: "snapshot".into(),
            });
            for handle in handles {
                assert_eq!(handle.join().unwrap().unwrap().body, "snapshot");
            }
        });
    }
}
