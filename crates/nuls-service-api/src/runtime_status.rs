//! Per-chain operational status for the private ingestion loop.
//!
//! The browser must be able to distinguish a chain with cached data from a
//! chain that is actively synchronising it. This module records only safe
//! operational metadata: timestamps, source height and failure count. It
//! never retains endpoint URLs, credentials, or upstream error text.

use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

/// Shared state written by one chain poller and read by public request
/// handlers. Atomics keep status reporting independent from the read-model
/// lock and make a failed health request unable to stall ingestion.
pub struct ChainSyncStatus {
    polling_enabled: bool,
    snapshot: RwLock<SyncSnapshot>,
}

#[derive(Debug, Clone, Default)]
struct SyncSnapshot {
    last_attempt_at_ms: Option<u64>,
    last_success_at_ms: Option<u64>,
    source_best_height: Option<u64>,
    // Kept only for reconciliation diagnostics inside the service. The public
    // API deliberately exposes height but never the upstream tip hash.
    source_best_hash: Option<String>,
    indexed_height: Option<u64>,
    consecutive_failures: u32,
    last_progress_at_ms: Option<u64>,
    durable_height: Option<u64>,
    checkpoint_failed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicChainSyncStatus {
    /// `not_polling`, `initializing`, `healthy`, or `degraded`.
    pub state: &'static str,
    pub polling_enabled: bool,
    /// Unix epoch milliseconds as a decimal string. `None` means that no
    /// polling attempt has been made in this process.
    pub last_attempt_at: Option<String>,
    /// Unix epoch milliseconds as a decimal string. `None` means no complete
    /// polling pass has succeeded in this process.
    pub last_success_at: Option<String>,
    pub source_best_height: Option<String>,
    pub indexed_height: Option<String>,
    pub consecutive_failures: String,
    pub lag_blocks: Option<String>,
    pub last_progress_at: Option<String>,
    pub durable_height: Option<String>,
    pub checkpoint_status: &'static str,
}

impl ChainSyncStatus {
    pub const fn new(polling_enabled: bool) -> Self {
        Self {
            polling_enabled,
            snapshot: RwLock::new(SyncSnapshot {
                last_attempt_at_ms: None,
                last_success_at_ms: None,
                source_best_height: None,
                source_best_hash: None,
                indexed_height: None,
                consecutive_failures: 0,
                last_progress_at_ms: None,
                durable_height: None,
                checkpoint_failed: false,
            }),
        }
    }

    pub fn record_attempt(&self) {
        self.write_snapshot().last_attempt_at_ms = Some(unix_epoch_millis());
    }

    pub fn record_success(
        &self,
        source_best_height: u64,
        source_best_hash: &str,
        indexed_height: Option<u64>,
    ) {
        let now = unix_epoch_millis();
        let snapshot = &mut *self.write_snapshot();
        snapshot.last_attempt_at_ms = Some(now);
        snapshot.last_success_at_ms = Some(now);
        snapshot.last_progress_at_ms = Some(now);
        snapshot.source_best_height = Some(source_best_height);
        snapshot.source_best_hash = Some(source_best_hash.to_owned());
        snapshot.indexed_height = indexed_height;
        snapshot.consecutive_failures = 0;
    }

    /// Records bounded catch-up progress without claiming that the source tip
    /// was reconciled. Such a pass must not enable public data reads.
    pub fn record_progress(
        &self,
        source_best_height: u64,
        source_best_hash: &str,
        indexed_height: Option<u64>,
    ) {
        let snapshot = &mut *self.write_snapshot();
        snapshot.last_progress_at_ms = Some(unix_epoch_millis());
        snapshot.source_best_height = Some(source_best_height);
        snapshot.source_best_hash = Some(source_best_hash.to_owned());
        snapshot.indexed_height = indexed_height;
        snapshot.consecutive_failures = 0;
    }

    pub fn record_failure(&self) {
        let snapshot = &mut *self.write_snapshot();
        snapshot.consecutive_failures = snapshot.consecutive_failures.saturating_add(1);
    }

    pub fn record_checkpoint(&self, height: Option<u64>, succeeded: bool) {
        let snapshot = &mut *self.write_snapshot();
        snapshot.checkpoint_failed = !succeeded;
        if succeeded {
            snapshot.durable_height = height;
        }
    }

    pub fn public(&self) -> PublicChainSyncStatus {
        let snapshot = self.read_snapshot();
        let consecutive_failures = snapshot.consecutive_failures;
        let lag = snapshot
            .source_best_height
            .zip(snapshot.indexed_height)
            .map(|(source, indexed)| source.saturating_sub(indexed));
        let stale = snapshot
            .last_progress_at_ms
            .is_some_and(|last| unix_epoch_millis().saturating_sub(last) > 180_000);
        let state = if !self.polling_enabled {
            "not_polling"
        } else if consecutive_failures > 0 || stale || snapshot.checkpoint_failed {
            "degraded"
        } else if lag.is_some_and(|value| value > 12) {
            "catching_up"
        } else if snapshot.last_success_at_ms.is_some() {
            "healthy"
        } else {
            "initializing"
        };
        PublicChainSyncStatus {
            state,
            polling_enabled: self.polling_enabled,
            last_attempt_at: snapshot.last_attempt_at_ms.map(|value| value.to_string()),
            last_success_at: snapshot.last_success_at_ms.map(|value| value.to_string()),
            source_best_height: snapshot.source_best_height.map(|value| value.to_string()),
            indexed_height: snapshot.indexed_height.map(|value| value.to_string()),
            consecutive_failures: consecutive_failures.to_string(),
            lag_blocks: lag.map(|value| value.to_string()),
            last_progress_at: snapshot.last_progress_at_ms.map(|value| value.to_string()),
            durable_height: snapshot.durable_height.map(|value| value.to_string()),
            checkpoint_status: if snapshot.checkpoint_failed {
                "failed"
            } else if snapshot.durable_height.is_some() {
                "available"
            } else {
                "pending"
            },
        }
    }

    pub const fn polling_enabled(&self) -> bool {
        self.polling_enabled
    }

    fn read_snapshot(&self) -> SyncSnapshot {
        self.snapshot
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn write_snapshot(&self) -> std::sync::RwLockWriteGuard<'_, SyncSnapshot> {
        self.snapshot
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

fn unix_epoch_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_state_is_explicit_before_after_and_during_poll_failures() {
        let disabled = ChainSyncStatus::new(false);
        assert_eq!(disabled.public().state, "not_polling");

        let status = ChainSyncStatus::new(true);
        assert_eq!(status.public().state, "initializing");
        status.record_attempt();
        assert!(status.public().last_attempt_at.is_some());
        status.record_progress(0, "00", Some(0));
        let catching_up = status.public();
        assert_eq!(catching_up.state, "initializing");
        assert_eq!(catching_up.source_best_height.as_deref(), Some("0"));
        status.record_success(0, "00", Some(0));
        let healthy = status.public();
        assert_eq!(healthy.state, "healthy");
        assert_eq!(healthy.source_best_height.as_deref(), Some("0"));
        assert_eq!(healthy.indexed_height.as_deref(), Some("0"));
        status.record_failure();
        let degraded = status.public();
        assert_eq!(degraded.state, "degraded");
        assert_eq!(degraded.consecutive_failures, "1");
    }

    #[test]
    fn catchup_checkpoint_failure_and_stale_success_are_not_healthy() {
        let status = ChainSyncStatus::new(true);
        status.record_success(100, "aa", Some(100));
        status.record_progress(200, "bb", Some(150));
        assert_eq!(status.public().state, "catching_up");
        assert_eq!(status.public().lag_blocks.as_deref(), Some("50"));
        status.record_checkpoint(Some(150), false);
        assert_eq!(status.public().state, "degraded");
        status.record_success(200, "bb", Some(200));
        status.record_checkpoint(Some(200), true);
        assert_eq!(status.public().durable_height.as_deref(), Some("200"));
        assert_eq!(status.public().state, "healthy");
        status.write_snapshot().last_progress_at_ms = Some(0);
        assert_eq!(status.public().state, "degraded");
    }
}
