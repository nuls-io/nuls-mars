//! Iterative missing-parent discovery with bounded restart checkpoints.

use super::*;

pub(super) const REQUESTS_PER_BATCH: usize = 32;
pub(super) const BYTES_PER_BATCH: usize = 8 * 1024 * 1024;
const MAX_GOALS: usize = 64;
const MAX_CHECKPOINTS: usize = 128;

#[derive(Clone, Copy)]
pub(super) struct Target {
    pub hash: NulsHash,
    pub height: u64,
    pub source: Option<PeerId>,
    pub goal: NulsHash,
}

struct Goal {
    target: Target,
    cursor: Option<Target>,
    failures: u32,
    retry_at: Instant,
}

#[derive(Default)]
pub(super) struct Pending {
    goals: Vec<Goal>,
    checkpoints: Vec<Target>,
    continuation: Option<Target>,
    current: Option<Target>,
    owner: Option<thread::ThreadId>,
    quarantined: VecDeque<(NulsHash, Option<PeerId>, Instant)>,
    batch_goal: Option<NulsHash>,
    last_goal: Option<NulsHash>,
}

impl Pending {
    pub(super) fn enqueue(&mut self, mut goal: Target, mut parent: Target) -> NetworkResult<()> {
        if self.owner == Some(thread::current().id()) {
            if let Some(current) = self.current {
                if parent.hash == current.hash {
                    return Err(NetworkError::InvalidCommand(
                        "missing-parent cursor does not descend".to_owned(),
                    ));
                }
                if goal.hash == current.hash && parent.height < current.height {
                    parent.goal = current.goal;
                    self.continuation = Some(parent);
                    return Ok(());
                }
            }
        }
        goal.goal = goal.hash;
        parent.goal = goal.hash;
        self.prune_quarantine();
        if self
            .quarantined
            .iter()
            .any(|(hash, source, _)| *hash == goal.hash && *source == goal.source)
        {
            return Err(NetworkError::InvalidCommand(
                "missing-parent goal is quarantined after an invalid response".to_owned(),
            ));
        }
        if !self
            .goals
            .iter()
            .any(|saved| saved.target.hash == goal.hash)
        {
            if self.goals.len() >= MAX_GOALS {
                if let Some((index, _)) = self
                    .goals
                    .iter()
                    .enumerate()
                    .filter(|(_, goal)| goal.failures > 0)
                    .max_by_key(|(_, goal)| (goal.failures, goal.target.height))
                {
                    let removed = self.goals.swap_remove(index).target.hash;
                    self.checkpoints.retain(|target| target.goal != removed);
                    if self
                        .continuation
                        .is_some_and(|cursor| cursor.goal == removed)
                    {
                        self.continuation = None;
                    }
                } else {
                    return Err(NetworkError::InvalidCommand(
                        "missing-parent target queue is full; retry later".to_owned(),
                    ));
                }
            }
            self.goals.push(Goal {
                target: goal,
                cursor: Some(parent),
                failures: 0,
                retry_at: Instant::now(),
            });
        }
        // The active descent always wins over a new announcement. Its cursor
        // must survive a batch boundary even when higher tips arrive.
        if self.continuation.is_none() && self.current.is_none() {
            self.continuation = Some(parent);
        }
        Ok(())
    }

    pub(super) fn start(&mut self) -> bool {
        if self.owner.is_some() {
            return false;
        }
        self.owner = Some(thread::current().id());
        self.batch_goal = None;
        true
    }

    pub(super) fn next(&mut self, best_height: u64, failed: &HashSet<NulsHash>) -> Option<Target> {
        self.goals.retain(|goal| goal.target.height > best_height);
        let now = Instant::now();
        let retained = self
            .goals
            .iter()
            .map(|goal| goal.target.hash)
            .collect::<HashSet<_>>();
        let eligible = self
            .goals
            .iter()
            .filter(|goal| goal.retry_at <= now && !failed.contains(&goal.target.hash))
            .map(|goal| goal.target.hash)
            .collect::<HashSet<_>>();
        let selected = self
            .batch_goal
            .filter(|hash| eligible.contains(hash))
            .or_else(|| {
                let count = self.goals.len();
                if count == 0 {
                    return None;
                }
                let start = self
                    .last_goal
                    .and_then(|hash| self.goals.iter().position(|goal| goal.target.hash == hash))
                    .map_or(0, |index| (index + 1) % count);
                (0..count)
                    .map(|offset| &self.goals[(start + offset) % count])
                    .find(|goal| eligible.contains(&goal.target.hash))
                    .map(|goal| goal.target.hash)
            });
        self.batch_goal = selected;
        if let Some(hash) = selected {
            self.last_goal = Some(hash);
        }
        let selected = selected?;
        if self
            .continuation
            .is_some_and(|cursor| !retained.contains(&cursor.goal))
        {
            self.continuation = None;
        }
        let target = self
            .continuation
            .take()
            .filter(|target| target.goal == selected)
            .or_else(|| {
                self.goals
                    .iter()
                    .find(|goal| goal.target.hash == selected)
                    .and_then(|goal| goal.cursor)
            })
            .or_else(|| {
                self.checkpoints.retain(|target| {
                    target.height > best_height && retained.contains(&target.goal)
                });
                let index = self
                    .checkpoints
                    .iter()
                    .enumerate()
                    .filter(|(_, target)| target.goal == selected)
                    .min_by_key(|(_, target)| target.height)
                    .map(|(index, _)| index);
                index.map(|index| self.checkpoints.swap_remove(index))
            })
            .or_else(|| {
                self.goals
                    .iter()
                    .find(|goal| goal.target.hash == selected)
                    .map(|goal| goal.target)
            });
        self.current = target;
        target
    }

    pub(super) fn checkpoint(&mut self, target: Target, segment: usize) {
        if !target.height.is_multiple_of(segment.max(1) as u64)
            || self
                .checkpoints
                .iter()
                .any(|saved| saved.hash == target.hash && saved.goal == target.goal)
        {
            return;
        }
        self.checkpoints.push(target);
        if self.checkpoints.len() > MAX_CHECKPOINTS {
            // Keep the nearest checkpoints to the anchor discovered below us.
            // The original goal preserves all discarded higher segments.
            let highest = self
                .checkpoints
                .iter()
                .enumerate()
                .max_by_key(|(_, target)| target.height)
                .map(|(index, _)| index)
                .unwrap();
            self.checkpoints.swap_remove(highest);
        }
    }

    pub(super) fn retry(&mut self, target: Target) {
        if let Some(goal) = self
            .goals
            .iter_mut()
            .find(|goal| goal.target.hash == target.goal)
        {
            goal.cursor = Some(target);
        }
        self.continuation = Some(target);
    }

    pub(super) fn defer(&mut self, target: Target) {
        if let Some(goal) = self
            .goals
            .iter_mut()
            .find(|goal| goal.target.hash == target.goal)
        {
            goal.cursor = Some(target);
            goal.failures = goal.failures.saturating_add(1);
            let delay = if goal.failures == 1 {
                Duration::ZERO
            } else {
                Duration::from_millis(
                    100u64
                        .saturating_mul(1u64 << goal.failures.min(6))
                        .min(5_000),
                )
            };
            goal.retry_at = Instant::now() + delay;
        }
        if self
            .continuation
            .is_some_and(|cursor| cursor.goal == target.goal)
        {
            self.continuation = None;
        }
    }

    pub(super) fn success(&mut self, target: Target) {
        if let Some(goal) = self
            .goals
            .iter_mut()
            .find(|goal| goal.target.hash == target.goal)
        {
            goal.failures = 0;
            goal.retry_at = Instant::now();
        }
    }

    pub(super) fn discard(&mut self, target: Target) {
        self.goals.retain(|goal| goal.target.hash != target.goal);
        self.checkpoints
            .retain(|checkpoint| checkpoint.goal != target.goal);
        if self
            .continuation
            .is_some_and(|cursor| cursor.goal == target.goal)
        {
            self.continuation = None;
        }
        self.quarantined.push_back((
            target.goal,
            target.source,
            Instant::now() + Duration::from_secs(300),
        ));
        while self.quarantined.len() > MAX_GOALS {
            self.quarantined.pop_front();
        }
    }

    pub(super) fn complete(&mut self, hashes: &HashSet<NulsHash>) {
        self.goals
            .retain(|goal| !hashes.contains(&goal.target.hash));
        for goal in &mut self.goals {
            if goal
                .cursor
                .is_some_and(|cursor| hashes.contains(&cursor.hash))
            {
                goal.cursor = None;
            }
        }
        self.checkpoints
            .retain(|target| !hashes.contains(&target.hash));
        if self
            .continuation
            .is_some_and(|target| hashes.contains(&target.hash))
        {
            self.continuation = None;
        }
    }

    #[cfg(test)]
    pub(super) fn pending(&self) -> bool {
        self.continuation.is_some()
            || !self.goals.is_empty()
            || !self.checkpoints.is_empty()
            || self.owner.is_some()
    }

    pub(super) fn blocks_tip_discovery(&self) -> bool {
        self.owner.is_some()
    }

    fn prune_quarantine(&mut self) {
        let now = Instant::now();
        self.quarantined.retain(|(_, _, until)| *until > now);
    }

    #[cfg(test)]
    pub(super) fn contains_goal(&mut self, hash: NulsHash) -> bool {
        self.prune_quarantine();
        self.goals.iter().any(|goal| goal.target.hash == hash)
            || self.quarantined.iter().any(|(saved, _, _)| *saved == hash)
    }

    pub(super) fn contains_peer_goal(&mut self, hash: NulsHash, peer: PeerId) -> bool {
        self.prune_quarantine();
        self.goals.iter().any(|goal| goal.target.hash == hash)
            || self
                .quarantined
                .iter()
                .any(|(saved, source, _)| *saved == hash && *source == Some(peer))
    }

    pub(super) fn productive_peer_goal(&self, peer: PeerId) -> bool {
        self.goals
            .iter()
            .any(|goal| goal.target.source == Some(peer) && goal.failures == 0)
    }

    #[cfg(test)]
    pub(super) fn retained_cursor_count(&self) -> usize {
        self.goals.len()
            + self
                .goals
                .iter()
                .filter(|goal| goal.cursor.is_some())
                .count()
            + self.checkpoints.len()
            + self.quarantined.len()
            + usize::from(self.continuation.is_some())
            + usize::from(self.current.is_some())
    }
}

pub(super) struct Drain<'a>(pub &'a Mutex<Pending>);

impl Drop for Drain<'_> {
    fn drop(&mut self) {
        let mut pending = self.0.lock().unwrap_or_else(|error| error.into_inner());
        pending.current = None;
        pending.owner = None;
    }
}
