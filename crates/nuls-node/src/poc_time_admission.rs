//! Wall-clock admission only. Historical consensus replay remains deterministic.
use super::*;

const DEFERRED: &str = "POC_BLOCK_NOT_YET_DUE: ";

pub(super) fn is_deferred(error: &NetworkError) -> bool {
    matches!(error, NetworkError::Io(message) if message.starts_with(DEFERRED))
}

fn check(kind: ConsensusProfileKind, timestamp: u64, now: u64) -> NetworkResult<()> {
    if kind == ConsensusProfileKind::Poc && timestamp > now {
        // Parent discovery already treats Io as retryable and defers its exact
        // cursor. Never quarantine a valid block merely because time is early.
        return Err(NetworkError::Io(format!(
            "{DEFERRED}PoC block time {timestamp} is ahead of local time {now}; retry when its slot arrives"
        )));
    }
    Ok(())
}

impl NodeBlockMessageHandler {
    pub(super) fn ensure_poc_live_time(&self, block: &Block) -> NetworkResult<()> {
        check(
            self.chain_store.consensus_kind,
            block.header.time,
            now_unix_secs(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn future_slots_are_retryable_without_even_one_second_of_early_credit_penalties() {
        assert!(check(ConsensusProfileKind::Poc, 100, 100).is_ok());
        assert!(check(ConsensusProfileKind::Poc, 99, 100).is_ok());
        for timestamp in [101, u64::MAX] {
            assert!(matches!(
                check(ConsensusProfileKind::Poc, timestamp, 100),
                Err(NetworkError::Io(_))
            ));
        }
        assert!(check(ConsensusProfileKind::Aipow, 101, 100).is_ok());
        assert!(check(ConsensusProfileKind::Pbft, 101, 100).is_ok());
    }

    #[test]
    fn signed_future_block_cannot_change_live_tip_or_reorg_but_retries_when_due() {
        let (mut config, packer, _, _) = crate::tests::poc_node_fixture("memory".into());
        config.storage.engine = "memory".into();
        let due = now_unix_secs() + 5;
        config
            .consensus
            .poc
            .as_mut()
            .unwrap()
            .genesis
            .as_mut()
            .unwrap()
            .start_time = due;
        config.global.genesis_commitment =
            hex_lower(config.poc_genesis_commitment().unwrap().as_bytes());
        let store = Arc::new(NodeChainStore::from_config(&config).unwrap());
        let state = Arc::new(Mutex::new(NodeChainState::new(0, NulsHash::default())));
        let handler = NodeBlockMessageHandler::new(
            &config,
            Arc::clone(&state),
            Arc::clone(&store),
            Arc::new(NodeBlockRelay::new(Vec::new(), BLOCK_RELAY_CACHE_CAPACITY)),
            crate::tests::test_evidence_relay(),
            Arc::new(Mutex::new(NodeBlockOrphanPool::new(16))),
            Arc::new(Mutex::new(NodeBlockSyncHealth::default())),
        )
        .unwrap();
        let before = compute_combined_state_root(&store.state_memory_snapshot().unwrap()).unwrap();
        let source = NodeChainStore::from_config(&config).unwrap();
        let mut offline = crate::tests::poc_node_engine(&config, &packer);
        let block =
            crate::tests::poc_node_commit(&mut offline, &source, &config, &packer, due, Vec::new());
        // Offline/historical state transitions do not consult local wall time.
        assert_eq!(
            offline
                .get_consensus_status()
                .unwrap()
                .last_confirmed_height,
            1
        );
        let path = NodeBlockCandidatePath {
            ancestor_hash: NulsHash::default(),
            ancestor_height: 0,
            blocks: vec![block.clone()],
        };
        assert!(matches!(
            handler.receive_block(&block.to_bytes()),
            Err(NetworkError::Io(_))
        ));
        assert!(matches!(
            handler.poc_candidate_path_score(&path),
            Err(NetworkError::Io(_))
        ));
        assert!(matches!(
            handler.execute_candidate_reorg(path),
            Err(NetworkError::Io(_))
        ));
        assert_eq!(state.lock().unwrap().best_height, 0);
        assert_eq!(
            handler
                .engine
                .lock()
                .unwrap()
                .get_consensus_status()
                .unwrap()
                .last_confirmed_height,
            0
        );
        assert_eq!(
            compute_combined_state_root(&store.state_memory_snapshot().unwrap()).unwrap(),
            before
        );
        assert!(handler.orphan_pool.lock().unwrap().by_hash.is_empty());
        // A local clock correction can make an earlier cached body early again.
        handler
            .orphan_pool
            .lock()
            .unwrap()
            .insert(block.clone(), None);
        handler.accept_ready_orphans().unwrap();
        assert!(handler.orphan_pool.lock().unwrap().contains(&block.hash()));
        assert_eq!(state.lock().unwrap().best_height, 0);
        handler
            .orphan_pool
            .lock()
            .unwrap()
            .remove_blocks(&HashSet::from([block.hash()]));
        let deadline = std::time::Instant::now() + Duration::from_secs(8);
        loop {
            match handler.receive_block(&block.to_bytes()) {
                Ok(()) => break,
                Err(NetworkError::Io(_)) if std::time::Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(100))
                }
                other => panic!("due PoC block did not remain retryable: {other:?}"),
            }
        }
        assert_eq!(state.lock().unwrap().best_hash, block.hash());
        assert_eq!(
            store.block_by_height(1).unwrap().unwrap().hash(),
            block.hash()
        );
    }

    #[test]
    fn future_ancestor_goal_stays_retryable_without_blocking_an_honest_tip() {
        let (mut config, packer, _, _) = crate::tests::poc_node_fixture("memory".into());
        config.storage.engine = "memory".into();
        let store = Arc::new(NodeChainStore::from_config(&config).unwrap());
        let state = Arc::new(Mutex::new(NodeChainState::new(0, NulsHash::default())));
        let handler = NodeBlockMessageHandler::new(
            &config,
            Arc::clone(&state),
            store,
            Arc::new(NodeBlockRelay::new(Vec::new(), BLOCK_RELAY_CACHE_CAPACITY)),
            crate::tests::test_evidence_relay(),
            Arc::new(Mutex::new(NodeBlockOrphanPool::new(16))),
            Arc::new(Mutex::new(NodeBlockSyncHealth::default())),
        )
        .unwrap();
        let source = NodeChainStore::from_config(&config).unwrap();
        let mut source_engine = crate::tests::poc_node_engine(&config, &packer);
        let honest = crate::tests::poc_node_commit(
            &mut source_engine,
            &source,
            &config,
            &packer,
            100,
            Vec::new(),
        );
        // An untrusted past-dated descendant may point at a future parent.
        // Temporary ancestry errors must leave room for honest tip discovery.
        let mut early = honest.clone();
        early.header.time = now_unix_secs() + 3600;
        let parent = early.hash();
        let attacker_tip = Block::new(
            parent,
            2,
            102,
            Vec::new(),
            NulsHash::default(),
            BlockExtension::default(),
        );
        let early_bytes = early.to_bytes();
        let honest_bytes = honest.to_bytes();
        let honest_hash = honest.hash();
        *handler.test_parent_fetch.lock().unwrap() = Some(Arc::new(move |hash| {
            Ok(if hash == parent {
                Some(early_bytes.clone())
            } else if hash == honest_hash {
                Some(honest_bytes.clone())
            } else {
                None
            })
        }));
        handler.receive_block(&attacker_tip.to_bytes()).unwrap();
        assert_eq!(state.lock().unwrap().best_height, 0);
        let mut peer =
            crate::tests::scored_reachable_peer_with_id(PeerId([71; NulsHash::LENGTH]), 1, 50, 1);
        peer.best_hash = honest.hash();
        handler.set_test_known_peers(vec![peer]);
        handler.synchronize_to_best_known_peer().unwrap();
        assert_eq!(state.lock().unwrap().best_hash, honest.hash());
        let goal = parent_fetch::Target {
            hash: attacker_tip.hash(),
            goal: attacker_tip.hash(),
            height: 2,
            source: None,
        };
        let cursor = parent_fetch::Target {
            hash: parent,
            goal: attacker_tip.hash(),
            height: 1,
            source: None,
        };
        // Re-enqueue is allowed only when the goal was not quarantined.
        handler
            .parent_fetch_queue()
            .unwrap()
            .enqueue(goal, cursor)
            .unwrap();
    }
}
