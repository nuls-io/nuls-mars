use super::*;

#[test]
fn orphan_body_bytes_are_bounded_and_released_on_adoption_and_removal() {
    let chain = ChainId::new(1).unwrap();
    let owner = KeyPair::from_pq_high_seed([37; 32]).address(chain);
    let mut transaction = Transaction::transfer(chain, owner, owner, 1, 0, 0);
    transaction.tx_data = vec![0; 64 * 1024];
    let make = |height| {
        Block::new(
            NulsHash::default(),
            height,
            height,
            vec![transaction.clone()],
            NulsHash::default(),
            BlockExtension::default(),
        )
    };
    let size = make(1).to_bytes().len();
    let mut pool = NodeBlockOrphanPool::with_limits(256, size * 2);
    for height in 1..=5 {
        assert!(pool.insert(make(height), None));
    }
    assert_eq!(pool.len(), 2);
    assert_eq!(pool.order.len(), 2);
    assert_eq!(pool.retained_bytes, size * 2);
    assert!(!pool.contains(&make(1).hash()));
    let adopted = pool.take_children(NulsHash::default());
    assert_eq!(adopted.len(), 2);
    assert_eq!(pool.retained_bytes, 0);
    assert!(pool.order.is_empty());
    let block = make(6);
    let hash = block.hash();
    assert!(pool.insert(block, None));
    assert_eq!(pool.remove_blocks(&HashSet::from([hash])), 1);
    assert_eq!(pool.retained_bytes, 0);
    assert!(!NodeBlockOrphanPool::with_limits(256, size - 1).insert(make(7), None));
}
use std::sync::atomic::AtomicUsize;

fn fixture(
    count: u64,
    capacity: usize,
) -> (
    NodeBlockMessageHandler,
    Arc<HashMap<NulsHash, Vec<u8>>>,
    Block,
) {
    fixture_with_rewards(count, capacity, false)
}

fn fixture_with_rewards(
    count: u64,
    capacity: usize,
    rewards: bool,
) -> (
    NodeBlockMessageHandler,
    Arc<HashMap<NulsHash, Vec<u8>>>,
    Block,
) {
    let (mut config, packer, _, _) = tests::poc_node_fixture("memory".to_owned());
    // Fetch/cursor tests need authentic empty blocks, without growing thousands
    // of coinbase locks. Reward-state recovery is exercised by the deep reorg.
    if !rewards {
        config
            .consensus
            .inflation
            .as_mut()
            .unwrap()
            .inflation_amount = Some(0);
        config.global.genesis_commitment =
            hex_lower(config.poc_genesis_commitment().unwrap().as_bytes());
    }
    config.storage.engine = "memory".to_owned();
    config.production.enabled = false;
    let store = Arc::new(NodeChainStore::from_config(&config).unwrap());
    let state = Arc::new(Mutex::new(NodeChainState::new(0, NulsHash::default())));
    let handler = NodeBlockMessageHandler::new(
        &config,
        state,
        store,
        Arc::new(NodeBlockRelay::new(Vec::new(), BLOCK_RELAY_CACHE_CAPACITY)),
        tests::test_evidence_relay(),
        Arc::new(Mutex::new(NodeBlockOrphanPool::new(capacity))),
        Arc::new(Mutex::new(NodeBlockSyncHealth::default())),
    )
    .unwrap();
    // Build real canonical PoC history on an independent ledger. This keeps
    // fetch/retry tests subject to current proposer, reward and state-root rules.
    let source_store = NodeChainStore::from_config(&config).unwrap();
    let mut source_engine = tests::poc_node_engine(&config, &packer);
    let mut source = HashMap::new();
    let mut tip = None;
    for height in 1..=count {
        let block = tests::poc_node_commit(
            &mut source_engine,
            &source_store,
            &config,
            &packer,
            100 + (height - 1) * 2,
            Vec::new(),
        );
        source.insert(block.hash(), block.to_bytes());
        tip = Some(block);
    }
    (handler, Arc::new(source), tip.unwrap())
}

// Deliberately disconnected headers exercise ancestry admission before they
// can be evaluated against a canonical PoC state.
fn orphan_header(parent: NulsHash, height: u64, time: u64) -> Block {
    Block::new(
        parent,
        height,
        time,
        Vec::new(),
        NulsHash::default(),
        BlockExtension::default(),
    )
}

#[test]
fn deep_missing_parent_catchup_completes_on_a_small_stack_after_orphan_eviction() {
    thread::Builder::new()
        .stack_size(1024 * 1024)
        .spawn(|| {
            let count = 2_049;
            let (handler, source, tip) = fixture(count, BLOCK_ORPHAN_POOL_CAPACITY);
            let requests = Arc::new(AtomicUsize::new(0));
            let fetch_requests = Arc::clone(&requests);
            let fetch_source = Arc::clone(&source);
            *handler.test_parent_fetch.lock().unwrap() = Some(Arc::new(move |hash| {
                fetch_requests.fetch_add(1, Ordering::SeqCst);
                Ok(fetch_source.get(&hash).cloned())
            }));
            handler.receive_block(&tip.to_bytes()).unwrap();
            assert_eq!(
                requests.load(Ordering::SeqCst),
                parent_fetch::REQUESTS_PER_BATCH
            );
            assert!(handler.parent_fetch_queue().unwrap().pending());
            for _ in 0..512 {
                handler.synchronize_to_best_known_peer().unwrap();
                let pool = handler.orphan_pool.lock().unwrap();
                assert!(pool.len() <= BLOCK_ORPHAN_POOL_CAPACITY);
                assert!(pool.order.len() <= BLOCK_ORPHAN_POOL_CAPACITY);
                drop(pool);
                assert!(
                    handler
                        .parent_fetch_queue()
                        .unwrap()
                        .retained_cursor_count()
                        <= 194
                );
                if handler.chain_state.lock().unwrap().best_height == count {
                    break;
                }
            }
            let state = handler.chain_state.lock().unwrap();
            assert_eq!(state.best_height, count);
            assert_eq!(state.best_hash, tip.hash());
            assert!(handler.orphan_pool.lock().unwrap().evicted_count() > 0);
            assert!(
                requests.load(Ordering::SeqCst) < count as usize * 3,
                "checkpoint replay restarted the whole chain repeatedly"
            );
            for height in 1..=count {
                let block = handler
                    .chain_store
                    .block_by_height(height)
                    .unwrap()
                    .unwrap();
                assert_eq!(block.header.height, height);
                assert!(source.contains_key(&block.hash()));
            }
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn pending_parent_failure_retries_its_cursor_and_then_makes_progress() {
    let (handler, source, tip) = fixture(100, 16);
    let requested = Arc::new(Mutex::new(Vec::new()));
    let failed_once = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&requested);
    *handler.test_parent_fetch.lock().unwrap() = Some(Arc::new(move |hash| {
        seen.lock().unwrap().push(hash);
        if !failed_once.swap(true, Ordering::SeqCst) {
            return Ok(None);
        }
        Ok(source.get(&hash).cloned())
    }));
    handler.receive_block(&tip.to_bytes()).unwrap();
    assert_eq!(handler.chain_state.lock().unwrap().best_height, 0);
    for _ in 0..64 {
        handler.synchronize_to_best_known_peer().unwrap();
        if handler.chain_state.lock().unwrap().best_height == 100 {
            break;
        }
    }
    assert_eq!(handler.chain_state.lock().unwrap().best_height, 100);
    let seen = requested.lock().unwrap();
    assert_eq!(seen[0], tip.header.parent_hash);
    assert_eq!(
        seen[1], seen[0],
        "failure restarted at a newer tip instead of the saved parent cursor"
    );
}

#[test]
fn unavailable_attacker_goal_does_not_block_an_honest_advertised_tip() {
    let (handler, source, honest_tip) = fixture(8, 16);
    let unavailable_hash = NulsHash::digest(b"attacker-unavailable-parent");
    let attacker_tip = orphan_header(unavailable_hash, 1_000_000, 2_000_000);
    let calls = Arc::new(Mutex::new(Vec::new()));
    let fetch_calls = Arc::clone(&calls);
    *handler.test_parent_fetch.lock().unwrap() = Some(Arc::new(move |hash| {
        fetch_calls.lock().unwrap().push(hash);
        Ok(source.get(&hash).cloned())
    }));
    handler.receive_block(&attacker_tip.to_bytes()).unwrap();
    assert!(!handler.parent_fetch_queue().unwrap().blocks_tip_discovery());
    let mut attacker = tests::scored_reachable_peer_with_id(
        PeerId([3; NulsHash::LENGTH]),
        1,
        50,
        attacker_tip.header.height,
    );
    attacker.best_hash = attacker_tip.hash();
    let mut honest = tests::scored_reachable_peer_with_id(
        PeerId([4; NulsHash::LENGTH]),
        2,
        50,
        honest_tip.header.height,
    );
    honest.best_hash = honest_tip.hash();
    handler.set_test_known_peers(vec![attacker, honest]);
    handler.synchronize_to_best_known_peer().unwrap();
    let state = handler.chain_state.lock().unwrap();
    assert_eq!(state.best_height, honest_tip.header.height);
    assert_eq!(state.best_hash, honest_tip.hash());
    assert!(calls.lock().unwrap().contains(&honest_tip.hash()));
    assert!(
        !calls.lock().unwrap().contains(&attacker_tip.hash()),
        "tip discovery restarted a known unavailable goal"
    );
}

#[test]
fn productive_deep_goal_gives_an_honest_tip_a_turn_without_restarting_its_cursor() {
    let (handler, _, honest_tip) = fixture(8, 16);
    let (_, source, deep_tip) = fixture(500, 16);
    let calls = Arc::new(Mutex::new(Vec::new()));
    let fetch_calls = Arc::clone(&calls);
    *handler.test_parent_fetch.lock().unwrap() = Some(Arc::new(move |hash| {
        fetch_calls.lock().unwrap().push(hash);
        Ok(source.get(&hash).cloned())
    }));
    let deep_peer = PeerId([5; NulsHash::LENGTH]);
    handler
        .receive_block_from(Some(deep_peer), &deep_tip.to_bytes())
        .unwrap();
    let mut deep = tests::scored_reachable_peer_with_id(deep_peer, 1, 50, deep_tip.header.height);
    deep.best_hash = deep_tip.hash();
    let mut honest = tests::scored_reachable_peer_with_id(
        PeerId([6; NulsHash::LENGTH]),
        2,
        50,
        honest_tip.header.height,
    );
    honest.best_hash = honest_tip.hash();
    handler.set_test_known_peers(vec![deep, honest]);
    handler.synchronize_to_best_known_peer().unwrap();
    assert!(handler.chain_state.lock().unwrap().best_height >= honest_tip.header.height);
    assert_eq!(
        calls
            .lock()
            .unwrap()
            .iter()
            .filter(|hash| **hash == deep_tip.header.parent_hash)
            .count(),
        1,
        "resuming another goal restarted deep ancestry from its top"
    );
}

#[test]
fn quarantining_a_wrong_body_source_does_not_block_an_honest_copy_of_the_same_tip() {
    let (handler, source, tip) = fixture(8, 16);
    let wrong = source
        .values()
        .find(|bytes| Block::from_bytes(bytes).unwrap().header.height == 1)
        .unwrap()
        .clone();
    let bad_peer = PeerId([7; NulsHash::LENGTH]);
    let good_peer = PeerId([8; NulsHash::LENGTH]);
    *handler.test_parent_fetch.lock().unwrap() = Some(Arc::new(move |_| Ok(Some(wrong.clone()))));
    assert!(handler
        .receive_block_from(Some(bad_peer), &tip.to_bytes())
        .is_err());
    assert!(!handler.parent_fetch_queue().unwrap().pending());
    assert!(handler
        .parent_fetch_queue()
        .unwrap()
        .contains_peer_goal(tip.hash(), bad_peer));
    assert!(!handler
        .parent_fetch_queue()
        .unwrap()
        .contains_peer_goal(tip.hash(), good_peer));
    *handler.test_parent_fetch.lock().unwrap() =
        Some(Arc::new(move |hash| Ok(source.get(&hash).cloned())));
    let mut bad = tests::scored_reachable_peer_with_id(bad_peer, 1, 50, tip.header.height);
    bad.best_hash = tip.hash();
    let mut good = tests::scored_reachable_peer_with_id(good_peer, 2, 50, tip.header.height);
    good.best_hash = tip.hash();
    handler.set_test_known_peers(vec![bad, good]);
    handler.synchronize_to_best_known_peer().unwrap();
    assert_eq!(handler.chain_state.lock().unwrap().best_hash, tip.hash());
}

#[test]
fn permanent_ancestor_validation_error_discards_its_original_goal_and_checkpoints() {
    let (handler, source, honest_tip) = fixture(8, 2);
    let parent_hash = source
        .iter()
        .find_map(|(hash, bytes)| {
            (Block::from_bytes(bytes).unwrap().header.height == 3).then_some(*hash)
        })
        .unwrap();
    let mut invalid_parent = orphan_header(parent_hash, 4, 10_004);
    invalid_parent.header.merkle_hash = NulsHash::digest(b"invalid-parent-merkle");
    let invalid_hash = invalid_parent.hash();
    let bad_tip = orphan_header(invalid_hash, 5, 10_005);
    let invalid_bytes = invalid_parent.to_bytes();
    *handler.test_parent_fetch.lock().unwrap() = Some(Arc::new(move |hash| {
        if hash == invalid_hash {
            return Ok(Some(invalid_bytes.clone()));
        }
        Ok(source.get(&hash).cloned())
    }));
    assert!(handler
        .receive_block(&bad_tip.to_bytes())
        .unwrap_err()
        .to_string()
        .contains("merkle"));
    assert!(!handler.parent_fetch_queue().unwrap().pending());
    assert!(handler
        .parent_fetch_queue()
        .unwrap()
        .contains_goal(bad_tip.hash()));
    handler.receive_block(&honest_tip.to_bytes()).unwrap();
    for _ in 0..16 {
        handler.synchronize_to_best_known_peer().unwrap();
        if handler.chain_state.lock().unwrap().best_height == honest_tip.header.height {
            break;
        }
    }
    assert_eq!(
        handler.chain_state.lock().unwrap().best_hash,
        honest_tip.hash()
    );
}

#[test]
fn concurrent_sync_tick_does_not_start_a_second_parent_drain() {
    use std::sync::mpsc;
    let (handler, source, tip) = fixture(3, 16);
    let handler = Arc::new(handler);
    let calls = Arc::new(AtomicUsize::new(0));
    let fetch_calls = Arc::clone(&calls);
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let release_rx = Mutex::new(release_rx);
    *handler.test_parent_fetch.lock().unwrap() = Some(Arc::new(move |hash| {
        if fetch_calls.fetch_add(1, Ordering::SeqCst) == 0 {
            started_tx.send(()).unwrap();
            release_rx.lock().unwrap().recv().unwrap();
        }
        Ok(source.get(&hash).cloned())
    }));
    let worker_handler = Arc::clone(&handler);
    let worker = thread::spawn(move || worker_handler.receive_block(&tip.to_bytes()));
    started_rx.recv_timeout(Duration::from_secs(3)).unwrap();
    handler.synchronize_to_best_known_peer().unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    release_tx.send(()).unwrap();
    worker.join().unwrap().unwrap();
    assert_eq!(handler.chain_state.lock().unwrap().best_height, 3);
}

#[test]
fn requested_parent_hash_and_height_are_bound_before_acceptance() {
    let (handler, source, tip) = fixture(5, 16);
    let wrong = source
        .values()
        .find(|bytes| Block::from_bytes(bytes).unwrap().header.height == 1)
        .unwrap()
        .clone();
    *handler.test_parent_fetch.lock().unwrap() = Some(Arc::new(move |_| Ok(Some(wrong.clone()))));
    let error = handler.receive_block(&tip.to_bytes()).unwrap_err();
    assert!(error.to_string().contains("requested hash and height"));
    assert_eq!(handler.chain_state.lock().unwrap().best_height, 0);
    assert!(handler.chain_store.block_by_height(1).unwrap().is_none());
    assert!(!handler.parent_fetch_queue().unwrap().pending());
    assert!(handler
        .parent_fetch_queue()
        .unwrap()
        .contains_goal(tip.hash()));

    let (handler, _, _) = fixture(1, 16);
    let parent = orphan_header(NulsHash::default(), 3, 10_001);
    let child = orphan_header(parent.hash(), 7, 10_002);
    let bytes = parent.to_bytes();
    *handler.test_parent_fetch.lock().unwrap() = Some(Arc::new(move |_| Ok(Some(bytes.clone()))));
    assert!(handler
        .receive_block(&child.to_bytes())
        .unwrap_err()
        .to_string()
        .contains("requested hash and height"));
    assert_eq!(handler.chain_state.lock().unwrap().best_height, 0);
}

#[test]
fn disconnected_non_descending_genesis_parent_is_rejected() {
    let (handler, _, _) = fixture(1, 16);
    let parent = orphan_header(NulsHash::default(), 3, 10_001);
    let child = orphan_header(parent.hash(), 4, 10_002);
    let bytes = parent.to_bytes();
    *handler.test_parent_fetch.lock().unwrap() = Some(Arc::new(move |_| Ok(Some(bytes.clone()))));
    let error = handler.receive_block(&child.to_bytes()).unwrap_err();
    assert!(error.to_string().contains("cyclic or non-descending"));
    assert_eq!(handler.chain_state.lock().unwrap().best_height, 0);
}

#[test]
fn orphan_adoption_reclaims_fifo_order_entries() {
    let (_, source, _) = fixture(100, 4);
    let mut pool = NodeBlockOrphanPool::new(4);
    let mut blocks = source
        .values()
        .map(|bytes| Block::from_bytes(bytes).unwrap())
        .collect::<Vec<_>>();
    blocks.sort_by_key(|block| block.header.height);
    for block in blocks {
        let parent = block.header.parent_hash;
        assert!(pool.insert(block, None));
        assert_eq!(pool.take_children(parent).len(), 1);
        assert!(pool.order.is_empty());
        assert!(pool.by_hash.is_empty());
    }
}

#[test]
fn poc_deep_reorg_cold_replays_registry_and_ledger_beyond_memory_undo() {
    let (handler, source, _) = fixture_with_rewards(140, 256, true);
    let mut canonical = source
        .values()
        .map(|bytes| Block::from_bytes(bytes).unwrap())
        .collect::<Vec<_>>();
    canonical.sort_by_key(|block| block.header.height);
    for block in &canonical {
        handler.receive_block(&block.to_bytes()).unwrap();
    }
    let live = handler.engine.lock().unwrap().clone();
    let restored = handler.poc_engine_for_ancestor(live, 10).unwrap();
    assert_eq!(
        restored.get_consensus_status().unwrap().last_confirmed_hash,
        canonical[9].hash()
    );

    let (mut config, packer, _, _) = tests::poc_node_fixture("memory".to_owned());
    config.storage.engine = "memory".to_owned();
    config.production.enabled = false;
    let fork_store = NodeChainStore::from_config(&config).unwrap();
    let mut fork_engine = tests::poc_node_engine(&config, &packer);
    let mut branch = Vec::new();
    for height in 1..=141 {
        let time = 100 + (height - 1) * 2 + u64::from(height > 10);
        let block = tests::poc_node_commit(
            &mut fork_engine,
            &fork_store,
            &config,
            &packer,
            time,
            Vec::new(),
        );
        if height <= 10 {
            assert_eq!(block.hash(), canonical[height as usize - 1].hash());
        } else {
            branch.push(block);
        }
    }
    let path = NodeBlockCandidatePath {
        ancestor_height: 10,
        ancestor_hash: canonical[9].hash(),
        blocks: branch.clone(),
    };
    assert_eq!(
        handler
            .poc_candidate_path_score(&path)
            .unwrap()
            .consensus_weight,
        131
    );
    for block in &branch {
        handler.receive_block(&block.to_bytes()).unwrap();
    }
    let tip = branch.last().unwrap();
    assert_eq!(handler.chain_state.lock().unwrap().best_hash, tip.hash());
    assert_eq!(
        handler
            .chain_store
            .block_by_height(141)
            .unwrap()
            .unwrap()
            .hash(),
        tip.hash()
    );
    assert_eq!(
        compute_combined_state_root(&handler.chain_store.state_memory_snapshot().unwrap()).unwrap(),
        tip.header.state_root
    );
    assert_eq!(
        handler
            .engine
            .lock()
            .unwrap()
            .get_consensus_status()
            .unwrap()
            .last_confirmed_hash,
        tip.hash()
    );
    assert_eq!(
        handler.engine.lock().unwrap().poc_at(141).unwrap().agents(),
        fork_engine.poc_at(141).unwrap().agents()
    );
}
