pub(super) fn poc_node_fixture(path: String) -> (NodeConfig, KeyPair, KeyPair, NulsHash) {
    let mut config = pbft_rust_disk_config(path, 0);
    config.consensus.consensus_type = "poc".to_owned();
    config.consensus.packing_interval_secs = 1;
    config.consensus.coinbase_unlock_height = 1000;
    config.consensus.inflation = Some(InflationNodeConfig {
        inflation_amount: Some(1000),
        deflation_ratio_ppm: Some(996_000),
        deflation_time_interval_secs: Some(1000),
    });
    let chain = ChainId::new(config.global.chain_id).unwrap();
    let packer = pq_key(151);
    let owner = pq_key(152).address(chain);
    let delegator = pq_key(153);
    let reward = pq_key(154).address(chain);
    let agent_hash = NulsHash::digest(b"node-poc-authenticated-genesis-agent");
    config.consensus.pbft = None;
    config.consensus.poc = Some(PocNodeConfig {
        agent_deposit_min: Some(10),
        agent_deposit_max: Some(100),
        delegation_min: Some(2),
        delegation_max: Some(1000),
        commission_rate_min: Some(10),
        commission_rate_max: Some(80),
        activation_delegation_min: Some(0),
        stop_agent_lock_blocks: Some(3),
        reduce_deposit_lock_blocks: Some(3),
        cancel_delegation_lock_blocks: Some(2),
        red_card_destination: Some("burn".to_owned()),
        evidence_window_blocks: Some(1),
        max_round_members: Some(2),
        genesis: Some(PocGenesisNodeConfig {
            start_time: 100,
            validators: vec![hex_lower(packer.address(chain).as_bytes())],
            max_height: 100,
            require_stake: true,
            allocations: vec![
                PocGenesisAllocationNodeConfig {
                    address: hex_lower(owner.as_bytes()),
                    amount: 100,
                },
                PocGenesisAllocationNodeConfig {
                    address: hex_lower(delegator.address(chain).as_bytes()),
                    amount: 100,
                },
            ],
            agents: vec![PocGenesisAgentNodeConfig {
                agent_hash: hex_lower(agent_hash.as_bytes()),
                owner: hex_lower(owner.as_bytes()),
                packing_address: hex_lower(packer.address(chain).as_bytes()),
                reward_address: hex_lower(reward.as_bytes()),
                deposit: 10,
                commission_bps: 1000,
            }],
        }),
        ..Default::default()
    });
    config.global.genesis_commitment =
        hex_lower(config.poc_genesis_commitment().unwrap().as_bytes());
    (config, packer, delegator, agent_hash)
}

pub(super) fn poc_node_engine(config: &NodeConfig, packer: &KeyPair) -> NodeConsensusEngine {
    let mut source = config.to_consensus_config().unwrap();
    source.local_packing_address =
        Some(packer.address(ChainId::new(config.global.chain_id).unwrap()));
    let mut engine = NodeConsensusEngine::new(source.clone()).unwrap();
    engine
        .bind_poc_signing_context(test_block_signing_context(config), &source)
        .unwrap();
    engine.init(&ModuleContext::default()).unwrap();
    engine.start(&ModuleContext::default()).unwrap();
    engine
}

pub(super) fn poc_node_commit(
    engine: &mut NodeConsensusEngine,
    store: &NodeChainStore,
    config: &NodeConfig,
    packer: &KeyPair,
    timestamp: u64,
    user_transactions: Vec<Transaction>,
) -> Block {
    let (parent_height, parent) = store
        .load_tip()
        .unwrap()
        .unwrap_or((0, NulsHash::default()));
    let height = parent_height + 1;
    let scheduled = engine
        .should_pack_for_parent(config.global.chain_id, height, timestamp, parent)
        .unwrap()
        .unwrap();
    assert_eq!(
        scheduled.packing_address,
        packer.address(ChainId::new(config.global.chain_id).unwrap())
    );
    let mut extension = engine
        .build_block_extension_for_parent(config.global.chain_id, height, timestamp, parent)
        .unwrap()
        .to_block_extension();
    extension.base_fee_per_byte = store.next_evm_base_fee_for_parent(parent).unwrap();
    let mut transactions = engine
        .system_transactions_for_candidate(
            config.global.chain_id,
            height,
            timestamp,
            &scheduled.round,
            parent,
        )
        .unwrap();
    let fees = total_transaction_fees(&user_transactions).unwrap();
    if let Some(coinbase) = engine
        .coinbase_for_candidate(
            config.global.chain_id,
            height,
            timestamp,
            &scheduled.round,
            fees,
            parent,
        )
        .unwrap()
    {
        transactions.push(coinbase);
    }
    transactions.extend(user_transactions);
    let preview = store
        .prepare_block_state(
            parent,
            height,
            timestamp,
            &transactions,
            &CryptoRegistry::new(),
        )
        .unwrap();
    extension.gas_used = preview.evm_gas_used;
    let mut block = Block::new(
        parent,
        height,
        timestamp,
        transactions,
        preview.state_root,
        extension,
    );
    engine
        .preview_poc_unsigned_block(config.global.chain_id, &block, scheduled.packing_address)
        .unwrap();
    block
        .header
        .sign_proposer(
            &test_block_signing_context(config),
            &nuls_crypto::PqHighEngine,
            packer,
        )
        .unwrap();
    let mut validated = engine.clone();
    validated
        .verify_block_proposer(&test_block_signing_context(config), &block.header)
        .unwrap();
    validated
        .receive_block(config.global.chain_id, &block)
        .unwrap();
    store
        .persist_block_state_and_block(&preview.state_engine, &block, &[])
        .unwrap();
    *engine = validated;
    block
}

#[derive(Clone)]
struct PocTestParent {
    engine: NodeConsensusEngine,
    blocks: Vec<Block>,
    state: Arc<MemoryEngine>,
}

fn new_initialized_test_handler(
    config: &NodeConfig,
    state: Arc<Mutex<NodeChainState>>,
    store: Arc<NodeChainStore>,
    relay: Arc<NodeBlockRelay>,
    evidence: Arc<NodeEvidenceRelay>,
    orphans: Arc<Mutex<NodeBlockOrphanPool>>,
    health: Arc<Mutex<NodeBlockSyncHealth>>,
) -> NodeResult<NodeBlockMessageHandler> {
    let handler =
        NodeBlockMessageHandler::new(config, state, store, relay, evidence, orphans, health)?;
    if handler.chain_store.consensus_kind == ConsensusProfileKind::Poc {
        handler.initialize_consensus(&ModuleContext::default())?;
    }
    Ok(handler)
}

thread_local! {
    // Generic network fixtures retain their real parent consensus and ledger
    // state. They never synthesize an engine merely from height/hash.
    static POC_NETWORK_TEST_PARENTS: std::cell::RefCell<HashMap<NulsHash, PocTestParent>> = std::cell::RefCell::new(HashMap::new());
}

fn real_poc_empty_network_block(
    config: &NodeConfig,
    parent: NulsHash,
    height: u64,
    at_or_after: u64,
) -> Block {
    let prior = POC_NETWORK_TEST_PARENTS.with(|parents| parents.borrow().get(&parent).cloned());
    let mut memory = config.clone();
    memory.storage.engine = "memory".to_owned();
    memory.production.enabled = false;
    let store = NodeChainStore::from_config(&memory).unwrap();
    let packer = pq_key(201);
    let (mut engine, mut blocks) = if parent == NulsHash::default() {
        assert_eq!(height, 1);
        (poc_node_engine(&memory, &packer), Vec::new())
    } else {
        let prior = prior
            .expect("a valid PoC network fixture must be built from its actual recorded parent");
        assert_eq!(prior.blocks.last().unwrap().header.height + 1, height);
        store
            .persist_state_and_blocks(&prior.state, &[], &prior.blocks, &[], &[], &[])
            .unwrap();
        (prior.engine, prior.blocks)
    };
    // Generic transport/fork tests operate on an already elapsed epoch.
    // Dedicated live-clock tests use poc_node_commit and real wall time.
    let requested = if at_or_after >= now_unix_secs().saturating_sub(1000) {
        at_or_after.saturating_sub(100_000)
    } else {
        at_or_after
    };
    let mut timestamp = requested.max(
        blocks
            .last()
            .map_or(1, |block| block.header.time.saturating_add(1)),
    );
    let deadline = timestamp.saturating_add(8192);
    while engine
        .should_pack_for_parent(config.global.chain_id, height, timestamp, parent)
        .unwrap()
        .is_none()
    {
        timestamp += 1;
        assert!(
            timestamp <= deadline,
            "fixture has no eligible PoC packing slot"
        );
    }
    let block = poc_node_commit(&mut engine, &store, &memory, &packer, timestamp, vec![]);
    blocks.push(block.clone());
    let state = store.state_memory_snapshot().unwrap();
    POC_NETWORK_TEST_PARENTS.with(|parents| {
        let mut parents = parents.borrow_mut();
        assert!(parents.len() < 4096, "bounded test-fixture arena exceeded");
        parents.insert(
            block.hash(),
            PocTestParent {
                engine,
                blocks,
                state,
            },
        );
    });
    block
}

fn two_poc_network_blocks(config: &NodeConfig) -> (Block, Block) {
    let first = real_poc_empty_network_block(config, NulsHash::default(), 1, 100);
    let second = real_poc_empty_network_block(config, first.hash(), 2, 102);
    (first, second)
}

fn network_fixture_blocks(config: &NodeConfig) -> (Block, Block) {
    if config.consensus.consensus_type == "poc" {
        two_poc_network_blocks(config)
    } else {
        produce_two_empty_blocks(config)
    }
}

fn persist_network_fixture_blocks(store: &NodeChainStore, blocks: &[Block]) {
    if store.consensus_kind == ConsensusProfileKind::Poc {
        let state = POC_NETWORK_TEST_PARENTS.with(|parents| {
            parents
                .borrow()
                .get(&blocks.last().unwrap().hash())
                .unwrap()
                .state
                .clone()
        });
        store
            .persist_state_and_blocks(&state, &[], blocks, &[], &[], &[])
            .unwrap();
    } else {
        for block in blocks {
            store.persist_block(block).unwrap();
        }
    }
}

fn poc_node_test_handler(
    config: &NodeConfig,
    store: Arc<NodeChainStore>,
    engine: NodeConsensusEngine,
) -> NodeBlockMessageHandler {
    let (height, hash) = store
        .load_tip()
        .unwrap()
        .unwrap_or((0, NulsHash::default()));
    let handler = NodeBlockMessageHandler::new(
        config,
        Arc::new(Mutex::new(NodeChainState::new(height, hash))),
        store,
        Arc::new(NodeBlockRelay::new(Vec::new(), BLOCK_RELAY_CACHE_CAPACITY)),
        test_evidence_relay(),
        Arc::new(Mutex::new(NodeBlockOrphanPool::new(32))),
        Arc::new(Mutex::new(NodeBlockSyncHealth::default())),
    )
    .unwrap();
    *handler.engine.lock().unwrap() = engine;
    handler
}

#[test]
fn poc_node_genesis_is_bound_atomic_and_not_recredited_on_reopen() {
    let path = unique_temp_storage_path("poc-node-genesis");
    let (config, _, delegator, _) = poc_node_fixture(path.clone());
    let chain = ChainId::new(config.global.chain_id).unwrap();
    config.validate().unwrap();
    let store = NodeChainStore::from_config(&config).unwrap();
    let ledger = Ledger::new_with_poc_policy(
        store.engine.clone(),
        Arc::new(Mutex::new(DeterministicStateCommitment::new())),
        config.to_consensus_config().unwrap().poc_config(),
    );
    assert_eq!(
        ledger
            .balance(&delegator.address(chain))
            .unwrap()
            .unwrap()
            .available,
        100
    );
    let original_root =
        compute_combined_state_root(&store.state_memory_snapshot().unwrap()).unwrap();
    drop(ledger);
    drop(store);
    let reopened = NodeChainStore::from_config(&config).unwrap();
    assert_eq!(
        compute_combined_state_root(&reopened.state_memory_snapshot().unwrap()).unwrap(),
        original_root
    );
    drop(reopened);
    let mut changed = config.clone();
    changed
        .consensus
        .poc
        .as_mut()
        .unwrap()
        .genesis
        .as_mut()
        .unwrap()
        .allocations[0]
        .amount += 1;
    assert!(changed
        .validate()
        .unwrap_err()
        .to_string()
        .contains("commitment mismatch"));
    changed.global.genesis_commitment =
        hex_lower(changed.poc_genesis_commitment().unwrap().as_bytes());
    assert!(NodeChainStore::from_config(&changed).is_err());
    let original = NodeChainStore::from_config(&config).unwrap();
    assert_eq!(
        compute_combined_state_root(&original.state_memory_snapshot().unwrap()).unwrap(),
        original_root
    );
    drop(original);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn poc_node_signed_delegation_cancel_maturity_and_full_replay_are_identical() {
    let path = unique_temp_storage_path("poc-node-delegation-replay");
    let (config, packer, delegator, agent_hash) = poc_node_fixture(path.clone());
    let store = NodeChainStore::from_config(&config).unwrap();
    let mut engine = poc_node_engine(&config, &packer);
    let chain = ChainId::new(config.global.chain_id).unwrap();
    let mut delegate = Transaction::poc(
        chain,
        delegator.address(chain),
        nuls_transaction::PocTxData::Delegate {
            agent_hash,
            amount: 2,
        },
        0,
        100,
    )
    .unwrap();
    delegate
        .sign(&nuls_crypto::PqHighEngine, &delegator)
        .unwrap();
    store
        .validate_pending_transaction_for_production(&delegate, &CryptoRegistry::new())
        .unwrap();
    let delegation_hash = delegate.hash();
    poc_node_commit(&mut engine, &store, &config, &packer, 100, vec![delegate]);
    let mut cancel = Transaction::poc(
        chain,
        delegator.address(chain),
        nuls_transaction::PocTxData::CancelDelegate { delegation_hash },
        1,
        101,
    )
    .unwrap();
    cancel.sign(&nuls_crypto::PqHighEngine, &delegator).unwrap();
    poc_node_commit(&mut engine, &store, &config, &packer, 102, vec![cancel]);
    poc_node_commit(&mut engine, &store, &config, &packer, 104, vec![]);
    let tip = poc_node_commit(&mut engine, &store, &config, &packer, 106, vec![]);
    let ledger = Ledger::new_with_poc_policy(
        store.engine.clone(),
        Arc::new(Mutex::new(DeterministicStateCommitment::new())),
        config.to_consensus_config().unwrap().poc_config(),
    );
    assert_eq!(
        ledger
            .balance(&delegator.address(chain))
            .unwrap()
            .unwrap()
            .available,
        100
    );
    assert_eq!(
        engine
            .poc_at(4)
            .unwrap()
            .agents()
            .iter()
            .find(|agent| agent.agent_hash == agent_hash)
            .unwrap()
            .total_delegation,
        0
    );
    let rebuilt = store
        .rebuild_state_through_height(4, &CryptoRegistry::new())
        .unwrap();
    assert_eq!(
        compute_combined_state_root(&rebuilt).unwrap(),
        tip.header.state_root
    );
    let mut restarted = poc_node_engine(&config, &packer);
    replay_consensus_history(
        &mut restarted,
        &store,
        config.global.chain_id,
        Some(&test_block_signing_context(&config)),
        false,
        4,
        tip.hash(),
        true,
    )
    .unwrap();
    assert_eq!(
        restarted
            .get_consensus_status()
            .unwrap()
            .last_confirmed_hash,
        tip.hash()
    );
    assert_eq!(
        restarted
            .poc_at(4)
            .unwrap()
            .agents()
            .iter()
            .find(|agent| agent.agent_hash == agent_hash)
            .unwrap()
            .total_delegation,
        0
    );
    let mut forged = tip.header.clone();
    forged.signature = None;
    forged
        .sign_proposer(
            &test_block_signing_context(&config),
            &nuls_crypto::PqHighEngine,
            &pq_key(155),
        )
        .unwrap();
    assert!(poc_node_engine(&config, &packer)
        .verify_block_proposer(&test_block_signing_context(&config), &forged)
        .is_err());
    drop(ledger);
    drop(rebuilt);
    drop(store);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn poc_node_deep_fork_uses_genesis_replay_instead_of_turning_undo_cache_into_finality() {
    let (mut config, packer, _, _) = poc_node_fixture("memory".to_owned());
    config.storage.engine = "memory".to_owned();
    let store = Arc::new(NodeChainStore::from_config(&config).unwrap());
    let mut engine = poc_node_engine(&config, &packer);
    let mut first = None;
    for height in 1..=130 {
        let block = poc_node_commit(
            &mut engine,
            &store,
            &config,
            &packer,
            100 + (height - 1) * 2,
            vec![],
        );
        if height == 1 {
            first = Some(block);
        }
    }
    let first = first.unwrap();
    let handler = poc_node_test_handler(&config, store.clone(), engine.clone());
    assert!(engine
        .clone()
        .rollback_block(config.global.chain_id, &first)
        .is_err());
    let mut branch = handler.poc_engine_for_ancestor(engine, 1).unwrap();
    assert_eq!(
        branch.get_consensus_status().unwrap().last_confirmed_height,
        1
    );
    let fork_store = NodeChainStore::from_config(&config).unwrap();
    let prefix = store
        .rebuild_state_through_height(1, &CryptoRegistry::new())
        .unwrap();
    fork_store
        .persist_block_state_and_block(&prefix, &first, &[])
        .unwrap();
    let mut candidates = Vec::new();
    for height in 2..=132 {
        candidates.push(poc_node_commit(
            &mut branch,
            &fork_store,
            &config,
            &packer,
            100 + (height - 1) * 4,
            vec![],
        ));
    }
    let path = NodeBlockCandidatePath {
        ancestor_hash: first.hash(),
        ancestor_height: 1,
        blocks: candidates,
    };
    let expected_tip = path.blocks.last().unwrap().hash();
    let score = handler.candidate_path_fork_choice_score(&path).unwrap();
    assert_eq!(score.anchored_block_count, 131);
    assert_eq!(score.consensus_weight, 131);
    assert_eq!(
        handler.consensus_status().unwrap().last_confirmed_height,
        130
    );
    assert_eq!(
        handler.execute_candidate_reorg(path).unwrap(),
        Some(expected_tip)
    );
    assert_eq!(
        handler.consensus_status().unwrap().last_confirmed_height,
        132
    );
    assert_eq!(
        handler.consensus_status().unwrap().last_confirmed_hash,
        expected_tip
    );
    assert_eq!(store.load_tip().unwrap(), Some((132, expected_tip)));
}

#[test]
fn poc_node_observed_double_signature_queues_proof_not_a_direct_slash() {
    let (mut config, packer, _, agent_hash) = poc_node_fixture("memory".to_owned());
    config.storage.engine = "memory".to_owned();
    let store = Arc::new(NodeChainStore::from_config(&config).unwrap());
    let mut engine = poc_node_engine(&config, &packer);
    let first = poc_node_commit(&mut engine, &store, &config, &packer, 100, vec![]);
    let handler = poc_node_test_handler(&config, store.clone(), engine);
    let mut conflict = first.header.clone();
    conflict.state_root = NulsHash::digest(b"actual conflicting signed PoC root");
    conflict.signature = None;
    conflict
        .sign_proposer(
            &test_block_signing_context(&config),
            &nuls_crypto::PqHighEngine,
            &packer,
        )
        .unwrap();
    let proof = nuls_consensus_poc::PocForkEvidence {
        first: first.header.clone(),
        second: conflict.clone(),
    }
    .to_bytes()
    .unwrap();
    let before = handler
        .consensus_engine_snapshot()
        .unwrap()
        .poc_at(1)
        .unwrap()
        .agents()[0]
        .deposit;
    handler.observe_poc_header_conflict(&conflict);
    assert_eq!(
        handler
            .consensus_engine_snapshot()
            .unwrap()
            .poc_at(1)
            .unwrap()
            .agents()[0]
            .deposit,
        before
    );
    assert!(handler
        .queue_poc_fork_proof(&vec![0; nuls_transaction::poc::MAX_POC_EVIDENCE_BYTES + 1])
        .is_err());
    let mut bad = conflict.clone();
    bad.signature = None;
    bad.sign_proposer(
        &test_block_signing_context(&config),
        &nuls_crypto::PqHighEngine,
        &pq_key(155),
    )
    .unwrap();
    let invalid = nuls_consensus_poc::PocForkEvidence {
        first: first.header.clone(),
        second: bad,
    }
    .to_bytes()
    .unwrap();
    assert!(handler.queue_poc_fork_proof(&invalid).is_err());
    let mut next = handler.consensus_engine_snapshot().unwrap();
    let penalties = next
        .poc_at(2)
        .unwrap()
        .build_system_transactions_for_parent(config.global.chain_id, 2, 102, first.hash())
        .unwrap();
    assert!(penalties.iter().any(|tx| matches!(tx.poc_data().unwrap(), nuls_transaction::PocTxData::YellowCard { agent_hash: hash, evidence, .. } if hash == agent_hash && !evidence.is_empty())));
    let second = poc_node_commit(&mut next, &store, &config, &packer, 102, vec![]);
    assert!(second
        .transactions
        .iter()
        .any(|tx| tx.tx_type == nuls_transaction::TxType::YellowCard));
    *handler.engine.lock().unwrap() = next;
    assert!(handler.queue_poc_fork_proof(&proof).is_err());
}
