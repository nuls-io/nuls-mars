use super::*;

fn temporary_path(label: &str) -> String {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    std::env::temp_dir()
        .join(format!(
            "pbft-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ))
        .to_string_lossy()
        .into_owned()
}

fn config() -> (NodeConfig, Vec<KeyPair>) {
    let mut config = tests::pbft_rust_disk_config("memory".to_owned(), 4);
    config.storage.engine = "memory".to_owned();
    let keys = (0..4)
        .map(|index| KeyPair::from_pq_high_seed([181 + index; 32]))
        .collect::<Vec<_>>();
    config.consensus.pbft = Some(PbftNodeConfig {
        view_change_timeout_ms: Some(120_000),
        genesis_nodes: keys
            .iter()
            .enumerate()
            .map(|(index, key)| PbftGenesisNodeConfig {
                public_key: hex_lower(&key.public_key()),
                name: format!("v{index}"),
                organization: "test".to_owned(),
            })
            .collect(),
        ..PbftNodeConfig::default()
    });
    (config, keys)
}

fn handler(config: &NodeConfig, store: Arc<NodeChainStore>) -> NodeBlockMessageHandler {
    NodeBlockMessageHandler::new(
        config,
        Arc::new(Mutex::new(NodeChainState::new(0, NulsHash::default()))),
        store,
        Arc::new(NodeBlockRelay::new(Vec::new(), BLOCK_RELAY_CACHE_CAPACITY)),
        tests::test_evidence_relay(),
        Arc::new(Mutex::new(NodeBlockOrphanPool::new(16))),
        Arc::new(Mutex::new(NodeBlockSyncHealth::default())),
    )
    .unwrap()
}

fn message(
    config: &NodeConfig,
    keys: &[KeyPair],
    phase: PbftPhase,
    sender: u16,
    hash: NulsHash,
) -> PbftProtocolMessage {
    PbftProtocolMessage::new_signed_for_genesis(
        config.global.chain_id,
        config.genesis_commitment().unwrap(),
        0,
        1,
        0,
        phase,
        hash,
        sender,
        &keys[sender as usize],
        &CryptoRegistry::new(),
    )
    .unwrap()
}

fn signer(handler: &NodeBlockMessageHandler, keys: &[KeyPair]) -> String {
    let path = temporary_path("validated-vote");
    handler
        .set_test_pbft_local_signer(2, keys[2].clone(), &path)
        .unwrap();
    path
}

#[test]
fn pbft_bare_hash_cannot_trigger_local_prepare_or_form_a_certificate() {
    let (config, keys) = config();
    let store = Arc::new(NodeChainStore::from_config(&config).unwrap());
    let node = handler(&config, store.clone());
    let path = signer(&node, &keys);
    let hash = NulsHash::digest(b"not-an-available-block");
    node.process_pbft_protocol_message(
        None,
        message(&config, &keys, PbftPhase::PrePrepare, 1, hash),
        true,
    )
    .unwrap();
    for phase in [PbftPhase::Prepare, PbftPhase::Commit] {
        for sender in 0..3 {
            node.process_pbft_protocol_message(
                None,
                message(&config, &keys, phase, sender, hash),
                true,
            )
            .unwrap();
        }
    }
    assert!(store
        .load_pbft_finality_certificate(&hash)
        .unwrap()
        .is_none());
    let engine = node.engine.lock().unwrap();
    assert_eq!(
        engine
            .pbft_at(1)
            .unwrap()
            .protocol_round_stats(1, 0, hash)
            .prepare_count,
        0
    );
    drop(engine);
    drop(node);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn pbft_queued_preprepare_votes_only_after_body_and_executes_a_real_block() {
    let (config, keys) = config();
    let store = Arc::new(NodeChainStore::from_config(&config).unwrap());
    let node = handler(&config, store.clone());
    let path = signer(&node, &keys);
    let block = tests::signed_pbft_test_block(&config, &store, 0, &keys[1]);
    let hash = block.hash();
    node.process_pbft_protocol_message(
        None,
        message(&config, &keys, PbftPhase::PrePrepare, 1, hash),
        true,
    )
    .unwrap();
    assert_eq!(
        node.engine
            .lock()
            .unwrap()
            .pbft_at(1)
            .unwrap()
            .protocol_round_stats(1, 0, hash)
            .prepare_count,
        0
    );
    node.receive_block(&block.to_bytes()).unwrap();
    assert_eq!(
        node.engine
            .lock()
            .unwrap()
            .pbft_at(1)
            .unwrap()
            .protocol_round_stats(1, 0, hash)
            .prepare_count,
        1
    );
    for phase in [PbftPhase::Prepare, PbftPhase::Commit] {
        for sender in [0, 1] {
            node.process_pbft_protocol_message(
                None,
                message(&config, &keys, phase, sender, hash),
                true,
            )
            .unwrap();
        }
    }
    assert_eq!(store.load_tip().unwrap(), Some((1, hash)));
    assert!(store
        .load_pbft_finality_certificate(&hash)
        .unwrap()
        .is_some());
    drop(node);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn pbft_last_vote_fetch_reentrancy_returns_success_only_after_canonical_commit() {
    let (config, keys) = config();
    let store = Arc::new(NodeChainStore::from_config(&config).unwrap());
    let node = handler(&config, store.clone());
    let block = tests::signed_pbft_test_block(&config, &store, 0, &keys[1]);
    let hash = block.hash();
    node.receive_block(&block.to_bytes()).unwrap();
    node.process_pbft_protocol_message(
        None,
        message(&config, &keys, PbftPhase::PrePrepare, 1, hash),
        true,
    )
    .unwrap();
    for sender in 0..3 {
        node.process_pbft_protocol_message(
            None,
            message(&config, &keys, PbftPhase::Prepare, sender, hash),
            true,
        )
        .unwrap();
    }
    for sender in 0..2 {
        node.process_pbft_protocol_message(
            None,
            message(&config, &keys, PbftPhase::Commit, sender, hash),
            true,
        )
        .unwrap();
    }
    assert!(store.load_tip().unwrap().is_none());
    store
        .engine
        .delete("node_pbft_pending_body_v1", hash.as_bytes())
        .unwrap();
    node.pbft_available_bodies.lock().unwrap().clear();
    let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let fetch_count = count.clone();
    let bytes = block.to_bytes();
    *node.test_pbft_body_fetch.lock().unwrap() = Some(Arc::new(move |requested| {
        assert_eq!(requested, hash);
        fetch_count.fetch_add(1, Ordering::SeqCst);
        Ok(Some(bytes.clone()))
    }));
    node.process_pbft_protocol_message(
        None,
        message(&config, &keys, PbftPhase::Commit, 2, hash),
        true,
    )
    .unwrap();
    assert_eq!(count.load(Ordering::SeqCst), 1);
    assert_eq!(store.load_tip().unwrap(), Some((1, hash)));
    assert_eq!(
        store.block_by_height(1).unwrap().unwrap().to_bytes(),
        block.to_bytes()
    );
}

#[test]
fn pbft_future_preprepare_waits_for_authenticated_new_view_before_voting() {
    let (config, keys) = config();
    let store = Arc::new(NodeChainStore::from_config(&config).unwrap());
    let node = handler(&config, store.clone());
    let path = signer(&node, &keys);
    let block = tests::signed_pbft_test_block(&config, &store, 1, &keys[2]);
    let hash = block.hash();
    let proposal = PbftProtocolMessage::new_signed_for_genesis(
        config.global.chain_id,
        config.genesis_commitment().unwrap(),
        0,
        1,
        1,
        PbftPhase::PrePrepare,
        hash,
        2,
        &keys[2],
        &CryptoRegistry::new(),
    )
    .unwrap();
    node.process_pbft_protocol_message(None, proposal, true)
        .unwrap();
    node.receive_block(&block.to_bytes()).unwrap();
    assert_eq!(
        node.engine
            .lock()
            .unwrap()
            .pbft_at(1)
            .unwrap()
            .protocol_round_stats(1, 1, hash)
            .prepare_count,
        0
    );
    let changes = (0..3)
        .map(|sender| {
            PbftProtocolMessage::new_view_change_signed_for_genesis(
                config.global.chain_id,
                config.genesis_commitment().unwrap(),
                0,
                1,
                1,
                sender,
                None,
                &keys[sender as usize],
                &CryptoRegistry::new(),
            )
            .unwrap()
        })
        .collect();
    let new_view = PbftProtocolMessage::new_new_view_signed_for_genesis(
        config.global.chain_id,
        config.genesis_commitment().unwrap(),
        0,
        1,
        1,
        NulsHash::default(),
        2,
        changes,
        &keys[2],
        &CryptoRegistry::new(),
    )
    .unwrap();
    node.process_pbft_protocol_message(None, new_view, true)
        .unwrap();
    assert_eq!(
        node.engine
            .lock()
            .unwrap()
            .pbft_at(1)
            .unwrap()
            .protocol_round_stats(1, 1, hash)
            .prepare_count,
        1
    );
    drop(node);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn pbft_invalid_execution_body_cannot_authorize_prepare() {
    let (mut config, keys) = config();
    let database = temporary_path("invalid-body-restart");
    config.storage.engine = "rust_disk".to_owned();
    config.storage.data_path = database.clone();
    let store = Arc::new(NodeChainStore::from_config(&config).unwrap());
    let node = handler(&config, store.clone());
    let path = signer(&node, &keys);
    let mut block = tests::signed_pbft_test_block(&config, &store, 0, &keys[1]);
    block.header.state_root = NulsHash::digest(b"forged-state-root");
    block.header.signature = None;
    block
        .header
        .sign_proposer(
            &node.block_signing_context,
            &nuls_crypto::PqHighEngine,
            &keys[1],
        )
        .unwrap();
    node.receive_block(&block.to_bytes()).unwrap();
    let error = node
        .process_pbft_protocol_message(
            None,
            message(&config, &keys, PbftPhase::PrePrepare, 1, block.hash()),
            true,
        )
        .unwrap_err();
    assert!(error.to_string().contains("state root"));
    assert_eq!(
        node.engine
            .lock()
            .unwrap()
            .pbft_at(1)
            .unwrap()
            .protocol_round_stats(1, 0, block.hash())
            .prepare_count,
        0
    );
    drop(node);
    drop(store);
    let reopened_store = Arc::new(NodeChainStore::from_config(&config).unwrap());
    let reopened = handler(&config, reopened_store.clone());
    reopened.restore_pbft_pending().unwrap();
    assert!(reopened_store.load_tip().unwrap().is_none());
    drop(reopened);
    drop(reopened_store);
    let _ = std::fs::remove_file(&database);
    let _ = std::fs::remove_file(format!("{database}.lock"));
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn pbft_same_hash_invalid_signature_cannot_poison_body_or_hit_execution_cache() {
    let (config, keys) = config();
    let store = Arc::new(NodeChainStore::from_config(&config).unwrap());
    let chain = ChainId::new(config.global.chain_id).unwrap();
    let sender = keys[0].address(chain);
    let recipient = keys[3].address(chain);
    let ledger = nuls_ledger::Ledger::new(
        store.engine.clone(),
        Arc::new(Mutex::new(DeterministicStateCommitment::new())),
    );
    ledger.create_account(sender).unwrap();
    ledger.create_account(recipient).unwrap();
    ledger.credit(sender, 10).unwrap();
    let mut transfer = Transaction::transfer(chain, sender, recipient, 1, 0, 1);
    transfer.sign(&nuls_crypto::PqHighEngine, &keys[0]).unwrap();
    let node = handler(&config, store.clone());
    let template = tests::signed_pbft_test_block(&config, &store, 0, &keys[1]);
    let preview = store
        .prepare_block_state_indexed_with_finality(
            NulsHash::default(),
            1,
            template.header.time,
            std::slice::from_ref(&transfer),
            &CryptoRegistry::new(),
            0,
        )
        .unwrap();
    let mut good = Block::new(
        NulsHash::default(),
        1,
        template.header.time,
        vec![transfer],
        preview.state_root,
        template.header.extension,
    );
    good.header
        .sign_proposer(
            &node.block_signing_context,
            &nuls_crypto::PqHighEngine,
            &keys[1],
        )
        .unwrap();
    let mut bad = good.clone();
    bad.transactions[0].signatures.clear();
    assert_eq!(good.hash(), bad.hash());
    assert!(node.cache_pbft_body(&bad).is_err());
    assert!(node.pbft_body_bytes(good.hash()).unwrap().is_none());
    node.cache_pbft_body(&good).unwrap();
    node.require_pbft_body(1, 0, good.hash()).unwrap();
    assert!(node.cache_pbft_body(&bad).is_err());
    assert_eq!(
        node.pbft_body_bytes(good.hash()).unwrap().unwrap(),
        good.to_bytes()
    );
    // Even if persisted witness bytes change, a prior successful execution
    // cache entry cannot authorize the changed body solely by unsigned hash.
    store
        .engine
        .put(
            "node_pbft_pending_body_v1",
            good.hash().as_bytes(),
            &bad.to_bytes(),
        )
        .unwrap();
    assert!(node.require_pbft_body(1, 0, bad.hash()).is_err());
}

#[test]
fn pbft_coinbase_and_future_height_are_rejected_before_voting() {
    let (config, keys) = config();
    let store = Arc::new(NodeChainStore::from_config(&config).unwrap());
    let node = handler(&config, store.clone());
    let mut block = tests::signed_pbft_test_block(&config, &store, 0, &keys[1]);
    let chain = ChainId::new(config.global.chain_id).unwrap();
    let mint = Transaction::coinbase(
        chain,
        keys[1].address(chain),
        1_000_000,
        1,
        block.header.time,
    );
    block = Block::new(
        block.header.parent_hash,
        1,
        block.header.time,
        vec![mint],
        block.header.state_root,
        block.header.extension,
    );
    block
        .header
        .sign_proposer(
            &node.block_signing_context,
            &nuls_crypto::PqHighEngine,
            &keys[1],
        )
        .unwrap();
    assert!(node
        .receive_block(&block.to_bytes())
        .unwrap_err()
        .to_string()
        .contains("CoinBase"));
    let vote = PbftProtocolMessage::new_signed_for_genesis(
        config.global.chain_id,
        config.genesis_commitment().unwrap(),
        0,
        1000,
        0,
        PbftPhase::Prepare,
        NulsHash::digest(b"future"),
        0,
        &keys[0],
        &CryptoRegistry::new(),
    )
    .unwrap();
    assert!(node
        .process_pbft_protocol_message(None, vote, true)
        .unwrap_err()
        .to_string()
        .contains("window"));
    assert!(store.load_tip().unwrap().is_none());
}

#[test]
fn pbft_pending_body_and_votes_recover_before_new_signatures() {
    let (config, keys) = config();
    let store = Arc::new(NodeChainStore::from_config(&config).unwrap());
    let node = handler(&config, store.clone());
    let path = signer(&node, &keys);
    let block = tests::signed_pbft_test_block(&config, &store, 0, &keys[1]);
    node.receive_block(&block.to_bytes()).unwrap();
    node.process_pbft_protocol_message(
        None,
        message(&config, &keys, PbftPhase::PrePrepare, 1, block.hash()),
        true,
    )
    .unwrap();
    drop(node);
    let restarted = handler(&config, store.clone());
    restarted
        .set_test_pbft_local_signer(2, keys[2].clone(), &path)
        .unwrap();
    restarted.restore_pbft_pending().unwrap();
    assert!(restarted.pbft_body_bytes(block.hash()).unwrap().is_some());
    assert_eq!(
        restarted
            .engine
            .lock()
            .unwrap()
            .pbft_at(1)
            .unwrap()
            .protocol_round_stats(1, 0, block.hash())
            .prepare_count,
        1
    );
    drop(restarted);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn pbft_profiles_use_height_specific_parameters_certificates_and_views() {
    let (mut config, keys) = config();
    config.protocol.enabled = true;
    config.protocol.local_version = "1.1".to_owned();
    config.protocol.upgrade_interval = 1;
    config.protocol.upgrade_confirmation_count = 1;
    config.protocol.profiles = vec![ProtocolConsensusProfileNodeConfig {
        version: "1.1".to_owned(),
        consensus_type: "pbft".to_owned(),
        packing_interval_secs: Some(3),
        aipow: None,
        parameters: Some(ProtocolConsensusParameterSetNodeConfig {
            pbft: Some(PbftNodeConfig {
                view_change_timeout_ms: Some(100),
                ..PbftNodeConfig::default()
            }),
            ..ProtocolConsensusParameterSetNodeConfig::default()
        }),
        vm_mask: VM_MASK_EVM,
        wasm_abi_version: WASM_ABI_OUTPUT_ONLY,
        testnet_only: false,
    }];
    let store = Arc::new(MemoryEngine::new());
    let protocol = config.protocol_service(0, store).unwrap();
    let profiles = config.protocol_consensus_profiles().unwrap();
    assert_ne!(
        profiles[0].profile.manifest_hash,
        profiles[1].profile.manifest_hash
    );
    let mut engine =
        NodeConsensusEngine::new_with_protocol_profiles(profiles, protocol.clone()).unwrap();
    assert!(matches!(engine, NodeConsensusEngine::ProtocolProfiles(_)));
    std::thread::sleep(Duration::from_millis(150));
    engine
        .restore_confirmed_tip(1, NulsHash::digest(b"first-profile-tip"))
        .unwrap();
    protocol
        .process_confirmed_vote(1, protocol.local_vote().unwrap())
        .unwrap();
    assert!(
        engine.pbft_at(2).unwrap().pacemaker_target_view().is_none(),
        "a newly activated PBFT parameter profile must get a full view-zero timeout"
    );
    assert_eq!(
        engine
            .build_block_extension(1, 1, 14)
            .unwrap()
            .round_start_time,
        14
    );
    assert_eq!(
        engine
            .build_block_extension(1, 2, 14)
            .unwrap()
            .round_start_time,
        12
    );
    let hash = NulsHash::digest(b"second-profile-finality");
    let commits = (0..3)
        .map(|sender| {
            PbftProtocolMessage::new_signed_for_genesis(
                config.global.chain_id,
                config.genesis_commitment().unwrap(),
                0,
                2,
                0,
                PbftPhase::Commit,
                hash,
                sender,
                &keys[sender as usize],
                &CryptoRegistry::new(),
            )
            .unwrap()
        })
        .collect();
    let proof = PbftFinalityCertificate::new(config.global.chain_id, 0, 2, 0, hash, commits);
    engine
        .import_pbft_finality_certificate(proof, &CryptoRegistry::new())
        .unwrap();
    engine.restore_pbft_view_at(2, 5).unwrap();
    let NodeConsensusEngine::ProtocolProfiles(engine) = engine else {
        panic!("profile engines missing")
    };
    assert!(engine
        .engine_at(1)
        .unwrap()
        .pbft_finality_certificate(&hash)
        .is_none());
    assert!(engine
        .engine_at(2)
        .unwrap()
        .pbft_finality_certificate(&hash)
        .is_some());
    assert_eq!(
        engine
            .engine_at(1)
            .unwrap()
            .pbft_protocol_context(1)
            .unwrap()
            .1,
        0
    );
    assert_eq!(
        engine
            .engine_at(2)
            .unwrap()
            .pbft_protocol_context(2)
            .unwrap()
            .1,
        5
    );
}

#[test]
fn independent_chains_reject_every_cross_consensus_profile() {
    for source in ["pbft", "poc", "aipow"] {
        for target in ["pbft", "poc", "aipow"] {
            if source == target {
                continue;
            }
            let (mut config, _) = config();
            config.consensus.consensus_type = source.to_owned();
            config.protocol.enabled = true;
            config.protocol.local_version = "1.1".to_owned();
            config.protocol.profiles = vec![ProtocolConsensusProfileNodeConfig {
                version: "1.1".to_owned(),
                consensus_type: target.to_owned(),
                packing_interval_secs: None,
                aipow: None,
                parameters: None,
                vm_mask: VM_MASK_EVM,
                wasm_abi_version: WASM_ABI_OUTPUT_ONLY,
                testnet_only: target == "aipow",
            }];
            assert!(
                config
                    .protocol_consensus_profiles()
                    .unwrap_err()
                    .to_string()
                    .contains("cannot change"),
                "{source}->{target}"
            );
        }
    }
}

#[test]
fn pbft_rules_marker_refuses_silent_reinterpretation_of_existing_history() {
    let (mut config, keys) = config();
    let database = temporary_path("rules-marker");
    config.storage.engine = "rust_disk".to_owned();
    config.storage.data_path = database.clone();
    let store = NodeChainStore::from_config(&config).unwrap();
    let block = tests::signed_pbft_test_block(&config, &store, 0, &keys[1]);
    store.persist_block(&block).unwrap();
    store
        .engine
        .delete(NODE_CHAIN_META_CF, b"pbft_application_rules")
        .unwrap();
    assert!(store
        .ensure_pbft_application_rules()
        .unwrap_err()
        .to_string()
        .contains("migration/new genesis"));
    drop(store);
    for spelling in ["pbft", "PBFT", " pbft "] {
        config.consensus.consensus_type = spelling.to_owned();
        let error = match NodeChainStore::from_config(&config) {
            Ok(_) => panic!("old PBFT history accepted via {spelling:?}"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("migration/new genesis"));
    }
    let _ = std::fs::remove_file(&database);
    let _ = std::fs::remove_file(format!("{database}.lock"));
}

#[test]
fn pbft_fixed_signer_accepts_same_roster_and_rejects_reordered_or_replaced_targets() {
    let (mut config, keys) = config();
    config.protocol.enabled = true;
    config.protocol.local_version = "1.1".to_owned();
    config.consensus.pbft.as_mut().unwrap().local_signer = Some(PbftLocalSignerNodeConfig {
        validator_public_key: hex_lower(&keys[2].public_key()),
        signer_seed_env: "PBFT_TEST_SIGNER_SEED".to_owned(),
        external_socket_path: None,
        safety_store_path: temporary_path("fixed-roster-safety"),
    });
    config.protocol.profiles = vec![ProtocolConsensusProfileNodeConfig {
        version: "1.1".to_owned(),
        consensus_type: "pbft".to_owned(),
        packing_interval_secs: Some(3),
        aipow: None,
        parameters: None,
        vm_mask: VM_MASK_EVM,
        wasm_abi_version: WASM_ABI_OUTPUT_ONLY,
        testnet_only: false,
    }];
    let source = config.to_consensus_config().unwrap();
    config.validate_pbft_local_signer_config(&source).unwrap();
    let mut reordered = config.consensus.pbft.as_ref().unwrap().clone();
    reordered.local_signer = None;
    reordered.genesis_nodes.swap(0, 1);
    config.protocol.profiles[0].parameters = Some(ProtocolConsensusParameterSetNodeConfig {
        pbft: Some(reordered.clone()),
        ..ProtocolConsensusParameterSetNodeConfig::default()
    });
    assert!(config
        .validate_pbft_local_signer_config(&source)
        .unwrap_err()
        .to_string()
        .contains("order/set"));
    reordered.genesis_nodes.swap(0, 1);
    reordered.genesis_nodes[0].public_key =
        hex_lower(&KeyPair::from_pq_high_seed([230; 32]).public_key());
    config.protocol.profiles[0]
        .parameters
        .as_mut()
        .unwrap()
        .pbft = Some(reordered);
    assert!(config
        .validate_pbft_local_signer_config(&source)
        .unwrap_err()
        .to_string()
        .contains("order/set"));
}

#[test]
fn pbft_new_leader_producer_commits_original_locked_signed_body_without_resigning() {
    let (config, keys) = config();
    let store = Arc::new(NodeChainStore::from_config(&config).unwrap());
    let node = Arc::new(handler(&config, store.clone()));
    let mut packing_config = config.to_consensus_config().unwrap();
    packing_config.local_packing_address =
        Some(keys[2].address(ChainId::new(config.global.chain_id).unwrap()));
    let mut packable_engine = NodeConsensusEngine::new(packing_config).unwrap();
    let lifecycle = ModuleContext::new(nuls_module::ServiceRegistry::new());
    packable_engine.init(&lifecycle).unwrap();
    packable_engine.start(&lifecycle).unwrap();
    *node.engine.lock().unwrap() = packable_engine;
    let path = signer(&node, &keys); // validator 2 leads height 1 in view 1
    let block = tests::signed_pbft_test_block(&config, &store, 0, &keys[1]);
    let original_bytes = block.to_bytes();
    let hash = block.hash();
    node.receive_block(&original_bytes).unwrap();
    node.process_pbft_protocol_message(
        None,
        message(&config, &keys, PbftPhase::PrePrepare, 1, hash),
        true,
    )
    .unwrap();
    for sender in [0, 1] {
        node.process_pbft_protocol_message(
            None,
            message(&config, &keys, PbftPhase::Prepare, sender, hash),
            true,
        )
        .unwrap();
    }
    assert!(store
        .load_pbft_finality_certificate(&hash)
        .unwrap()
        .is_none());
    let prepared = node
        .engine
        .lock()
        .unwrap()
        .pbft_at(1)
        .unwrap()
        .prepared_certificate_for_view_change(1, 1)
        .unwrap()
        .unwrap();
    for sender in 0..3 {
        let change = PbftProtocolMessage::new_view_change_signed_for_genesis(
            config.global.chain_id,
            config.genesis_commitment().unwrap(),
            0,
            1,
            1,
            sender,
            Some(prepared.clone()),
            &keys[sender as usize],
            &CryptoRegistry::new(),
        )
        .unwrap();
        node.process_pbft_protocol_message(None, change, true)
            .unwrap();
    }
    assert_eq!(
        node.engine
            .lock()
            .unwrap()
            .pbft_protocol_context(1)
            .unwrap()
            .1,
        1
    );
    // Emulate losing the ephemeral orphan cache. The durable locked value
    // must remain available to the replacement producer.
    node.orphan_pool
        .lock()
        .unwrap()
        .remove_blocks(&HashSet::from([hash]));
    let proposer = Arc::new(FakeProposerSigner::new(
        node.block_signing_context,
        keys[2].clone(),
    ));
    let tx_service = Arc::new(NodeTransactionService {
        registry: Mutex::new(InMemoryTxTypeRegistry::with_canonical_types().unwrap()),
        pool: Mutex::new(TransactionPool::default()),
        admission: Mutex::new(transaction_admission::AdmissionState::default()),
    });
    let mut producer = tests::test_empty_block_producer_config(&config, store.clone(), tx_service);
    producer.proposer_signer = proposer.clone();
    producer.block_message_handler = Some(node.clone());
    store
        .engine
        .delete("node_pbft_pending_body_v1", hash.as_bytes())
        .unwrap();
    node.pbft_available_bodies.lock().unwrap().clear();
    let mut waiting_engine = node.consensus_engine_snapshot().unwrap();
    assert!(
        produce_empty_block_once(&mut waiting_engine, &node.chain_state, &producer)
            .unwrap()
            .is_none()
    );
    assert!(proposer.requests().is_empty());
    node.cache_pbft_body(&block).unwrap();
    node.engine.lock().unwrap().stop().unwrap();
    assert!(
        produce_empty_block_once(&mut waiting_engine, &node.chain_state, &producer)
            .unwrap()
            .is_none()
    );
    assert!(proposer.requests().is_empty());
    node.engine.lock().unwrap().start(&lifecycle).unwrap();
    let worker_node = node.clone();
    let worker_keys = keys.clone();
    let worker_config = config.clone();
    let worker = std::thread::spawn(move || {
        let started = Instant::now();
        while !worker_node
            .engine
            .lock()
            .unwrap()
            .pbft_at(1)
            .unwrap()
            .protocol_round_stats(1, 1, hash)
            .has_pre_prepare
        {
            assert!(started.elapsed() < Duration::from_secs(10));
            std::thread::sleep(Duration::from_millis(1));
        }
        for phase in [PbftPhase::Prepare, PbftPhase::Commit] {
            for sender in [0, 1] {
                let vote = PbftProtocolMessage::new_signed_for_genesis(
                    worker_config.global.chain_id,
                    worker_config.genesis_commitment().unwrap(),
                    0,
                    1,
                    1,
                    phase,
                    hash,
                    sender,
                    &worker_keys[sender as usize],
                    &CryptoRegistry::new(),
                )
                .unwrap();
                worker_node
                    .process_pbft_protocol_message(None, vote, true)
                    .unwrap();
            }
        }
    });
    let mut engine = node.consensus_engine_snapshot().unwrap();
    let produced = produce_empty_block_once(&mut engine, &node.chain_state, &producer)
        .unwrap()
        .unwrap();
    worker.join().unwrap();
    assert_eq!(produced.to_bytes(), original_bytes);
    assert_eq!(store.load_tip().unwrap(), Some((1, hash)));
    assert!(
        proposer.requests().is_empty(),
        "new leader must not re-sign another proposer's locked block"
    );
    assert_eq!(
        store
            .load_pbft_finality_certificate(&hash)
            .unwrap()
            .unwrap()
            .view,
        1
    );
    drop(producer);
    drop(node);
    std::fs::remove_dir_all(path).unwrap();
}
