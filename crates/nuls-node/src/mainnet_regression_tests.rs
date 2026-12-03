#[test]
fn audit_mainnet_native_pq_evm_conserves_sender_balance() {
    let data_path = unique_temp_storage_path("native-pq-evm-audit");
    let config = aipow_rust_disk_config(data_path.clone(), 1);
    let chain_id = ChainId::new(config.global.chain_id).unwrap();
    let registry = CryptoRegistry::new();
    let keypair = registry.generate_default_keypair();
    let sender = keypair.address(chain_id);
    let alias = EvmVmEngine::address_from_evm_bytes(
        chain_id,
        AddressType::External,
        EvmVmEngine::to_evm_address(&sender).into_array(),
    );
    assert_ne!(sender, alias);
    let funding = 1_000_000_000u128;
    {
        let engine: Arc<dyn StorageEngine> = Arc::new(
            RustDiskEngine::open(
                Path::new(&data_path),
                &StorageConfig {
                    backend: StorageBackend::RustDisk,
                },
            )
            .unwrap(),
        );
        let ledger = Ledger::new(
            engine,
            Arc::new(Mutex::new(DeterministicStateCommitment::new())),
        );
        ledger.create_account(sender).unwrap();
        ledger.credit(sender, funding).unwrap();
    }
    let chain_store = NodeChainStore::from_config(&config).unwrap();
    let (bytecode, _) = evm_constructor_sets_slot_one_and_returns_runtime();
    let mut transaction =
        Transaction::create_contract(chain_id, sender, TransactionVmType::Evm, bytecode, 0, 1);
    let mut payload = ContractCreateData::decode_from_transaction(&transaction).unwrap();
    payload.value = 7;
    payload.max_fee_per_gas = 100;
    payload.max_priority_fee_per_gas = 0;
    transaction.tx_data.clear();
    payload.encode(&mut transaction.tx_data);
    transaction
        .sign(&nuls_crypto::PqHighEngine, &keypair)
        .unwrap();
    validate_supported_transaction_for_node_v1(&transaction, true).unwrap();
    let preview = chain_store
        .prepare_block_state(
            NulsHash::default(),
            1,
            1,
            std::slice::from_ref(&transaction),
            &registry,
        )
        .unwrap();
    let ledger = Ledger::new(
        Arc::clone(&preview.state_engine),
        Arc::new(Mutex::new(DeterministicStateCommitment::new())),
    );
    let actual = ledger.balance(&sender).unwrap().unwrap().available;
    let expected = funding - 7 - u128::from(preview.evm_gas_used) * 100;
    let alias_balance = ledger
        .balance(&alias)
        .unwrap()
        .map(|balance| balance.available);
    println!("sender_balance={actual} expected_balance={expected} alias_balance={alias_balance:?} gas_used={}", preview.evm_gas_used);
    assert_eq!(
        actual, expected,
        "native PQ EVM value and gas must debit authenticated sender"
    );
}

#[test]
fn audit_mainnet_live_finality_replays_across_4096_window() {
    let mut config = aipow_rust_disk_config("unused-audit-memory-path".to_owned(), 1);
    config.storage.engine = "memory".to_owned();
    let chain_store = NodeChainStore::from_config(&config).unwrap();
    let registry = CryptoRegistry::new();
    let mut parent_hash = NulsHash::default();
    for height in 1u64..=4098 {
        let preview = chain_store
            .prepare_block_state_indexed_with_finality(
                parent_hash,
                height,
                height,
                &[],
                &registry,
                height - 1,
            )
            .unwrap();
        let mut extension = BlockExtension::default();
        extension.base_fee_per_byte = EVM_INITIAL_BASE_FEE_PER_GAS_NA;
        let block = Block::new(
            parent_hash,
            height,
            height,
            Vec::new(),
            preview.state_root,
            extension,
        );
        chain_store
            .persist_block_state_and_block(&preview.state_engine, &block, &[])
            .unwrap();
        parent_hash = block.hash();
    }
    let result = chain_store.rebuild_state_through_height(4098, &registry);
    println!("historical_replay_error={:?}", result.as_ref().err());
    assert!(
        result.is_ok(),
        "accepted block state must reproduce during historical replay"
    );
}

fn audit_memory_store() -> NodeChainStore {
    let mut config = aipow_nonproduction_test_config("unused-audit-memory".to_owned(), 1);
    config.storage.engine = "memory".to_owned();
    NodeChainStore::from_config(&config).unwrap()
}

fn audit_fund(store: &NodeChainStore, address: Address, amount: u128) {
    let ledger = Ledger::new(
        store.engine.clone(),
        Arc::new(Mutex::new(DeterministicStateCommitment::new())),
    );
    ledger.create_account(address).unwrap();
    ledger.credit(address, amount).unwrap();
}

#[test]
fn audit_mainnet_multisig_evm_settlement_keeps_full_identity() {
    let store = audit_memory_store();
    let chain = ChainId::new(1).unwrap();
    let (first, second, descriptor, sender) = multisig_fixture(chain, 71, 72);
    audit_fund(&store, sender, 1_000_000_000);
    let (code, _) = evm_constructor_sets_slot_one_and_returns_runtime();
    let mut tx = Transaction::create_contract(chain, sender, TransactionVmType::Evm, code, 0, 1);
    let mut payload = ContractCreateData::decode_from_transaction(&tx).unwrap();
    payload.value = 7;
    tx.tx_data.clear();
    payload.encode(&mut tx.tx_data);
    tx.set_multisig_data(descriptor).unwrap();
    tx.sign_multisig(&nuls_crypto::PqHighEngine, &first)
        .unwrap();
    tx.sign_multisig(&nuls_crypto::PqHighEngine, &second)
        .unwrap();
    let preview = store
        .prepare_block_state(NulsHash::default(), 1, 1, &[tx], &CryptoRegistry::new())
        .unwrap();
    let ledger = Ledger::new(
        preview.state_engine.clone(),
        Arc::new(Mutex::new(DeterministicStateCommitment::new())),
    );
    let balance = ledger.balance(&sender).unwrap().unwrap();
    assert_eq!(
        balance.available,
        1_000_000_000 - 7 - u128::from(preview.evm_gas_used) * 100
    );
    assert_eq!(balance.nonce, 1);
    let alias = EvmVmEngine::to_evm_address(&sender).into_array();
    let state =
        StorageBackedStateAccessor::new(preview.state_engine, store.evm_world_state_namespace);
    assert_eq!(
        evm_accounts::resolve(&state, chain, alias).unwrap(),
        Some(sender)
    );
    assert!(ledger
        .balance(&EvmVmEngine::address_from_evm_bytes(
            chain,
            AddressType::External,
            alias
        ))
        .unwrap()
        .is_none());
}

#[test]
fn audit_mainnet_alias_collision_and_legacy_credit_are_not_promoted() {
    let store = audit_memory_store();
    let chain = ChainId::new(1).unwrap();
    let sender = pq_key(71).address(chain);
    audit_fund(&store, sender, 1_000_000_000);
    let engine = store.state_memory_snapshot().unwrap();
    let ledger = Ledger::new(
        engine.clone(),
        Arc::new(Mutex::new(DeterministicStateCommitment::new())),
    );
    let state = StorageBackedStateAccessor::new(engine, store.evm_world_state_namespace);
    let alias = EvmVmEngine::to_evm_address(&sender).into_array();
    let padded = EvmVmEngine::address_from_evm_bytes(chain, AddressType::External, alias);
    ledger.create_account(padded).unwrap();
    ledger.credit(padded, 7).unwrap();
    assert!(evm_accounts::bind_sender(&ledger, &state, sender).is_err());
    assert_eq!(
        ledger.balance(&sender).unwrap().unwrap().available,
        1_000_000_000
    );
    evm_accounts::record_unclaimed(&state, chain, alias, 7).unwrap();
    evm_accounts::bind_sender(&ledger, &state, sender).unwrap();
    assert_eq!(
        ledger.balance(&sender).unwrap().unwrap().available,
        1_000_000_007
    );
    assert_eq!(ledger.balance(&padded).unwrap().unwrap().available, 0);
    let mut digest = sender.public_key_hash();
    digest[0] ^= 1;
    let conflict =
        Address::from_public_key_hash(chain, AddressType::External, CryptoSuite::PqHigh, digest);
    assert!(evm_accounts::bind_sender(&ledger, &state, conflict).is_err());
    assert_eq!(
        evm_accounts::resolve(&state, chain, alias).unwrap(),
        Some(sender)
    );
}

#[test]
fn audit_mainnet_native_dust_to_alias_cannot_poison_wallet_binding() {
    let store = audit_memory_store();
    let chain = ChainId::new(1).unwrap();
    let victim = pq_key(71);
    let sender = victim.address(chain);
    let donor = pq_key(72);
    audit_fund(&store, sender, 1_000_000_000);
    audit_fund(&store, donor.address(chain), 10);
    let alias = EvmVmEngine::to_evm_address(&sender).into_array();
    let padded = EvmVmEngine::address_from_evm_bytes(chain, AddressType::External, alias);
    let mut dust = Transaction::transfer(chain, donor.address(chain), padded, 1, 0, 1);
    dust.sign(&nuls_crypto::PqHighEngine, &donor).unwrap();
    let (code, _) = evm_constructor_sets_slot_one_and_returns_runtime();
    let mut create =
        Transaction::create_contract(chain, sender, TransactionVmType::Evm, code, 0, 1);
    create.sign(&nuls_crypto::PqHighEngine, &victim).unwrap();
    let preview = store
        .prepare_block_state(
            NulsHash::default(),
            1,
            1,
            &[dust, create],
            &CryptoRegistry::new(),
        )
        .unwrap();
    let ledger = Ledger::new(
        preview.state_engine.clone(),
        Arc::new(Mutex::new(DeterministicStateCommitment::new())),
    );
    assert_eq!(
        ledger.balance(&sender).unwrap().unwrap().available,
        1_000_000_001 - u128::from(preview.evm_gas_used) * 100
    );
    assert_eq!(ledger.balance(&padded).unwrap().unwrap().available, 0);
    assert_eq!(
        ledger
            .balance(&donor.address(chain))
            .unwrap()
            .unwrap()
            .available,
        9
    );
}

#[test]
fn audit_mainnet_failed_evm_create_charges_nonce_and_gas_without_logs_or_value() {
    let store = audit_memory_store();
    let chain = ChainId::new(1).unwrap();
    let signer = pq_key(71);
    let sender = signer.address(chain);
    audit_fund(&store, sender, 1_000_000_000);
    // A transient SSTORE and LOG followed by REVERT must not survive.
    let mut tx = Transaction::create_contract(
        chain,
        sender,
        TransactionVmType::Evm,
        vec![
            0x60, 1, 0x60, 0, 0x55, 0x60, 0, 0x60, 0, 0xa0, 0x60, 0, 0x60, 0, 0xfd,
        ],
        0,
        1,
    );
    let mut payload = ContractCreateData::decode_from_transaction(&tx).unwrap();
    payload.value = 7;
    tx.tx_data.clear();
    payload.encode(&mut tx.tx_data);
    tx.sign(&nuls_crypto::PqHighEngine, &signer).unwrap();
    let contract = derive_evm_contract_address(&tx).unwrap();
    let preview = store
        .prepare_block_state(NulsHash::default(), 1, 1, &[tx], &CryptoRegistry::new())
        .unwrap();
    assert_eq!(preview.pending_contract_receipts.len(), 1);
    let receipt = &preview.pending_contract_receipts[0];
    assert!(!receipt.status);
    assert!(receipt.logs.is_empty());
    assert!(receipt.contract_address.is_none());
    let ledger = Ledger::new(
        preview.state_engine.clone(),
        Arc::new(Mutex::new(DeterministicStateCommitment::new())),
    );
    let balance = ledger.balance(&sender).unwrap().unwrap();
    assert_eq!(
        balance.available,
        1_000_000_000 - u128::from(receipt.gas_used) * 100
    );
    assert_eq!(balance.nonce, 1);
    let state =
        StorageBackedStateAccessor::new(preview.state_engine, store.evm_world_state_namespace);
    assert!(state
        .get(&EvmStateLayout::code_key(&contract))
        .unwrap()
        .is_none());
    assert!(state
        .get(&evm_contract_owner_key(&contract))
        .unwrap()
        .is_none());
}

fn audit_persist_evm_block(
    store: &NodeChainStore,
    parent: NulsHash,
    height: u64,
    time: u64,
    transactions: Vec<Transaction>,
) -> Block {
    let preview = store
        .prepare_block_state(parent, height, time, &transactions, &CryptoRegistry::new())
        .unwrap();
    let mut extension = BlockExtension::default();
    extension.base_fee_per_byte = store.next_evm_base_fee_for_parent(parent).unwrap();
    extension.gas_used = preview.evm_gas_used;
    let block = Block::new(
        parent,
        height,
        time,
        transactions,
        preview.state_root,
        extension,
    );
    let receipts = finalize_pending_contract_receipts(&block, &preview.pending_contract_receipts);
    store
        .persist_block_state_and_block(&preview.state_engine, &block, &receipts)
        .unwrap();
    block
}

#[test]
fn audit_mainnet_three_block_evm_fork_replays_its_own_blockhash() {
    let chain = ChainId::new(1).unwrap();
    let signer = pq_key(71);
    let sender = signer.address(chain);
    // Runtime records BLOCKHASH(1) in storage slot zero.
    let runtime = vec![0x60, 1, 0x40, 0x60, 0, 0x55, 0];
    let mut init = vec![0x60, 7, 0x60, 12, 0x60, 0, 0x39, 0x60, 7, 0x60, 0, 0xf3];
    init.extend(runtime);
    let build = |store: &NodeChainStore, time: u64, count: u64| {
        let coinbase = Transaction::coinbase_with_outputs_and_unlock_height(
            chain,
            vec![nuls_transaction::CoinTo {
                address: sender,
                amount: 1_000_000_000,
            }],
            1,
            1,
            time,
        );
        let mut create = Transaction::create_contract(
            chain,
            sender,
            TransactionVmType::Evm,
            init.clone(),
            0,
            time,
        );
        create.sign(&nuls_crypto::PqHighEngine, &signer).unwrap();
        let contract = derive_evm_contract_address(&create).unwrap();
        let first =
            audit_persist_evm_block(store, NulsHash::default(), 1, time, vec![coinbase, create]);
        let mut blocks = vec![first];
        for height in 2..=count {
            let mut call = Transaction::call_contract(
                chain,
                sender,
                TransactionVmType::Evm,
                contract,
                vec![],
                height - 1,
                time + height,
            );
            call.sign(&nuls_crypto::PqHighEngine, &signer).unwrap();
            blocks.push(audit_persist_evm_block(
                store,
                blocks.last().unwrap().hash(),
                height,
                time + height,
                vec![call],
            ));
        }
        blocks
    };
    let incumbent = audit_memory_store();
    let fork = audit_memory_store();
    let old = build(&incumbent, 1, 2);
    let candidates = build(&fork, 10, 3);
    assert_ne!(old[0].hash(), candidates[0].hash());
    let preview = incumbent
        .prepare_reorg_state(0, &candidates, &CryptoRegistry::new())
        .unwrap();
    assert_eq!(preview.state_root, candidates[2].header.state_root);
    assert!(incumbent
        .next_evm_base_fee_for_parent(NulsHash::digest(b"unknown parent"))
        .is_err());
    let mut branch = NodeExecutionBranch::default();
    branch
        .by_hash
        .insert(candidates[0].hash(), candidates[0].clone());
    let mut view = incumbent.clone();
    view.execution_branch = Some(Arc::new(branch));
    assert_eq!(
        view.next_evm_base_fee_for_parent(candidates[0].hash())
            .unwrap(),
        fork.next_evm_base_fee_for_parent(candidates[0].hash())
            .unwrap()
    );
}

#[test]
fn audit_mainnet_transaction_reservations_coalesce_and_release_duplicates() {
    let service = NodeTransactionService {
        registry: Mutex::new(InMemoryTxTypeRegistry::with_canonical_types().unwrap()),
        pool: Mutex::new(TransactionPool::default()),
        admission: Mutex::new(transaction_admission::AdmissionState::default()),
    };
    let chain = ChainId::new(1).unwrap();
    let tx = Transaction::transfer(
        chain,
        pq_key(71).address(chain),
        pq_key(72).address(chain),
        1,
        0,
        1,
    );
    let guard = service.begin_validation(&tx, None).unwrap().unwrap();
    assert!(service.begin_validation(&tx, None).unwrap().is_none());
    drop(guard); // Represents a failed validation; a later retry must work.
    let guard = service.begin_validation(&tx, None).unwrap().unwrap();
    service.pool.lock().unwrap().add(tx.clone()).unwrap();
    drop(guard);
    assert!(service.begin_validation(&tx, None).unwrap().is_none());
}

#[test]
fn audit_mainnet_internal_factory_child_is_callable_without_delete_ownership() {
    let store = audit_memory_store();
    let chain = ChainId::new(1).unwrap();
    let signer = pq_key(71);
    let sender = signer.address(chain);
    audit_fund(&store, sender, 1_000_000_000);
    let child_init = vec![0x60, 1, 0x60, 12, 0x60, 0, 0x39, 0x60, 1, 0x60, 0, 0xf3, 0];
    let mut factory_runtime = vec![
        0x60, 13, 0x60, 22, 0x60, 0, 0x39, 0x60, 13, 0x60, 0, 0x60, 0, 0xf0, 0x60, 0, 0x52, 0x60,
        32, 0x60, 0, 0xf3,
    ];
    factory_runtime.extend(child_init);
    let mut init = vec![
        0x60,
        factory_runtime.len() as u8,
        0x60,
        12,
        0x60,
        0,
        0x39,
        0x60,
        factory_runtime.len() as u8,
        0x60,
        0,
        0xf3,
    ];
    init.extend(factory_runtime);
    let mut create =
        Transaction::create_contract(chain, sender, TransactionVmType::Evm, init, 0, 1);
    create.sign(&nuls_crypto::PqHighEngine, &signer).unwrap();
    let factory = derive_evm_contract_address(&create).unwrap();
    let child = EvmVmEngine::predict_create_address(&factory, 1);
    let mut spawn =
        Transaction::call_contract(chain, sender, TransactionVmType::Evm, factory, vec![], 1, 1);
    spawn.sign(&nuls_crypto::PqHighEngine, &signer).unwrap();
    let mut call =
        Transaction::call_contract(chain, sender, TransactionVmType::Evm, child, vec![], 2, 1);
    call.sign(&nuls_crypto::PqHighEngine, &signer).unwrap();
    let preview = store
        .prepare_block_state(
            NulsHash::default(),
            1,
            1,
            &[create, spawn, call],
            &CryptoRegistry::new(),
        )
        .unwrap();
    assert_eq!(preview.pending_contract_receipts.len(), 3);
    assert!(preview
        .pending_contract_receipts
        .iter()
        .all(|receipt| receipt.status));
    let state =
        StorageBackedStateAccessor::new(preview.state_engine, store.evm_world_state_namespace);
    assert_eq!(
        state.get(&evm_contract_vm_type_key(&child)).unwrap(),
        Some(vec![TransactionVmType::Evm.as_u8()])
    );
    assert!(state
        .get(&evm_contract_owner_key(&child))
        .unwrap()
        .is_none());
}

#[test]
fn audit_mainnet_simulation_uses_value_fees_and_stable_state_without_writes() {
    let mut config = aipow_nonproduction_test_config("unused-simulation-audit".to_owned(), 1);
    config.storage.engine = "memory".to_owned();
    config.network.port = reserve_port();
    let mut service = NodeService::start_from_config(config).unwrap();
    let chain = ChainId::new(1).unwrap();
    let sender = pq_key(71).address(chain);
    audit_fund(&service.chain_store, sender, 1_000_000_000);
    let contract = EvmVmEngine::address_from_evm_bytes(chain, AddressType::Contract, [3; 20]);
    let state = StorageBackedStateAccessor::new(
        service.chain_store.engine.clone(),
        service.chain_store.evm_world_state_namespace,
    );
    let code = vec![
        0x46, 0x60, 0, 0x52, 0x45, 0x60, 32, 0x52, 0x48, 0x60, 64, 0x52, 0x3a, 0x60, 96, 0x52,
        0x34, 0x60, 128, 0x52, 0x60, 160, 0x60, 0, 0xf3,
    ];
    state
        .put(&EvmStateLayout::code_key(&contract), &code)
        .unwrap();
    state
        .put(
            &evm_contract_vm_type_key(&contract),
            &[TransactionVmType::Evm.as_u8()],
        )
        .unwrap();
    let call = EvmJsonRpcCallObject {
        from: Some(hex_lower(sender.as_bytes())),
        to: Some(hex_lower(contract.as_bytes())),
        gas: Some("0x186a0".to_owned()),
        gas_price: Some("0x64".to_owned()),
        value: Some("0x7".to_owned()),
        ..Default::default()
    };
    let result = execute_evm_jsonrpc_call(&service, call.clone()).unwrap();
    assert_eq!(result.status, VmExecutionStatus::Success);
    assert_eq!(result.output.len(), 160);
    let quantity = |offset: usize| {
        u64::from_be_bytes(result.output[offset + 24..offset + 32].try_into().unwrap())
    };
    assert_eq!(quantity(0), 1);
    assert_eq!(quantity(32), EVM_BLOCK_GAS_LIMIT);
    assert_eq!(quantity(64), 100);
    assert_eq!(quantity(96), 100);
    assert_eq!(quantity(128), 7);
    let estimated = evm_rpc::estimate(&service, call.clone()).unwrap();
    let mut sufficient = call;
    sufficient.gas = Some(format!("0x{estimated:x}"));
    assert_eq!(
        execute_evm_jsonrpc_call(&service, sufficient)
            .unwrap()
            .status,
        VmExecutionStatus::Success
    );
    assert_eq!(
        load_evm_balance(&service, &hex_lower(sender.as_bytes())).unwrap(),
        1_000_000_000
    );
    assert_eq!(
        load_evm_transaction_count(&service, &hex_lower(sender.as_bytes())).unwrap(),
        0
    );
    assert!(evm_accounts::resolve(
        &state,
        chain,
        EvmVmEngine::to_evm_address(&sender).into_array()
    )
    .unwrap()
    .is_none());
    service.stop().unwrap();
}

#[cfg(unix)]
#[test]
fn audit_mainnet_fresh_ai_snapshot_path_opens_and_symlink_key_is_rejected() {
    use std::os::unix::fs::PermissionsExt;
    let root = std::env::temp_dir().join(format!(
        "nuls-ai-storage-audit-{}-{}",
        std::process::id(),
        now_unix_millis()
    ));
    std::fs::create_dir_all(&root).unwrap();
    let key = root.join("key");
    std::fs::write(&key, [7u8; 32]).unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let parsed: ProductionAiServiceConfig = toml::from_str(&format!(
        "storage_path = {:?}\nhmac_key_file = {:?}\ninference_enabled = false\n",
        root.join("nested/ai.db").to_string_lossy(),
        key.to_string_lossy()
    ))
    .unwrap();
    let mut config = aipow_nonproduction_test_config("unused-ai-audit".to_owned(), 1);
    config.production.ai_service = Some(parsed.clone());
    let module = build_ai_service_module(&config).unwrap();
    drop(module);
    assert!(root.join("nested").is_dir());
    assert!(!root.join("nested/ai.db").is_dir());
    let link = root.join("link");
    std::os::unix::fs::symlink(&key, &link).unwrap();
    let mut invalid = parsed;
    invalid.hmac_key_file = Some(link.to_string_lossy().to_string());
    assert!(load_production_ai_service_hmac_key(&invalid).is_err());
    std::fs::remove_dir_all(root).unwrap();
}
