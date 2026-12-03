#[test]
fn aipow_transactions_are_rejected_by_other_chain_admission_policies() {
    let chain = ChainId::new(1).unwrap();
    let recipient = Address::from_public_key(
        chain,
        AddressType::External,
        CryptoSuite::Ed25519,
        b"isolation",
    );
    let mut transaction = Transaction::coinbase(chain, recipient, 1, 1, 1);
    for tx_type in [
        TxType::RegisterAiMiner,
        TxType::StopAiMiner,
        TxType::SubmitComputeProof,
        TxType::EpochTransition,
        TxType::SlashMiner,
    ] {
        transaction.tx_type = tx_type;
        assert!(
            validate_transaction_consensus_kind(&transaction, ConsensusProfileKind::Aipow).is_ok()
        );
        for kind in [ConsensusProfileKind::Pbft, ConsensusProfileKind::Poc] {
            let error = validate_transaction_consensus_kind(&transaction, kind).unwrap_err();
            assert!(error.contains("AIPOW-specific"));
        }
    }
    transaction.tx_type = TxType::Transfer;
    for kind in [
        ConsensusProfileKind::Aipow,
        ConsensusProfileKind::Pbft,
        ConsensusProfileKind::Poc,
    ] {
        assert!(validate_transaction_consensus_kind(&transaction, kind).is_ok());
    }
}

#[test]
fn poc_transactions_are_rejected_by_aipow_and_pbft_chain_admission_policies() {
    let chain = ChainId::new(1).unwrap();
    let owner = pq_key(151).address(chain);
    let mut transaction = Transaction::coinbase(chain, owner, 1, 1, 1);
    for tx_type in [
        TxType::RegisterAgent,
        TxType::Delegate,
        TxType::CancelDelegate,
        TxType::StopAgent,
        TxType::AppendDeposit,
        TxType::ReduceDeposit,
        TxType::YellowCard,
        TxType::RedCard,
    ] {
        transaction.tx_type = tx_type;
        assert!(
            validate_transaction_consensus_kind(&transaction, ConsensusProfileKind::Poc).is_ok()
        );
        for kind in [ConsensusProfileKind::Aipow, ConsensusProfileKind::Pbft] {
            let error = validate_transaction_consensus_kind(&transaction, kind).unwrap_err();
            assert!(error.contains("PoC-specific"), "{error}");
        }
    }
}

#[test]
fn experimental_privacy_startup_refuses_unversioned_existing_pool() {
    let path = unique_temp_storage_path("privacy-profile-startup");
    let mut config = aipow_nonproduction_test_config(path, 1);
    config.production.testnet_enable_privacy_transactions = true;
    let store = NodeChainStore::from_config(&config).unwrap();
    // Model an older pool before the NSP3 marker existed. It must not be
    // silently adopted just because its commitments can be decoded.
    store
        .engine
        .put(
            LEDGER_STATE_CF,
            &privacy_position_key(0),
            &[0; NulsHash::LENGTH],
        )
        .unwrap();
    drop(store);
    match NodeChainStore::from_config(&config) {
        Ok(_) => panic!("unversioned existing privacy state was accepted"),
        Err(error) => assert!(
            error.to_string().contains("migration or new genesis"),
            "{error}"
        ),
    }
    config.production.testnet_enable_privacy_transactions = false;
    // Legacy read/inspection remains possible with formal admission disabled.
    NodeChainStore::from_config(&config).unwrap();
}

#[test]
fn independent_aipow_and_poc_rules_refuse_silent_old_history_reinterpretation() {
    for (kind, key) in [
        ("AI-POW", consensus_rule_versions::AIPOW_RULES_KEY),
        (" proof-of-credit ", consensus_rule_versions::POC_RULES_KEY),
    ] {
        let path = unique_temp_storage_path("independent-rules");
        let mut config = if key == consensus_rule_versions::POC_RULES_KEY {
            poc_node_fixture(path).0
        } else {
            aipow_nonproduction_test_config(path, 1)
        };
        config.consensus.consensus_type = kind.to_owned();
        let store = NodeChainStore::from_config(&config).unwrap();
        assert!(store.engine.get(NODE_CHAIN_META_CF, key).unwrap().is_some());
        let block = Block::new(
            NulsHash::default(),
            1,
            1,
            vec![],
            NulsHash::default(),
            BlockExtension::default(),
        );
        store.persist_block(&block).unwrap();
        store.engine.delete(NODE_CHAIN_META_CF, key).unwrap();
        drop(store);
        match NodeChainStore::from_config(&config) {
            Ok(_) => panic!("old {kind} history was silently accepted"),
            Err(error) => assert!(
                error.to_string().contains("migration/new genesis"),
                "{error}"
            ),
        }
    }
}
