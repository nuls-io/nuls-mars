#[test]
fn stop_rollback_preserves_all_lifecycle_states_and_profile_copy() {
    let chain = ChainId::new(1).unwrap();
    let signer = key(9);
    let miner_address = signer.address(chain);
    for status in [
        MinerStatus::Registering,
        MinerStatus::Active,
        MinerStatus::Suspended,
    ] {
        let config = optional_ai_engine_config();
        let mut engine = AipowEngine::new(config.clone()).unwrap();
        let deposit = config.aipow_config().miner_deposit_min;
        let mut miner = AiMiner::new(
            miner_address,
            address(49),
            address(89),
            deposit,
            NulsHash::digest(b"registration"),
            1,
            GpuDeclaration::new("test", 1, 8, 1, 1),
            "https://miner.example",
        );
        miner.status = status;
        engine.miners.register_miner(miner).unwrap();
        let mut stop = stop_ai_miner_transaction(
            chain,
            StopAiMinerData {
                miner_address,
                deposit,
            },
            0,
            2,
        );
        stop.sign(&Ed25519Engine, &signer).unwrap();
        engine.apply_stop_ai_miner(&stop, 2).unwrap();
        let mut copied = AipowEngine::new(config).unwrap();
        copied.sync_chain_state_from(&engine);
        for restored in [&mut engine, &mut copied] {
            restored.rollback_stop_ai_miner(&stop).unwrap();
            let miner = restored.miners.get_miner(&miner_address).unwrap();
            assert_eq!(miner.status, status);
            assert_eq!(miner.stop_height, None);
            assert!(restored.rollback_stop_ai_miner(&stop).is_err());
        }
    }
}

#[test]
fn compute_proof_rollback_preserves_registering_suspended_and_active() {
    let chain = ChainId::new(1).unwrap();
    let signer = key(9);
    let miner_address = signer.address(chain);
    for status in [
        MinerStatus::Registering,
        MinerStatus::Active,
        MinerStatus::Suspended,
    ] {
        let config = optional_ai_engine_config();
        let mut engine = AipowEngine::new(config.clone()).unwrap();
        let mut miner = AiMiner::new(
            miner_address,
            address(49),
            address(89),
            config.aipow_config().miner_deposit_min,
            NulsHash::digest(b"registration"),
            1,
            GpuDeclaration::new("test", 1, 8, 1, 1),
            "https://miner.example",
        );
        miner.status = status;
        let gpu = canonical_gpu_claim_hash(&miner.declared_gpu);
        engine.miners.register_miner(miner).unwrap();
        let proof = SubmitComputeProofData::new(
            NulsHash::digest(b"challenge"),
            miner_address,
            100,
            1,
            2,
            gpu,
        );
        let mut tx = submit_compute_proof_transaction(chain, proof, 0, 2);
        tx.sign(&Ed25519Engine, &signer).unwrap();
        let block = test_block(2, vec![tx.clone()]);
        engine.apply_compute_proof(1, &block, &tx).unwrap();
        assert!(engine.apply_compute_proof(1, &block, &tx).is_err());
        engine.rollback_compute_proof(&tx).unwrap();
        let miner = engine.miners.get_miner(&miner_address).unwrap();
        assert_eq!(miner.status, status);
        assert_eq!(miner.compute_score, 0);
    }
}

fn capacity_miner(index: usize, deposit: u128) -> AiMiner {
    let chain = ChainId::new(1).unwrap();
    let make_address = |role: &str| {
        Address::from_public_key_hash(
            chain,
            AddressType::External,
            CryptoSuite::PqHigh,
            NulsHash::digest(format!("{role}-{index}")).into_bytes(),
        )
    };
    AiMiner::new(
        make_address("miner"),
        make_address("packer"),
        make_address("reward"),
        deposit,
        NulsHash::digest(index.to_be_bytes()),
        1,
        GpuDeclaration::new("test", 1, 8, 1, 1),
        "https://miner.example",
    )
}

#[test]
fn epoch_capacity_includes_stopped_scores_and_reopens_after_reset() {
    let config = AipowConsensusConfig::default();
    let mut miners = MinerManager::new(&config);
    for index in 0..MAX_EPOCH_MINER_SCORES {
        let mut miner = capacity_miner(index, config.miner_deposit_min);
        miner.compute_score = 1;
        miners.register_miner(miner).unwrap();
    }
    let extra = capacity_miner(MAX_EPOCH_MINER_SCORES, config.miner_deposit_min);
    miners.register_miner(extra.clone()).unwrap();
    miners
        .stop_miner(
            &capacity_miner(0, config.miner_deposit_min).miner_address,
            2,
        )
        .unwrap();
    assert!(miners.add_compute_score(&extra.miner_address, 1).is_err());
    assert_eq!(
        miners
            .get_miner(&extra.miner_address)
            .unwrap()
            .compute_score,
        0
    );
    let mut engine = AipowEngine::new(optional_ai_engine_config()).unwrap();
    engine.miners = miners;
    assert_eq!(
        engine.miner_score_snapshot().unwrap().len(),
        MAX_EPOCH_MINER_SCORES
    );
    engine.miners.reset_compute_scores();
    engine
        .miners
        .add_compute_score(&extra.miner_address, 1)
        .unwrap();
    assert_eq!(engine.miner_score_snapshot().unwrap().len(), 1);
}

#[test]
fn unsafe_legacy_epoch_state_is_rejected_without_truncation() {
    let mut engine = AipowEngine::new(optional_ai_engine_config()).unwrap();
    let deposit = engine.aipow_config.miner_deposit_min;
    for index in 0..=MAX_EPOCH_MINER_SCORES {
        engine
            .miners
            .register_miner(capacity_miner(index, deposit))
            .unwrap();
    }
    for miner in engine.miners.miners.values_mut() {
        miner.compute_score = 1;
    }
    assert!(engine.miner_score_snapshot().is_err());
    assert_eq!(engine.miners.miners.len(), MAX_EPOCH_MINER_SCORES + 1);
}

#[test]
fn unreviewed_election_and_timeout_protocol_remains_closed() {
    assert!(ensure_aipow_election_and_liveness_production_approved().is_err());
}

#[test]
fn retained_rollback_restores_retired_miners_and_epoch_score_identities() {
    let mut engine = AipowEngine::new(optional_ai_engine_config()).unwrap();
    let mut miner = capacity_miner(0, engine.aipow_config.miner_deposit_min);
    miner.status = MinerStatus::Stopped;
    miner.stop_height = Some(1);
    miner.compute_score = 0;
    let address = miner.miner_address;
    engine.miners.register_miner(miner).unwrap();
    let proof_id = NulsHash::digest(b"old retained proof");
    engine.applied_compute_proofs.insert(
        proof_id,
        ProofUndo {
            previous_status: MinerStatus::Active,
            height: 1,
        },
    );
    let height = nuls_core::protocol::MAX_REORG_HORIZON_BLOCKS + 2;
    engine.prune_replay_tracking(height);
    assert!(engine.miners.get_miner(&address).is_none());
    let mut copied = AipowEngine::new(optional_ai_engine_config()).unwrap();
    copied.sync_chain_state_from(&engine);
    let removed = test_block(height, vec![]);
    copied.rollback_block(1, &removed).unwrap();
    assert_eq!(
        copied.miners.get_miner(&address).unwrap().status,
        MinerStatus::Stopped
    );
    assert!(copied.applied_compute_proofs.contains_key(&proof_id));
    assert!(copied
        .miners
        .register_miner(capacity_miner(0, copied.aipow_config.miner_deposit_min))
        .is_err());
    copied
        .miners
        .restore_compute_scores(&[EpochMinerScore {
            miner_address: address,
            compute_score: 100,
        }])
        .unwrap();
    assert_eq!(
        copied.miners.get_miner(&address).unwrap().compute_score,
        100
    );
}
