#[test]
fn economics_percentage_at_max_amount_is_exact_and_small_amounts_are_unchanged() {
    assert_eq!(ratio_amount(u128::MAX, 100), u128::MAX);
    assert_eq!(ratio_amount(u128::MAX, 50), u128::MAX / 2);
    assert_eq!(ratio_amount(u128::MAX, 20), u128::MAX / 5);
    assert_eq!(ratio_amount(u128::MAX, 0), 0);
    for amount in [0, 1, 99, 100, 101, 10_000, 1_000_000_000_000] {
        for ratio in 0..=100 {
            assert_eq!(
                ratio_amount(amount, ratio),
                amount * u128::from(ratio) / 100
            );
        }
    }
    assert_eq!(
        proportional_amount(u128::MAX, 100, 300).unwrap(),
        u128::MAX / 3
    );
    assert_eq!(
        proportional_amount(u128::MAX, u128::MAX, u128::MAX).unwrap(),
        u128::MAX
    );
    assert_eq!(
        proportional_amount(u128::MAX, u128::MAX - 1, u128::MAX).unwrap(),
        u128::MAX - 1
    );
    assert_eq!(
        proportional_amount(u128::MAX / 2, u128::MAX - 1, u128::MAX).unwrap(),
        u128::MAX / 2 - 1
    );
    assert_eq!(proportional_amount(2, u128::MAX - 1, u128::MAX).unwrap(), 1);
    for amount in [0, 1, 2, 100, 1_000_001] {
        for weight in [0, 1, 2, 50, 100] {
            assert_eq!(
                proportional_amount(amount, weight, 100).unwrap(),
                amount * weight / 100
            );
        }
    }
    assert!(proportional_amount(1, 2, 1).is_err());
    assert!(proportional_amount(1, 1, 0).is_err());
}

#[test]
fn economics_max_coinbase_preserves_all_configured_reward_shares() {
    let mut config = optional_ai_engine_config();
    let aipow = config.aipow.as_mut().unwrap();
    aipow.reward_ratio.block_producer_ratio = 40;
    aipow.reward_ratio.active_miners_ratio = 50;
    aipow.reward_ratio.governance_ratio = 10;
    let mut engine = AipowEngine::new(config).unwrap();
    for seed in 1..=3 {
        engine
            .miners_mut()
            .register_miner(miner(seed, DEFAULT_MINER_DEPOSIT_MAX, 10_000))
            .unwrap();
    }
    let packer = engine.miners().get_miner(&address(1)).unwrap();
    let outputs = engine
        .build_coinbase_outputs(ChainId::new(1).unwrap(), u128::MAX, packer)
        .unwrap();
    assert_eq!(outputs[0].amount, (u128::MAX / 5) * 2);
    let active_pool = u128::MAX / 2;
    assert_eq!(outputs[1].amount, active_pool / 3);
    assert_eq!(outputs[2].amount, active_pool / 3);
    assert_eq!(outputs[3].amount, active_pool - (active_pool / 3) * 2);
    assert_eq!(
        outputs[4].amount,
        u128::MAX - outputs[0].amount - active_pool
    );
    assert_eq!(
        outputs
            .iter()
            .try_fold(0u128, |total, output| total.checked_add(output.amount)),
        Some(u128::MAX)
    );
}

#[test]
fn economics_max_supported_slash_drains_full_deposit_and_rollback_restores_it() {
    let mut config = optional_ai_engine_config();
    config.aipow.as_mut().unwrap().min_viable_miners = 1;
    config.aipow.as_mut().unwrap().safe_halt_miners = 1;
    let mut engine = AipowEngine::new(config).unwrap();
    let deposit = DEFAULT_MINER_DEPOSIT_MAX;
    engine
        .miners_mut()
        .register_miner(miner(1, deposit, 10_000))
        .unwrap();
    let mut invalid = engine.clone();
    assert!(invalid
        .miners_mut()
        .slash_deposit(&address(1), 101)
        .is_err());
    assert_eq!(
        invalid.miners().get_miner(&address(1)).unwrap().deposit,
        deposit
    );
    engine
        .queue_slash_event(PendingSlashEvent {
            miner_address: address(1),
            height: 12,
            reason_code: 7,
            slash_ratio_percent: 100,
            evidence_hash: NulsHash::digest(b"economic-max-slash"),
        })
        .unwrap();
    let round = engine.round_for(12, 12).unwrap();
    let tx = engine
        .build_system_transactions(1, 12, &round)
        .unwrap()
        .remove(0);
    let data = SlashMinerData::decode_tx_data(&tx.tx_data).unwrap();
    assert_eq!(data.slashed_amount, deposit);
    assert_eq!(
        data.burned_amount.checked_add(data.governance_amount),
        Some(deposit)
    );
    let mut tampered = data.clone();
    tampered.slashed_amount = deposit / 100;
    assert!(engine.validate_slash_amounts(&tampered).is_err());
    engine.apply_slash_miner(&tx).unwrap();
    assert_eq!(engine.miners().get_miner(&address(1)).unwrap().deposit, 0);
    assert_eq!(
        engine.miners().get_miner(&address(1)).unwrap().status,
        MinerStatus::Stopped
    );
    engine.rollback_slash_miner(&tx).unwrap();
    assert_eq!(
        engine.miners().get_miner(&address(1)).unwrap().deposit,
        deposit
    );
    assert_eq!(
        engine.miners().get_miner(&address(1)).unwrap().status,
        MinerStatus::Active
    );
    assert_eq!(engine.pending_slash_count(), 1);
}

#[test]
fn economics_aipow_rejects_duplicate_mint_and_unqueued_slash_but_accepts_own_reward() {
    let mut config = optional_ai_engine_config();
    config.initial_member_count = 1;
    let aipow = config.aipow.as_mut().unwrap();
    aipow.min_viable_miners = 1;
    aipow.safe_halt_miners = 1;
    aipow.genesis_miners = vec![genesis_miner(1, aipow.miner_deposit_min, 10_000)];
    let engine = AipowEngine::new(config).unwrap();
    let round = engine.round_for(1, 1).unwrap();
    let coinbase = engine.build_coinbase(1, 1, &round, 0).unwrap().unwrap();
    let valid = test_block(1, vec![coinbase.clone()]);
    engine.clone().receive_block(1, &valid).unwrap();
    assert!(engine
        .clone()
        .receive_block(1, &test_block(1, vec![]))
        .is_err());
    assert!(engine
        .clone()
        .receive_block(1, &test_block(1, vec![coinbase.clone(), coinbase.clone()]))
        .is_err());
    let mut inflated = coinbase.clone();
    inflated.coin_data.to[0].amount += 1;
    assert!(engine
        .clone()
        .receive_block(1, &test_block(1, vec![inflated]))
        .is_err());
    assert!(engine.build_coinbase(1, 1, &round, u128::MAX).is_err());
    let mut authorized = engine.clone();
    authorized
        .queue_slash_event(PendingSlashEvent {
            miner_address: address(1),
            height: 1,
            reason_code: 7,
            slash_ratio_percent: 20,
            evidence_hash: NulsHash::digest(b"economic-queued-slash"),
        })
        .unwrap();
    let slash = authorized
        .build_system_transactions(1, 1, &round)
        .unwrap()
        .remove(0);
    let slash_block = test_block(1, vec![slash, coinbase]);
    assert!(engine.clone().receive_block(1, &slash_block).is_err());
    authorized.receive_block(1, &slash_block).unwrap();
}
