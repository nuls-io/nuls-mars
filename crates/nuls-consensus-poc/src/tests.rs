use super::*;
use nuls_consensus::{
    InflationConfig, PocConsensusConfig, PocGenesisAgent, PocGenesisAllocation, PocGenesisConfig,
};
use nuls_crypto::{KeyPair, PqHighEngine};

fn fixture(count: usize) -> (PocConsensusEngine, Vec<KeyPair>) {
    let keys = (0..16)
        .map(|index| KeyPair::from_pq_high_seed([index + 21; 32]))
        .collect::<Vec<_>>();
    let chain = ChainId::new(1).unwrap();
    let mut config = ConsensusConfig::for_type(ConsensusType::Poc);
    config.packing_interval_secs = 1;
    config.initial_member_count = 0;
    config.inflation = InflationConfig {
        inflation_amount: 10_000,
        deflation_ratio_ppm: 996_000,
        deflation_time_interval_secs: 1000,
    };
    config.poc = Some(PocConsensusConfig {
        agent_deposit_min: 10,
        agent_deposit_max: 100,
        delegation_min: 1,
        delegation_max: 100,
        activation_delegation_min: 0,
        max_agents: 8,
        max_delegations: 64,
        max_round_members: 8,
        stop_agent_lock_blocks: 16,
        reduce_deposit_lock_blocks: 16,
        cancel_delegation_lock_blocks: 2,
        evidence_window_blocks: 8,
        genesis: PocGenesisConfig {
            start_time: 1000,
            max_height: 86400,
            require_stake: true,
            validators: keys[..count].iter().map(|key| key.address(chain)).collect(),
            allocations: keys
                .iter()
                .map(|key| PocGenesisAllocation {
                    address: key.address(chain),
                    amount: 1000,
                })
                .collect(),
            agents: keys[..count]
                .iter()
                .enumerate()
                .map(|(index, key)| PocGenesisAgent {
                    agent_hash: NulsHash::digest([index as u8, 88]),
                    owner: key.address(chain),
                    packing_address: key.address(chain),
                    reward_address: key.address(chain),
                    deposit: 10,
                    commission_bps: 1000,
                })
                .collect(),
        },
        ..PocConsensusConfig::default()
    });
    let context = BlockSigningContext::new(chain, config.poc_genesis_commitment(1).unwrap());
    let mut engine = PocConsensusEngine::new(config).unwrap();
    engine.bind_signing_context(context).unwrap();
    engine.start(&ModuleContext::default()).unwrap();
    (engine, keys)
}
fn user(key: &KeyPair, data: PocTxDataV1, nonce: u64) -> Transaction {
    let chain = ChainId::new(1).unwrap();
    let mut tx = Transaction::poc_user(chain, key.address(chain), data, nonce, 1000).unwrap();
    tx.sign(&PqHighEngine, key).unwrap();
    tx
}
fn build(
    engine: &PocConsensusEngine,
    keys: &[KeyPair],
    extra: Vec<Transaction>,
    at: Option<u64>,
) -> Block {
    let height = engine.state.last_height + 1;
    let parent = engine.state.last_hash;
    let mut time = at.unwrap_or(
        engine
            .state
            .last_time
            .saturating_add(1)
            .max(engine.config.poc_config().genesis.start_time),
    );
    let mut attempts = 0;
    let packing = loop {
        match engine.expected_block_proposer_for_parent(1, height, time, parent) {
            Ok(address) => break address,
            Err(error) => {
                if at.is_some() {
                    panic!("explicit candidate time invalid: {error}");
                }
                time += 1;
                attempts += 1;
                assert!(attempts < 10_000, "no future PoC slot");
            }
        }
    };
    let extension = engine
        .build_block_extension_for_parent(height, time, parent)
        .unwrap()
        .to_block_extension();
    let mut transactions = engine
        .build_system_transactions_for_parent(1, height, time, parent)
        .unwrap();
    let fees = extra.iter().map(|tx| tx.fee().unwrap()).sum();
    if let Some(coinbase) = engine
        .build_coinbase_for_parent(1, height, time, fees, parent)
        .unwrap()
    {
        transactions.push(coinbase);
    }
    transactions.extend(extra);
    let mut block = Block::new(
        parent,
        height,
        time,
        transactions,
        NulsHash::default(),
        extension,
    );
    let signer = keys
        .iter()
        .find(|key| key.address(ChainId::new(1).unwrap()) == packing)
        .unwrap();
    block
        .header
        .sign_proposer(&engine.context.unwrap(), &PqHighEngine, signer)
        .unwrap();
    block
}
fn accept(engine: &mut PocConsensusEngine, keys: &[KeyPair], extra: Vec<Transaction>) -> Block {
    let block = build(engine, keys, extra, None);
    engine.receive_block(1, &block).unwrap();
    block
}
fn conflict(
    engine: &PocConsensusEngine,
    keys: &[KeyPair],
    block: &Block,
    tag: u8,
) -> PocForkEvidence {
    let mut second = block.header.clone();
    second.state_root = NulsHash::digest([tag, 44]);
    second.signature = None;
    let packing = engine.state.contexts[&block.header.height].packing;
    let key = keys
        .iter()
        .find(|key| key.address(ChainId::new(1).unwrap()) == packing)
        .unwrap();
    second
        .sign_proposer(&engine.context.unwrap(), &PqHighEngine, key)
        .unwrap();
    PocForkEvidence {
        first: block.header.clone(),
        second,
    }
}

#[test]
fn genesis_and_hashmap_insertion_order_do_not_change_round_or_rewards() {
    let (first, keys) = fixture(3);
    let mut cfg = first.config.clone();
    let policy = cfg.poc.as_mut().unwrap();
    policy.genesis.validators.reverse();
    policy.genesis.allocations.reverse();
    policy.genesis.agents.reverse();
    assert_eq!(
        first.config.poc_genesis_commitment(1).unwrap(),
        cfg.poc_genesis_commitment(1).unwrap()
    );
    let mut second = PocConsensusEngine::new(cfg).unwrap();
    second.bind_signing_context(first.context.unwrap()).unwrap();
    second.start(&ModuleContext::default()).unwrap();
    assert_eq!(
        build(&first, &keys, vec![], None).header.hash(),
        build(&second, &keys, vec![], None).header.hash()
    );
    let hash = first.agents()[0].agent_hash;
    let a = user(
        &keys[10],
        PocTxDataV1::Delegate {
            agent_hash: hash,
            amount: 3,
        },
        0,
    );
    let b = user(
        &keys[11],
        PocTxDataV1::Delegate {
            agent_hash: hash,
            amount: 7,
        },
        0,
    );
    let mut first = first;
    first.apply_user(&mut second.state, &a, 1).unwrap();
    first.apply_user(&mut second.state, &b, 1).unwrap();
    second.apply_user(&mut first.state, &b, 1).unwrap();
    second.apply_user(&mut first.state, &a, 1).unwrap();
    let ba = build(&first, &keys, vec![], None);
    let bb = build(&second, &keys, vec![], None);
    assert_eq!(ba.header.extension.seed, bb.header.extension.seed);
    assert_eq!(
        ba.transactions
            .iter()
            .map(Transaction::to_bytes)
            .collect::<Vec<_>>(),
        bb.transactions
            .iter()
            .map(Transaction::to_bytes)
            .collect::<Vec<_>>()
    );
}

#[test]
fn exact_reward_remainders_and_initial_credit_match_the_committed_policy() {
    let (mut engine, keys) = fixture(3);
    assert!(engine
        .agents()
        .iter()
        .all(|agent| agent.credit_ppm == 500_000));
    let p = engine.project(1, 1000, NulsHash::default()).unwrap();
    assert_eq!(
        p.round
            .rewards
            .iter()
            .flatten()
            .map(|coin| coin.amount)
            .sum::<u128>(),
        30
    );
    let allocations =
        schedule::split_exact(11, &[(vec![2], 1), (vec![0], 1), (vec![1], 1)]).unwrap();
    assert_eq!(allocations, vec![3, 4, 4]);
    for _ in 0..4 {
        accept(&mut engine, &keys, vec![]);
    }
    assert!(engine
        .agents()
        .iter()
        .all(|agent| agent.credit_ppm == 1_000_000));
}

#[test]
fn all_user_stake_transitions_are_owner_checked_and_undo_exact() {
    let (mut engine, keys) = fixture(2);
    let chain = ChainId::new(1).unwrap();
    let register = user(
        &keys[10],
        PocTxDataV1::RegisterAgent {
            packing_address: keys[10].address(chain),
            reward_address: keys[10].address(chain),
            deposit: 20,
            commission_bps: 1100,
        },
        0,
    );
    let hash = register.hash();
    let old_round = engine.round_snapshot().unwrap();
    accept(&mut engine, &keys, vec![register]);
    assert_eq!(
        engine.round_snapshot().unwrap().members.len(),
        old_round.members.len()
    );
    let delegation = user(
        &keys[11],
        PocTxDataV1::Delegate {
            agent_hash: hash,
            amount: 5,
        },
        0,
    );
    let delegation_hash = delegation.hash();
    accept(&mut engine, &keys, vec![delegation]);
    assert_eq!(engine.state.agents[&hash].view.total_delegation, 5);
    accept(
        &mut engine,
        &keys,
        vec![user(
            &keys[11],
            PocTxDataV1::CancelDelegate { delegation_hash },
            1,
        )],
    );
    assert_eq!(engine.state.agents[&hash].view.total_delegation, 0);
    let previous = engine.agents();
    let previous_delegations = engine.delegations();
    let reduction = accept(
        &mut engine,
        &keys,
        vec![user(
            &keys[10],
            PocTxDataV1::ReduceDeposit {
                agent_hash: hash,
                amount: 5,
            },
            1,
        )],
    );
    assert_eq!(engine.state.agents[&hash].view.deposit, 15);
    assert_eq!(engine.state.agents[&hash].pending_bond[0].0, 5);
    engine.rollback_block(1, &reduction).unwrap();
    assert_eq!(engine.agents(), previous);
    assert_eq!(engine.delegations(), previous_delegations);
    engine.receive_block(1, &reduction).unwrap();
    accept(
        &mut engine,
        &keys,
        vec![user(
            &keys[10],
            PocTxDataV1::AppendDeposit {
                agent_hash: hash,
                amount: 2,
            },
            2,
        )],
    );
    assert_eq!(engine.state.agents[&hash].view.deposit, 17);
    accept(
        &mut engine,
        &keys,
        vec![user(
            &keys[10],
            PocTxDataV1::StopAgent { agent_hash: hash },
            3,
        )],
    );
    assert!(engine.state.agents[&hash].view.stop_height.is_some());
    assert_eq!(
        engine.state.agents[&hash]
            .pending_bond
            .iter()
            .map(|(value, _)| *value)
            .sum::<u128>(),
        22
    );
    let bad = user(
        &keys[11],
        PocTxDataV1::AppendDeposit {
            agent_hash: hash,
            amount: 1,
        },
        2,
    );
    let candidate = build(&engine, &keys, vec![bad], None);
    let before = engine.agents();
    assert!(engine.receive_block(1, &candidate).is_err());
    assert_eq!(engine.agents(), before);
}

#[test]
fn repeated_slot_wrong_parent_wrong_signer_and_inflated_coinbase_do_not_mutate() {
    let (mut engine, keys) = fixture(1);
    let good = build(&engine, &keys, vec![], None);
    let mut wrong = good.clone();
    wrong.header.signature = None;
    wrong
        .header
        .sign_proposer(&engine.context.unwrap(), &PqHighEngine, &keys[12])
        .unwrap();
    assert!(engine.receive_block(1, &wrong).is_err());
    assert_eq!(engine.state.last_height, 0);
    let mut txs = good.transactions.clone();
    txs[0].coin_data.to[0].amount += 1;
    let mut inflated = Block::new(
        good.header.parent_hash,
        good.header.height,
        good.header.time,
        txs,
        good.header.state_root,
        good.header.extension.clone(),
    );
    inflated
        .header
        .sign_proposer(&engine.context.unwrap(), &PqHighEngine, &keys[0])
        .unwrap();
    assert!(engine.receive_block(1, &inflated).is_err());
    engine.receive_block(1, &good).unwrap();
    let mut replay = good.clone();
    replay.header.height = 2;
    replay.header.parent_hash = good.hash();
    replay.header.time += 1;
    replay.header.signature = None;
    replay
        .header
        .sign_proposer(&engine.context.unwrap(), &PqHighEngine, &keys[0])
        .unwrap();
    assert!(engine.receive_block(1, &replay).is_err());
    assert_eq!(engine.state.last_hash, good.hash());
    let mut next = build(&engine, &keys, vec![], None);
    next.header.parent_hash = NulsHash::digest(b"wrong-parent");
    assert!(engine.receive_block(1, &next).is_err());
}

#[test]
fn unsigned_preview_is_full_but_does_not_change_live_registry() {
    let (engine, keys) = fixture(2);
    let signed = build(&engine, &keys, vec![], None);
    let mut unsigned = signed.clone();
    unsigned.header.signature = None;
    let packing = engine
        .expected_block_proposer_for_parent(1, 1, unsigned.header.time, unsigned.header.parent_hash)
        .unwrap();
    let preview = engine
        .preview_unsigned_block(1, &unsigned, packing)
        .unwrap();
    assert_eq!(preview.state.last_height, 1);
    assert_eq!(engine.state.last_height, 0);
    assert!(engine.clone().receive_block(1, &unsigned).is_err());
}

#[test]
fn large_empty_gaps_do_not_create_unobserved_penalties_or_history() {
    let (mut engine, keys) = fixture(3);
    accept(&mut engine, &keys, vec![]);
    let time = 1000 + 3_000_000;
    let next = build(&engine, &keys, vec![], Some(time));
    let cards = next
        .transactions
        .iter()
        .filter(|tx| tx.tx_type == TxType::YellowCard)
        .count();
    assert_eq!(cards, 2);
    engine.receive_block(1, &next).unwrap();
    assert_eq!(engine.state.history.len(), 1);
    assert_eq!(
        engine
            .agents()
            .iter()
            .map(|agent| agent.yellow_count)
            .sum::<u32>(),
        2
    );
    assert!(engine
        .agents()
        .iter()
        .all(|agent| agent.status != PocAgentStatus::RedCarded));
}

#[test]
fn single_member_degraded_windows_never_duplicate_or_yellow_a_slot() {
    let (mut engine, keys) = fixture(1);
    let first = accept(&mut engine, &keys, vec![]);
    assert!(engine.round_snapshot().unwrap().degraded);
    assert!(engine
        .should_pack_for_parent(1, 2, first.header.time + 1, first.hash())
        .unwrap()
        .is_none());
    for _ in 0..5 {
        accept(&mut engine, &keys, vec![]);
    }
    assert_eq!(engine.agents()[0].yellow_count, 0);
}

#[test]
fn self_contained_fork_evidence_is_order_independent_and_three_rounds_slash() {
    let (mut producer, keys) = fixture(1);
    let mut receiver = producer.clone();
    let mut canonical = accept(&mut producer, &keys, vec![]);
    receiver.receive_block(1, &canonical).unwrap();
    for index in 0..3 {
        let proof = conflict(&producer, &keys, &canonical, index + 1);
        let flipped = PocForkEvidence {
            first: proof.second.clone(),
            second: proof.first.clone(),
        };
        assert_eq!(proof.id().unwrap(), flipped.id().unwrap());
        producer.queue_equivocation_evidence(proof).unwrap();
        let with_proof = build(&producer, &keys, vec![], None);
        producer.receive_block(1, &with_proof).unwrap();
        receiver.receive_block(1, &with_proof).unwrap();
        assert_eq!(producer.agents(), receiver.agents());
        if index < 2 {
            assert_eq!(producer.agents()[0].status, PocAgentStatus::Active);
        }
        canonical = with_proof;
    }
    assert_eq!(producer.agents()[0].status, PocAgentStatus::RedCarded);
    assert_eq!(producer.agents()[0].deposit, 0);
    assert!(producer
        .report_red_card(
            1,
            &producer.agents()[0].owner,
            producer.state.last_height,
            PenaltyReason::DoubleSign
        )
        .is_err());
}

#[test]
fn duplicate_and_expired_evidence_cannot_reapply_a_penalty() {
    let (mut engine, keys) = fixture(1);
    let first = accept(&mut engine, &keys, vec![]);
    let proof = conflict(&engine, &keys, &first, 9);
    engine.queue_equivocation_evidence(proof.clone()).unwrap();
    accept(&mut engine, &keys, vec![]);
    assert!(engine.queue_equivocation_evidence(proof.clone()).is_err());
    assert_eq!(
        engine.agents()[0].yellow_count,
        0,
        "fork carriers are not timeout yellow cards"
    );
    for _ in 0..10 {
        accept(&mut engine, &keys, vec![]);
    }
    assert!(engine.queue_equivocation_evidence(proof).is_err());
}

#[test]
fn inactive_stricter_future_profile_cannot_reject_current_registry_updates() {
    let (mut current, keys) = fixture(2);
    let mut future_config = current.config.clone();
    future_config.poc.as_mut().unwrap().max_delegations = 1;
    let mut future = PocConsensusEngine::new(future_config).unwrap();
    future
        .bind_signing_context_for_profile(current.context.unwrap(), &current.config)
        .unwrap();
    let register = user(
        &keys[10],
        PocTxDataV1::RegisterAgent {
            packing_address: keys[10].address(ChainId::new(1).unwrap()),
            reward_address: keys[10].address(ChainId::new(1).unwrap()),
            deposit: 10,
            commission_bps: 1000,
        },
        0,
    );
    let hash = current.agents()[0].agent_hash;
    let first = user(
        &keys[10],
        PocTxDataV1::Delegate {
            agent_hash: hash,
            amount: 1,
        },
        1,
    );
    let second = user(
        &keys[11],
        PocTxDataV1::Delegate {
            agent_hash: hash,
            amount: 1,
        },
        0,
    );
    accept(&mut current, &keys, vec![register, first, second]);
    assert_eq!(current.delegations().len(), 2);
    future.sync_chain_state_from(&current).unwrap();
    assert_eq!(current.agents(), future.agents());
    assert_eq!(current.delegations(), future.delegations());
    assert_eq!(current.state.last_hash, future.state.last_hash);
    assert_eq!(current.round_snapshot(), future.round_snapshot());
}

#[test]
fn exits_mature_without_turning_agent_capacity_into_a_lifetime_quota() {
    let (mut engine, keys) = fixture(2);
    let policy = engine.config.poc.as_mut().unwrap();
    policy.max_agents = 2;
    policy.max_round_members = 2;
    policy.evidence_window_blocks = 1;
    policy.stop_agent_lock_blocks = 3;
    policy.reduce_deposit_lock_blocks = 3;
    let context = BlockSigningContext::new(
        ChainId::new(1).unwrap(),
        engine.config.poc_genesis_commitment(1).unwrap(),
    );
    engine.context = None;
    engine.bind_signing_context(context).unwrap();
    let owner = keys[0].address(ChainId::new(1).unwrap());
    let mut hash = engine
        .agents()
        .into_iter()
        .find(|agent| agent.owner == owner)
        .unwrap()
        .agent_hash;
    for nonce in 0..3 {
        accept(
            &mut engine,
            &keys,
            vec![user(
                &keys[0],
                PocTxDataV1::StopAgent { agent_hash: hash },
                nonce * 2,
            )],
        );
        for _ in 0..5 {
            accept(&mut engine, &keys, vec![]);
        }
        let register = user(
            &keys[0],
            PocTxDataV1::RegisterAgent {
                packing_address: owner,
                reward_address: owner,
                deposit: 10,
                commission_bps: 1000,
            },
            nonce * 2 + 1,
        );
        hash = register.hash();
        accept(&mut engine, &keys, vec![register]);
        assert_eq!(
            engine
                .agents()
                .iter()
                .filter(|agent| agent.stop_height.is_none())
                .count(),
            2
        );
    }
    assert!(engine.state.bootstrap_revoked.len() <= 2);
}

#[test]
fn old_snapshot_and_pending_deadlines_survive_compatible_parameter_upgrade() {
    let (mut current, keys) = fixture(2);
    let hash = current.agents()[0].agent_hash;
    let owner = current.agents()[0].owner;
    let key = keys
        .iter()
        .find(|key| key.address(ChainId::new(1).unwrap()) == owner)
        .unwrap();
    accept(
        &mut current,
        &keys,
        vec![user(
            key,
            PocTxDataV1::AppendDeposit {
                agent_hash: hash,
                amount: 10,
            },
            0,
        )],
    );
    accept(
        &mut current,
        &keys,
        vec![user(
            key,
            PocTxDataV1::ReduceDeposit {
                agent_hash: hash,
                amount: 5,
            },
            1,
        )],
    );
    let pending = current.state.agents[&hash].pending_bond.clone();
    let snapshot = current.round_snapshot();
    let mut target_config = current.config.clone();
    target_config.packing_interval_secs = 2;
    target_config.inflation.inflation_amount += 100;
    let mut target = PocConsensusEngine::new(target_config).unwrap();
    target
        .bind_signing_context_for_profile(current.context.unwrap(), &current.config)
        .unwrap();
    target.sync_chain_state_from(&current).unwrap();
    assert_eq!(target.round_snapshot(), snapshot);
    assert_eq!(target.state.agents[&hash].pending_bond, pending);
    assert!(target
        .restore_confirmed_tip(100, NulsHash::digest(b"fake-tip"))
        .is_err());
}

#[test]
fn expired_pending_front_cannot_hide_a_valid_proof_or_exhaust_the_queue() {
    let (mut engine, keys) = fixture(1);
    let policy = engine.config.poc.as_mut().unwrap();
    policy.evidence_window_blocks = 128;
    policy.stop_agent_lock_blocks = 136;
    policy.reduce_deposit_lock_blocks = 136;
    let context = BlockSigningContext::new(
        ChainId::new(1).unwrap(),
        engine.config.poc_genesis_commitment(1).unwrap(),
    );
    engine.context = None;
    engine.bind_signing_context(context).unwrap();
    let mut old = Vec::new();
    for tag in 1..=32 {
        let block = accept(&mut engine, &keys, vec![]);
        old.push(conflict(&engine, &keys, &block, tag));
    }
    for proof in &old {
        engine.queue_equivocation_evidence(proof.clone()).unwrap();
    }
    assert_eq!(engine.pending_evidence.len(), 32);
    let gap = build(&engine, &keys, vec![], Some(engine.state.last_time + 1000));
    engine.receive_block(1, &gap).unwrap();
    assert!(
        engine.pending_evidence.is_empty(),
        "receive must reclaim expired, never-included evidence"
    );
    old.sort_by_key(|proof| proof.id().unwrap().as_bytes().to_vec());
    let cutoff = old[15].id().unwrap().as_bytes().to_vec();
    let valid = (100..=254)
        .map(|tag| conflict(&engine, &keys, &gap, tag))
        .find(|proof| proof.id().unwrap().as_bytes().to_vec() > cutoff)
        .unwrap();
    let valid_id = engine.queue_equivocation_evidence(valid).unwrap();
    // Exercise producer filtering independently of receive/queue cleanup,
    // using genuine previously authenticated headers that have now expired.
    for proof in old.into_iter().take(16) {
        engine.pending_evidence.insert(proof.id().unwrap(), proof);
    }
    let next = build(&engine, &keys, vec![], None);
    let ids = next
        .transactions
        .iter()
        .filter_map(|tx| PocTxDataV1::decode_from_transaction(tx).ok())
        .filter_map(|data| match data {
            PocTxDataV1::YellowCard { evidence, .. } if !evidence.is_empty() => {
                Some(PocForkEvidence::decode(&evidence).unwrap().id().unwrap())
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        ids,
        vec![valid_id],
        "the first 16 expired entries must not consume the valid-proof limit"
    );
    engine.receive_block(1, &next).unwrap();
    assert!(engine.pending_evidence.is_empty());
    assert_eq!(engine.agents()[0].yellow_count, 0);
}

#[test]
fn ordinary_agent_exits_do_not_accumulate_permanent_bootstrap_revocations() {
    let (mut engine, keys) = fixture(1);
    let owner = keys[10].address(ChainId::new(1).unwrap());
    for index in 0..4usize {
        let register = user(
            &keys[10],
            PocTxDataV1::RegisterAgent {
                packing_address: keys[10 + index].address(ChainId::new(1).unwrap()),
                reward_address: owner,
                deposit: 10,
                commission_bps: 1000,
            },
            (index * 2) as u64,
        );
        let hash = register.hash();
        accept(&mut engine, &keys, vec![register]);
        accept(
            &mut engine,
            &keys,
            vec![user(
                &keys[10],
                PocTxDataV1::StopAgent { agent_hash: hash },
                (index * 2 + 1) as u64,
            )],
        );
        assert!(
            engine.state.bootstrap_revoked.is_empty(),
            "ordinary packing identities have no bootstrap privilege to revoke"
        );
    }
}
