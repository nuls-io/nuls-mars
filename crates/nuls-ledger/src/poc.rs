//! Independently scoped PoC allocations and atomic reversible ledger effects.
use super::*;
use nuls_consensus::{ConsensusConfig, PocConsensusConfig};
use nuls_transaction::{
    PocTxDataV1, MAX_POC_PENDING_BOND_UNLOCKS, MAX_POC_UNRELEASED_DELEGATIONS_PER_AGENT,
};

pub type PocLedgerPolicy = PocConsensusConfig;
const AGENT: &[u8] = b"poc:agent:v1:";
const DELEGATION: &[u8] = b"poc:delegation:v1:";
const AGENT_DELEGATION: &[u8] = b"poc:agent-delegation:v1:";
const OWNER: &[u8] = b"poc:owner:v1:";
const PACKER: &[u8] = b"poc:packer:v1:";
const UNLOCK: &[u8] = b"poc:unlock:v1:";
const UNDO: &[u8] = b"poc:undo:v1:";
const MATURE_UNDO: &[u8] = b"poc:mature-undo:v1:";
const LAST_HEIGHT: &[u8] = b"poc:last-height:v1";
const GENESIS: &[u8] = b"poc:genesis:v1";
const BURNED: &[u8] = b"poc:burned:v1";
const MAX_UNDO_BYTES: usize = 128 * 1024 * 1024;

fn invalid(message: &str) -> LedgerError {
    LedgerError::Poc(message.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nuls_consensus::{ConsensusType, PocGenesisAllocation, PocSlashDestination};
    use nuls_core::ChainId;
    use nuls_crypto::{KeyPair, PqHighEngine};
    use nuls_storage::{DeterministicStateCommitment, MemoryEngine};
    use nuls_transaction::{CoinData, CoinFrom, CoinTo};

    type TestLedger = Ledger<MemoryEngine, DeterministicStateCommitment>;
    fn fixture() -> (TestLedger, ConsensusConfig, KeyPair, KeyPair, KeyPair) {
        let owner = KeyPair::from_pq_high_seed([1; 32]);
        let delegator = KeyPair::from_pq_high_seed([2; 32]);
        let other = KeyPair::from_pq_high_seed([3; 32]);
        let chain = ChainId::new(1).unwrap();
        let mut config = ConsensusConfig::for_type(ConsensusType::Poc);
        let mut policy = config.poc_config();
        policy.agent_deposit_min = 100;
        policy.agent_deposit_max = 1000;
        policy.delegation_min = 10;
        policy.delegation_max = 1000;
        policy.activation_delegation_min = 10;
        policy.stop_agent_lock_blocks = 2;
        policy.reduce_deposit_lock_blocks = 2;
        policy.cancel_delegation_lock_blocks = 2;
        policy.evidence_window_blocks = 1;
        policy.max_round_members = 1;
        policy.genesis.start_time = 1;
        policy.genesis.require_stake = false;
        policy.genesis.validators = vec![owner.address(chain)];
        policy.genesis.allocations = vec![
            PocGenesisAllocation {
                address: owner.address(chain),
                amount: 2000,
            },
            PocGenesisAllocation {
                address: delegator.address(chain),
                amount: 2000,
            },
            PocGenesisAllocation {
                address: other.address(chain),
                amount: 2000,
            },
        ];
        config.poc = Some(policy.clone());
        let ledger = Ledger::new_with_poc_policy(
            Arc::new(MemoryEngine::new()),
            Arc::new(Mutex::new(DeterministicStateCommitment::new())),
            policy,
        );
        ledger.initialize_poc_genesis(1, &config).unwrap();
        (ledger, config, owner, delegator, other)
    }
    fn user(key: &KeyPair, data: PocTxDataV1, nonce: u64, height: u64) -> Transaction {
        let chain = ChainId::new(1).unwrap();
        let mut tx = Transaction::poc(chain, key.address(chain), data, nonce, height).unwrap();
        tx.sign(&PqHighEngine, key).unwrap();
        tx
    }
    fn register(owner: &KeyPair, height: u64) -> Transaction {
        let address = owner.address(ChainId::new(1).unwrap());
        user(
            owner,
            PocTxDataV1::RegisterAgent {
                packing_address: address,
                reward_address: address,
                deposit: 200,
                commission_bps: 1000,
            },
            0,
            height,
        )
    }
    fn commit(ledger: &TestLedger, height: u64, transactions: &[Transaction]) -> NulsHash {
        ledger
            .commit_block_txs_at_height_with_registry(height, transactions, &CryptoRegistry::new())
            .unwrap()
    }
    fn rollback(ledger: &TestLedger, height: u64, transactions: &[Transaction]) -> NulsHash {
        ledger
            .rollback_block_txs_at_height_with_registry(
                height,
                transactions,
                &CryptoRegistry::new(),
            )
            .unwrap()
    }
    fn funds(ledger: &TestLedger, key: &KeyPair) -> (Amount, Amount, u64) {
        let account = ledger
            .load_account(&key.address(ChainId::new(1).unwrap()))
            .unwrap()
            .unwrap();
        (account.balance, account.locked_balance, account.nonce)
    }

    fn energy(key: &KeyPair, amount: Amount, nonce: u64, stake: bool) -> Transaction {
        let chain = ChainId::new(1).unwrap();
        let payload = if stake {
            AiServiceTxDataV1::StakeForEnergy {
                owner: key.address(chain),
                amount_na: amount,
            }
        } else {
            AiServiceTxDataV1::UnstakeEnergy {
                owner: key.address(chain),
                amount_na: amount,
            }
        };
        let mut transaction = Transaction::ai_service_v1(chain, payload, nonce, 2);
        transaction.sign(&PqHighEngine, key).unwrap();
        transaction
    }

    #[test]
    fn energy_unstake_cannot_release_poc_bond_and_own_energy_roundtrip_restores_root() {
        let (ledger, _, owner, _, _) = fixture();
        let address = owner.address(ChainId::new(1).unwrap());
        let reg = register(&owner, 1);
        let registered = commit(&ledger, 1, &[reg]);
        let steal = energy(&owner, 200, 1, false);
        assert!(ledger
            .commit_block_txs_at_height_with_registry(2, &[steal], &CryptoRegistry::new())
            .is_err());
        assert_eq!(ledger.state_root().unwrap(), registered);
        assert_eq!(funds(&ledger, &owner), (1800, 200, 1));
        let stake = energy(&owner, 50, 1, true);
        let staked = commit(&ledger, 2, &[stake.clone()]);
        assert_eq!(ledger.energy_stake_locked(&address).unwrap(), 50);
        assert_eq!(funds(&ledger, &owner), (1750, 250, 2));
        assert!(ledger
            .commit_block_txs_at_height_with_registry(
                3,
                &[energy(&owner, 51, 2, false)],
                &CryptoRegistry::new()
            )
            .is_err());
        assert_eq!(ledger.state_root().unwrap(), staked);
        let unstake = energy(&owner, 50, 2, false);
        commit(&ledger, 3, &[unstake.clone()]);
        assert_eq!(funds(&ledger, &owner), (1800, 200, 3));
        assert_eq!(ledger.energy_stake_locked(&address).unwrap(), 0);
        assert_eq!(rollback(&ledger, 3, &[unstake]), staked);
        assert_eq!(ledger.energy_stake_locked(&address).unwrap(), 50);
        assert_eq!(rollback(&ledger, 2, &[stake]), registered);
        assert_eq!(ledger.energy_stake_locked(&address).unwrap(), 0);
        assert_eq!(
            ledger
                .poc_agent(&register(&owner, 1).hash())
                .unwrap()
                .unwrap()
                .deposit,
            200
        );
    }

    #[test]
    fn missed_slot_and_fork_carrier_card_counters_match_kernel_semantics() {
        let (ledger, _, owner, _, _) = fixture();
        let reg = register(&owner, 1);
        commit(&ledger, 1, &[reg.clone()]);
        for (height, evidence) in [(2, vec![]), (3, vec![1])] {
            let card = Transaction::poc_system(
                ChainId::new(1).unwrap(),
                PocTxDataV1::YellowCard {
                    agent_hash: reg.hash(),
                    round_index: height,
                    slot_start: height,
                    reference_height: height - 1,
                    evidence,
                },
                height,
            )
            .unwrap();
            commit(&ledger, height, &[card]);
        }
        assert_eq!(
            ledger.poc_agent(&reg.hash()).unwrap().unwrap().yellow_cards,
            1
        );
    }

    #[test]
    fn genesis_commits_real_allocations_once_and_rejects_foreign_profiles_or_nonempty_ledgers() {
        let (ledger, config, owner, _, _) = fixture();
        let root = ledger.state_root().unwrap();
        assert_eq!(ledger.initialize_poc_genesis(1, &config).unwrap(), root);
        assert_eq!(funds(&ledger, &owner), (2000, 0, 0));
        let mut changed = config.clone();
        changed.poc.as_mut().unwrap().reduce_deposit_lock_blocks += 1;
        assert!(ledger.initialize_poc_genesis(1, &changed).is_err());
        assert_eq!(ledger.state_root().unwrap(), root);
        let other = Ledger::new_with_poc_policy(
            Arc::new(MemoryEngine::new()),
            Arc::new(Mutex::new(DeterministicStateCommitment::new())),
            config.poc_config(),
        );
        other
            .create_account(owner.address(ChainId::new(1).unwrap()))
            .unwrap();
        assert!(other.initialize_poc_genesis(1, &config).is_err());
    }

    #[test]
    fn scoped_stakes_mature_at_height_and_reverse_exactly_without_creating_supply() {
        let (ledger, _, owner, delegator, _) = fixture();
        let root0 = ledger.state_root().unwrap();
        let reg = register(&owner, 1);
        let agent = reg.hash();
        let root1 = commit(&ledger, 1, &[reg.clone()]);
        assert_eq!(funds(&ledger, &owner), (1800, 200, 1));
        let delegation = user(
            &delegator,
            PocTxDataV1::Delegate {
                agent_hash: agent,
                amount: 100,
            },
            0,
            2,
        );
        let root2 = commit(&ledger, 2, &[delegation.clone()]);
        assert_eq!(funds(&ledger, &delegator), (1900, 100, 1));
        let reduce = user(
            &owner,
            PocTxDataV1::ReduceDeposit {
                agent_hash: agent,
                amount: 50,
            },
            1,
            3,
        );
        let cancel = user(
            &delegator,
            PocTxDataV1::CancelDelegate {
                delegation_hash: delegation.hash(),
            },
            1,
            3,
        );
        let root3 = commit(&ledger, 3, &[reduce.clone(), cancel.clone()]);
        assert_eq!(funds(&ledger, &owner), (1800, 200, 2));
        assert_eq!(
            rollback(&ledger, 3, &[reduce.clone(), cancel.clone()]),
            root2
        );
        assert_eq!(commit(&ledger, 3, &[reduce.clone(), cancel.clone()]), root3);
        let root4 = commit(&ledger, 4, &[]);
        assert_eq!(funds(&ledger, &delegator), (1900, 100, 2));
        let root5 = ledger.begin_poc_block(5).unwrap();
        assert_eq!(funds(&ledger, &owner), (1850, 150, 2));
        assert_eq!(funds(&ledger, &delegator), (2000, 0, 2));
        assert_eq!(ledger.begin_poc_block(5).unwrap(), root5);
        assert_eq!(rollback(&ledger, 5, &[]), root4);
        assert_eq!(rollback(&ledger, 4, &[]), root3);
        assert_eq!(rollback(&ledger, 3, &[reduce, cancel]), root2);
        assert_eq!(rollback(&ledger, 2, &[delegation]), root1);
        assert_eq!(rollback(&ledger, 1, &[reg]), root0);
    }

    #[test]
    fn unrelated_owners_stale_nonces_duplicate_references_and_bad_limits_are_atomic() {
        let (ledger, _, owner, delegator, other) = fixture();
        let reg = register(&owner, 1);
        commit(&ledger, 1, &[reg.clone()]);
        let root = ledger.state_root().unwrap();
        for tx in [
            user(
                &other,
                PocTxDataV1::AppendDeposit {
                    agent_hash: reg.hash(),
                    amount: 10,
                },
                0,
                2,
            ),
            user(
                &owner,
                PocTxDataV1::ReduceDeposit {
                    agent_hash: reg.hash(),
                    amount: 101,
                },
                1,
                2,
            ),
            reg.clone(),
        ] {
            assert!(ledger
                .commit_block_txs_at_height_with_registry(2, &[tx], &CryptoRegistry::new())
                .is_err());
            assert_eq!(ledger.state_root().unwrap(), root);
        }
        let delegation = user(
            &delegator,
            PocTxDataV1::Delegate {
                agent_hash: reg.hash(),
                amount: 100,
            },
            0,
            2,
        );
        commit(&ledger, 2, &[delegation.clone()]);
        let root = ledger.state_root().unwrap();
        let cancel = user(
            &other,
            PocTxDataV1::CancelDelegate {
                delegation_hash: delegation.hash(),
            },
            0,
            3,
        );
        assert!(ledger
            .commit_block_txs_at_height_with_registry(3, &[cancel], &CryptoRegistry::new())
            .is_err());
        assert_eq!(ledger.state_root().unwrap(), root);
    }

    #[test]
    fn maturity_and_coinbase_release_mix_with_transfer_and_poc_then_restore_complete_state() {
        let (ledger, _, owner, _, other) = fixture();
        let chain = ChainId::new(1).unwrap();
        let reg = register(&owner, 1);
        let reward = Transaction::coinbase_with_outputs_and_unlock_height(
            chain,
            vec![CoinTo {
                address: owner.address(chain),
                amount: 77,
            }],
            1,
            4,
            1,
        );
        commit(&ledger, 1, &[reward, reg.clone()]);
        let reduce = user(
            &owner,
            PocTxDataV1::ReduceDeposit {
                agent_hash: reg.hash(),
                amount: 50,
            },
            1,
            2,
        );
        commit(&ledger, 2, &[reduce]);
        commit(&ledger, 3, &[]);
        let before = ledger.load_account(&owner.address(chain)).unwrap().unwrap();
        let root = ledger.state_root().unwrap();
        let mut transfer =
            Transaction::transfer(chain, owner.address(chain), other.address(chain), 30, 2, 4);
        transfer.sign(&PqHighEngine, &owner).unwrap();
        let append = user(
            &owner,
            PocTxDataV1::AppendDeposit {
                agent_hash: reg.hash(),
                amount: 25,
            },
            3,
            4,
        );
        let mut back =
            Transaction::transfer(chain, other.address(chain), owner.address(chain), 5, 0, 4);
        back.sign(&PqHighEngine, &other).unwrap();
        let transactions = vec![transfer, append, back];
        commit(&ledger, 4, &transactions);
        assert_eq!(funds(&ledger, &owner), (1877, 175, 4));
        assert_eq!(rollback(&ledger, 4, &transactions), root);
        assert_eq!(
            ledger.load_account(&owner.address(chain)).unwrap().unwrap(),
            before
        );
    }

    #[test]
    fn red_card_burns_pending_bond_only_and_never_delays_existing_delegate_refunds() {
        let (ledger, _, owner, delegator, _) = fixture();
        let chain = ChainId::new(1).unwrap();
        let reg = register(&owner, 1);
        commit(&ledger, 1, &[reg.clone()]);
        let delegation = user(
            &delegator,
            PocTxDataV1::Delegate {
                agent_hash: reg.hash(),
                amount: 100,
            },
            0,
            2,
        );
        commit(&ledger, 2, &[delegation.clone()]);
        let mut foreign = Transaction {
            chain_id: chain,
            tx_type: TxType::RegisterAiMiner,
            nonce: 1,
            timestamp: 3,
            remark: Vec::new(),
            tx_data: vec![1],
            coin_data: CoinData {
                from: vec![CoinFrom {
                    address: owner.address(chain),
                    amount: 33,
                }],
                to: vec![CoinTo {
                    address: owner.address(chain),
                    amount: 33,
                }],
            },
            access_list: None,
            sponsor_data: None,
            signatures: Vec::new(),
        };
        foreign.sign(&PqHighEngine, &owner).unwrap();
        let reduce = user(
            &owner,
            PocTxDataV1::ReduceDeposit {
                agent_hash: reg.hash(),
                amount: 50,
            },
            2,
            3,
        );
        let cancel = user(
            &delegator,
            PocTxDataV1::CancelDelegate {
                delegation_hash: delegation.hash(),
            },
            1,
            3,
        );
        commit(&ledger, 3, &[foreign, reduce, cancel]);
        let root = ledger.state_root().unwrap();
        let make_red = |deposit| {
            Transaction::poc_system(
                chain,
                PocTxDataV1::RedCard {
                    agent_hash: reg.hash(),
                    reason: 1,
                    reference_height: 3,
                    deposit,
                    delegation_unlock_height: 6,
                    destination: None,
                    evidence: Vec::new(),
                },
                4,
            )
            .unwrap()
        };
        assert!(ledger
            .commit_block_txs_at_height_with_registry(4, &[make_red(150)], &CryptoRegistry::new())
            .is_err());
        assert_eq!(ledger.state_root().unwrap(), root);
        let red = make_red(200);
        commit(&ledger, 4, &[red.clone()]);
        assert_eq!(funds(&ledger, &owner), (1767, 33, 3));
        assert_eq!(ledger.poc_burned_total().unwrap(), 200);
        assert_eq!(
            ledger
                .poc_delegation(&delegation.hash())
                .unwrap()
                .unwrap()
                .unlock_height,
            Some(5)
        );
        let root4 = ledger.state_root().unwrap();
        commit(&ledger, 5, &[]);
        assert_eq!(funds(&ledger, &delegator), (2000, 0, 2));
        assert_eq!(rollback(&ledger, 5, &[]), root4);
        assert_eq!(rollback(&ledger, 4, &[red]), root);
    }

    #[test]
    fn red_card_governance_destination_is_policy_bound_and_reversible() {
        let (ledger, mut config, owner, _, other) = fixture();
        let destination = other.address(ChainId::new(1).unwrap());
        let mut policy = config.poc_config();
        policy.red_card_destination = PocSlashDestination::Governance(destination);
        config.poc = Some(policy.clone());
        let ledger = ledger.with_poc_policy(policy);
        let reg = register(&owner, 1);
        commit(&ledger, 1, &[reg.clone()]);
        let root = ledger.state_root().unwrap();
        let red = Transaction::poc_system(
            ChainId::new(1).unwrap(),
            PocTxDataV1::RedCard {
                agent_hash: reg.hash(),
                reason: 1,
                reference_height: 1,
                deposit: 200,
                delegation_unlock_height: 4,
                destination: Some(destination),
                evidence: Vec::new(),
            },
            2,
        )
        .unwrap();
        commit(&ledger, 2, &[red.clone()]);
        assert_eq!(funds(&ledger, &other), (2200, 0, 0));
        assert_eq!(ledger.poc_burned_total().unwrap(), 0);
        assert_eq!(rollback(&ledger, 2, &[red]), root);
    }

    #[test]
    fn stopped_owner_can_reregister_while_old_bond_remains_scoped_and_slashable() {
        let (ledger, _, owner, _, _) = fixture();
        let chain = ChainId::new(1).unwrap();
        let old = register(&owner, 1);
        commit(&ledger, 1, &[old.clone()]);
        let stop = user(
            &owner,
            PocTxDataV1::StopAgent {
                agent_hash: old.hash(),
            },
            1,
            2,
        );
        commit(&ledger, 2, &[stop]);
        let address = owner.address(chain);
        let new = user(
            &owner,
            PocTxDataV1::RegisterAgent {
                packing_address: address,
                reward_address: address,
                deposit: 200,
                commission_bps: 1000,
            },
            2,
            3,
        );
        commit(&ledger, 3, &[new.clone()]);
        assert_eq!(funds(&ledger, &owner), (1600, 400, 3));
        let red = Transaction::poc_system(
            chain,
            PocTxDataV1::RedCard {
                agent_hash: old.hash(),
                reason: 1,
                reference_height: 2,
                deposit: 200,
                delegation_unlock_height: 5,
                destination: None,
                evidence: Vec::new(),
            },
            3,
        )
        .unwrap();
        commit(&ledger, 3, &[red]);
        assert_eq!(funds(&ledger, &owner), (1600, 200, 3));
        assert_eq!(ledger.poc_agent(&new.hash()).unwrap().unwrap().deposit, 200);
        assert_eq!(
            ledger
                .engine
                .get(LEDGER_STATE_CF, &key(OWNER, address.as_bytes()))
                .unwrap()
                .unwrap(),
            new.hash().to_bytes()
        );
        let stop_new = user(
            &owner,
            PocTxDataV1::StopAgent {
                agent_hash: new.hash(),
            },
            3,
            4,
        );
        commit(&ledger, 4, &[stop_new]);
        commit(&ledger, 6, &[]);
        assert_eq!(funds(&ledger, &owner), (1800, 0, 4));
    }

    #[test]
    fn terminal_nonce_amount_and_unlock_height_overflows_leave_no_partial_transition() {
        let (ledger, _, owner, _, _) = fixture();
        let reg = register(&owner, 1);
        commit(&ledger, 1, &[reg.clone()]);
        let root = ledger.state_root().unwrap();
        for tx in [
            user(
                &owner,
                PocTxDataV1::AppendDeposit {
                    agent_hash: reg.hash(),
                    amount: u128::MAX,
                },
                1,
                2,
            ),
            user(
                &owner,
                PocTxDataV1::ReduceDeposit {
                    agent_hash: reg.hash(),
                    amount: 50,
                },
                1,
                u64::MAX,
            ),
        ] {
            assert!(ledger
                .commit_block_txs_at_height_with_registry(
                    tx.timestamp,
                    &[tx],
                    &CryptoRegistry::new()
                )
                .is_err());
            assert_eq!(ledger.state_root().unwrap(), root);
        }
        let address = owner.address(ChainId::new(1).unwrap());
        ledger
            .synchronize_evm_eoa_states(&[EvmEoaState {
                address,
                balance: 1800,
                nonce: u64::MAX,
            }])
            .unwrap();
        let root = ledger.state_root().unwrap();
        let tx = user(
            &owner,
            PocTxDataV1::StopAgent {
                agent_hash: reg.hash(),
            },
            u64::MAX,
            2,
        );
        assert!(ledger
            .commit_block_txs_at_height_with_registry(2, &[tx], &CryptoRegistry::new())
            .is_err());
        assert_eq!(ledger.state_root().unwrap(), root);
    }

    #[test]
    fn genesis_agent_bond_is_deducted_from_committed_owner_funding_not_minted_twice() {
        let (_, mut config, owner, _, _) = fixture();
        let chain = ChainId::new(1).unwrap();
        let address = owner.address(chain);
        let agent_hash = NulsHash::digest(b"genesis agent");
        config.poc.as_mut().unwrap().genesis.require_stake = true;
        config.poc.as_mut().unwrap().genesis.agents = vec![nuls_consensus::PocGenesisAgent {
            agent_hash,
            owner: address,
            packing_address: address,
            reward_address: address,
            deposit: 200,
            commission_bps: 1000,
        }];
        let ledger = Ledger::new_with_poc_policy(
            Arc::new(MemoryEngine::new()),
            Arc::new(Mutex::new(DeterministicStateCommitment::new())),
            config.poc_config(),
        );
        let root = ledger.initialize_poc_genesis(1, &config).unwrap();
        assert_eq!(funds(&ledger, &owner), (1800, 200, 0));
        assert_eq!(
            ledger
                .poc_agent(&agent_hash)
                .unwrap()
                .unwrap()
                .locked_bond()
                .unwrap(),
            200
        );
        assert_eq!(ledger.initialize_poc_genesis(1, &config).unwrap(), root);
        let mut insufficient = config.clone();
        insufficient
            .poc
            .as_mut()
            .unwrap()
            .genesis
            .allocations
            .iter_mut()
            .find(|allocation| allocation.address == address)
            .unwrap()
            .amount = 100;
        let empty = Ledger::new_with_poc_policy(
            Arc::new(MemoryEngine::new()),
            Arc::new(Mutex::new(DeterministicStateCommitment::new())),
            insufficient.poc_config(),
        );
        assert!(empty.initialize_poc_genesis(1, &insufficient).is_err());
        assert!(empty.engine.iterator(LEDGER_STATE_CF, b"").next().is_none());
    }

    #[test]
    fn bulk_execution_matches_node_begin_then_single_transactions_for_untouched_reward_owner() {
        let (bulk, _, owner, delegator, other) = fixture();
        let (single, _, _, _, _) = fixture();
        let chain = ChainId::new(1).unwrap();
        let reg = register(&owner, 1);
        let reward = Transaction::coinbase_with_outputs_and_unlock_height(
            chain,
            vec![CoinTo {
                address: owner.address(chain),
                amount: 77,
            }],
            1,
            4,
            1,
        );
        for ledger in [&bulk, &single] {
            commit(ledger, 1, &[reward.clone(), reg.clone()]);
            let reduce = user(
                &owner,
                PocTxDataV1::ReduceDeposit {
                    agent_hash: reg.hash(),
                    amount: 50,
                },
                1,
                2,
            );
            commit(ledger, 2, &[reduce]);
            commit(ledger, 3, &[]);
        }
        let before = bulk.state_root().unwrap();
        assert_eq!(single.state_root().unwrap(), before);
        let unrelated_reward = Transaction::coinbase_with_outputs_and_unlock_height(
            chain,
            vec![CoinTo {
                address: other.address(chain),
                amount: 10,
            }],
            4,
            10,
            4,
        );
        let mut unrelated_transfer = Transaction::transfer(
            chain,
            other.address(chain),
            delegator.address(chain),
            1,
            0,
            4,
        );
        unrelated_transfer.sign(&PqHighEngine, &other).unwrap();
        let txs = vec![unrelated_reward, unrelated_transfer];
        let bulk_root = commit(&bulk, 4, &txs);
        single.begin_poc_block(4).unwrap();
        for tx in &txs {
            commit(&single, 4, std::slice::from_ref(tx));
        }
        assert_eq!(single.state_root().unwrap(), bulk_root);
        assert_eq!(
            bulk.load_account(&owner.address(chain)).unwrap(),
            single.load_account(&owner.address(chain)).unwrap()
        );
        assert_eq!(rollback(&bulk, 4, &txs), before);
        assert_eq!(rollback(&single, 4, &txs), before);
    }
}
fn key(prefix: &[u8], value: &[u8]) -> Vec<u8> {
    [prefix, value].concat()
}
fn height_key(prefix: &[u8], height: u64) -> Vec<u8> {
    key(prefix, &height.to_be_bytes())
}
fn count(r: &mut NulsReader<'_>, bound: usize) -> Result<usize> {
    let value = r.read_var_u64()?;
    if value > bound as u64 {
        return Err(invalid("PoC record length exceeds bound"));
    }
    Ok(value as usize)
}
fn finish(r: &NulsReader<'_>) -> Result<()> {
    if r.is_finished() {
        Ok(())
    } else {
        Err(invalid("trailing PoC state bytes"))
    }
}
fn add(a: Amount, b: Amount) -> Result<Amount> {
    a.checked_add(b).ok_or(LedgerError::AmountOverflow)
}
fn delay(height: u64, blocks: u64) -> Result<u64> {
    height
        .checked_add(blocks)
        .ok_or(LedgerError::AmountOverflow)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PocPendingBond {
    pub amount: Amount,
    pub unlock_height: u64,
    pub source_tx: NulsHash,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PocAgentAllocation {
    pub agent_hash: NulsHash,
    pub owner: Address,
    pub packing_address: Address,
    pub reward_address: Address,
    pub deposit: Amount,
    pub commission_bps: u16,
    pub stopped: bool,
    pub slashed: bool,
    pub pending_bond: Vec<PocPendingBond>,
    pub yellow_cards: u64,
}
impl PocAgentAllocation {
    pub fn locked_bond(&self) -> Result<Amount> {
        self.pending_bond
            .iter()
            .try_fold(self.deposit, |sum, pending| add(sum, pending.amount))
    }
    fn encode(&self) -> Vec<u8> {
        let mut out = vec![1];
        self.agent_hash.encode(&mut out);
        self.owner.encode(&mut out);
        self.packing_address.encode(&mut out);
        self.reward_address.encode(&mut out);
        self.deposit.encode(&mut out);
        self.commission_bps.encode(&mut out);
        (self.stopped as u8).encode(&mut out);
        (self.slashed as u8).encode(&mut out);
        self.yellow_cards.encode(&mut out);
        write_var_u64(&mut out, self.pending_bond.len() as u64);
        for p in &self.pending_bond {
            p.amount.encode(&mut out);
            p.unlock_height.encode(&mut out);
            p.source_tx.encode(&mut out);
        }
        out
    }
    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = NulsReader::new(bytes);
        if u8::decode(&mut r)? != 1 {
            return Err(invalid("unsupported PoC agent record"));
        }
        let mut result = Self {
            agent_hash: NulsHash::decode(&mut r)?,
            owner: Address::decode(&mut r)?,
            packing_address: Address::decode(&mut r)?,
            reward_address: Address::decode(&mut r)?,
            deposit: Amount::decode(&mut r)?,
            commission_bps: u16::decode(&mut r)?,
            stopped: bool_byte(&mut r)?,
            slashed: bool_byte(&mut r)?,
            yellow_cards: u64::decode(&mut r)?,
            pending_bond: Vec::new(),
        };
        for _ in 0..count(&mut r, MAX_POC_PENDING_BOND_UNLOCKS)? {
            result.pending_bond.push(PocPendingBond {
                amount: Amount::decode(&mut r)?,
                unlock_height: u64::decode(&mut r)?,
                source_tx: NulsHash::decode(&mut r)?,
            });
        }
        finish(&r)?;
        Ok(result)
    }
}
fn bool_byte(r: &mut NulsReader<'_>) -> Result<bool> {
    match u8::decode(r)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(invalid("noncanonical PoC boolean")),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PocDelegationAllocation {
    pub delegation_hash: NulsHash,
    pub agent_hash: NulsHash,
    pub owner: Address,
    pub amount: Amount,
    pub unlock_height: Option<u64>,
    pub released: bool,
}
impl PocDelegationAllocation {
    fn encode(&self) -> Vec<u8> {
        let mut out = vec![1];
        self.delegation_hash.encode(&mut out);
        self.agent_hash.encode(&mut out);
        self.owner.encode(&mut out);
        self.amount.encode(&mut out);
        if let Some(h) = self.unlock_height {
            out.push(1);
            h.encode(&mut out);
        } else {
            out.push(0);
        }
        out.push(self.released as u8);
        out
    }
    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = NulsReader::new(bytes);
        if u8::decode(&mut r)? != 1 {
            return Err(invalid("unsupported PoC delegation record"));
        }
        let value = Self {
            delegation_hash: NulsHash::decode(&mut r)?,
            agent_hash: NulsHash::decode(&mut r)?,
            owner: Address::decode(&mut r)?,
            amount: Amount::decode(&mut r)?,
            unlock_height: if bool_byte(&mut r)? {
                Some(u64::decode(&mut r)?)
            } else {
                None
            },
            released: bool_byte(&mut r)?,
        };
        finish(&r)?;
        Ok(value)
    }
}

#[derive(Clone)]
struct AccountFunds {
    existed: bool,
    balance: Amount,
    locked: Amount,
    nonce: u64,
}
impl AccountFunds {
    fn of(value: Option<&AccountState>) -> Self {
        match value {
            Some(v) => Self {
                existed: true,
                balance: v.balance,
                locked: v.locked_balance,
                nonce: v.nonce,
            },
            None => Self {
                existed: false,
                balance: 0,
                locked: 0,
                nonce: 0,
            },
        }
    }
    fn encode(&self, out: &mut Vec<u8>) {
        out.push(self.existed as u8);
        self.balance.encode(out);
        self.locked.encode(out);
        self.nonce.encode(out);
    }
    fn decode(r: &mut NulsReader<'_>) -> Result<Self> {
        Ok(Self {
            existed: bool_byte(r)?,
            balance: Amount::decode(r)?,
            locked: Amount::decode(r)?,
            nonce: u64::decode(r)?,
        })
    }
}
struct PocUndo {
    height: u64,
    accounts: Vec<(Address, AccountFunds, AccountFunds)>,
    records: Vec<(Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>)>,
}
fn encode_optional(out: &mut Vec<u8>, value: &Option<Vec<u8>>) {
    if let Some(value) = value {
        out.push(1);
        write_var_bytes(out, value);
    } else {
        out.push(0);
    }
}
fn decode_optional(r: &mut NulsReader<'_>) -> Result<Option<Vec<u8>>> {
    if bool_byte(r)? {
        Ok(Some(r.read_var_bytes(MAX_UNDO_BYTES)?))
    } else {
        Ok(None)
    }
}
impl PocUndo {
    fn encode(&self) -> Result<Vec<u8>> {
        let mut out = vec![1];
        self.height.encode(&mut out);
        write_var_u64(&mut out, self.accounts.len() as u64);
        for (address, before, after) in &self.accounts {
            address.encode(&mut out);
            before.encode(&mut out);
            after.encode(&mut out);
        }
        write_var_u64(&mut out, self.records.len() as u64);
        for (key, before, after) in &self.records {
            write_var_bytes(&mut out, key);
            encode_optional(&mut out, before);
            encode_optional(&mut out, after);
        }
        if out.len() > MAX_UNDO_BYTES {
            return Err(invalid("PoC undo exceeds block mutation bound"));
        }
        Ok(out)
    }
    fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_UNDO_BYTES {
            return Err(invalid("oversized PoC undo"));
        }
        let mut r = NulsReader::new(bytes);
        if u8::decode(&mut r)? != 1 {
            return Err(invalid("unsupported PoC undo"));
        }
        let height = u64::decode(&mut r)?;
        let mut accounts = Vec::new();
        for _ in 0..count(&mut r, 262144)? {
            accounts.push((
                Address::decode(&mut r)?,
                AccountFunds::decode(&mut r)?,
                AccountFunds::decode(&mut r)?,
            ));
        }
        let mut records = Vec::new();
        for _ in 0..count(&mut r, 1048576)? {
            records.push((
                r.read_var_bytes(1024)?,
                decode_optional(&mut r)?,
                decode_optional(&mut r)?,
            ));
        }
        finish(&r)?;
        Ok(Self {
            height,
            accounts,
            records,
        })
    }
}

struct Mutation<'a, E: ?Sized, C> {
    ledger: &'a Ledger<E, C>,
    updates: &'a mut PrivacyStateUpdates,
    accounts: &'a mut BTreeMap<Vec<u8>, AccountState>,
    before_accounts: BTreeMap<[u8; ADDRESS_LENGTH], (Address, AccountFunds)>,
    before_records: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    height: u64,
    release_rewards: bool,
}
impl<'a, E: StorageEngine + ?Sized, C: StateCommitment> Mutation<'a, E, C> {
    fn new(
        ledger: &'a Ledger<E, C>,
        updates: &'a mut PrivacyStateUpdates,
        accounts: &'a mut BTreeMap<Vec<u8>, AccountState>,
        height: u64,
        release_rewards: bool,
    ) -> Self {
        Self {
            ledger,
            updates,
            accounts,
            before_accounts: BTreeMap::new(),
            before_records: BTreeMap::new(),
            height,
            release_rewards,
        }
    }
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        if self.updates.deletes.iter().any(|deleted| deleted == key) {
            return Ok(None);
        }
        if let Some(value) = self.updates.puts.get(key) {
            return Ok(Some(value.clone()));
        }
        self.ledger
            .engine
            .get(LEDGER_STATE_CF, key)
            .map_err(storage_error_to_ledger)
    }
    fn put(&mut self, key: Vec<u8>, value: Option<Vec<u8>>) -> Result<()> {
        if !self.before_records.contains_key(&key) {
            self.before_records.insert(key.clone(), self.get(&key)?);
        }
        if let Some(value) = value {
            self.updates.put(key, value);
        } else {
            self.updates.delete(key);
        }
        Ok(())
    }
    fn scan(&self, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let mut values = self
            .ledger
            .engine
            .iterator(LEDGER_STATE_CF, prefix)
            .collect::<BTreeMap<_, _>>();
        for key in &self.updates.deletes {
            values.remove(key);
        }
        for (key, value) in self.updates.puts.range(prefix.to_vec()..) {
            if !key.starts_with(prefix) {
                break;
            }
            values.insert(key.clone(), value.clone());
        }
        Ok(values.into_iter().collect())
    }
    fn account(&mut self, address: Address, allow_create: bool) -> Result<&mut AccountState> {
        let key = account_key(&address);
        if !self.accounts.contains_key(&key) {
            if let Some(account) = self.ledger.load_account(&address)? {
                self.accounts.insert(key.clone(), account);
            } else if allow_create {
                self.before_accounts
                    .entry(*address.as_bytes())
                    .or_insert_with(|| (address, AccountFunds::of(None)));
                self.accounts
                    .insert(key.clone(), AccountState::new(address));
            } else {
                return Err(LedgerError::AccountNotFound);
            }
        }
        if self.release_rewards {
            self.accounts
                .get_mut(&key)
                .expect("PoC account loaded")
                .release_matured_coinbase_rewards(self.height)?;
        }
        if !self.before_accounts.contains_key(address.as_bytes()) {
            self.before_accounts.insert(
                *address.as_bytes(),
                (address, AccountFunds::of(self.accounts.get(&key))),
            );
        }
        Ok(self.accounts.get_mut(&key).expect("PoC account loaded"))
    }
    fn lock(&mut self, owner: Address, amount: Amount) -> Result<()> {
        let account = self.account(owner, false)?;
        if account.balance < amount {
            return Err(LedgerError::InsufficientBalance {
                available: account.balance,
                required: amount,
            });
        }
        account.balance -= amount;
        account.locked_balance = add(account.locked_balance, amount)?;
        Ok(())
    }
    fn release(&mut self, owner: Address, amount: Amount) -> Result<()> {
        let account = self.account(owner, false)?;
        if account.locked_balance < amount {
            return Err(LedgerError::InsufficientLockedBalance {
                locked: account.locked_balance,
                required: amount,
            });
        }
        account.locked_balance -= amount;
        account.balance = add(account.balance, amount)?;
        Ok(())
    }
    fn agent(&self, hash: NulsHash) -> Result<PocAgentAllocation> {
        PocAgentAllocation::decode(
            &self
                .get(&key(AGENT, hash.as_bytes()))?
                .ok_or_else(|| invalid("unknown PoC agent allocation"))?,
        )
    }
    fn delegation(&self, hash: NulsHash) -> Result<PocDelegationAllocation> {
        PocDelegationAllocation::decode(
            &self
                .get(&key(DELEGATION, hash.as_bytes()))?
                .ok_or_else(|| invalid("unknown PoC delegation allocation"))?,
        )
    }
    fn save_agent(&mut self, value: &PocAgentAllocation) -> Result<()> {
        self.put(
            key(AGENT, value.agent_hash.as_bytes()),
            Some(value.encode()),
        )
    }
    fn save_delegation(&mut self, value: &PocDelegationAllocation) -> Result<()> {
        self.put(
            key(DELEGATION, value.delegation_hash.as_bytes()),
            Some(value.encode()),
        )
    }
    fn undo(self) -> Result<PocUndo> {
        let mut records = Vec::new();
        for (key, before) in &self.before_records {
            records.push((key.clone(), before.clone(), self.get(key)?));
        }
        let accounts = self
            .before_accounts
            .values()
            .map(|(address, before)| {
                (
                    *address,
                    before.clone(),
                    AccountFunds::of(self.accounts.get(&account_key(address))),
                )
            })
            .collect();
        Ok(PocUndo {
            height: self.height,
            accounts,
            records,
        })
    }
}

fn queue_key(height: u64, kind: u8, agent: NulsHash, allocation: NulsHash) -> Vec<u8> {
    let mut value = height_key(UNLOCK, height);
    value.push(kind);
    value.extend_from_slice(agent.as_bytes());
    value.extend_from_slice(allocation.as_bytes());
    value
}
fn agent_delegation_key(agent: NulsHash, delegation: NulsHash) -> Vec<u8> {
    let mut value = key(AGENT_DELEGATION, agent.as_bytes());
    value.extend_from_slice(delegation.as_bytes());
    value
}

impl<'a, E: StorageEngine + ?Sized, C: StateCommitment> Mutation<'a, E, C> {
    fn delegations(&self, agent: NulsHash) -> Result<Vec<PocDelegationAllocation>> {
        self.scan(&key(AGENT_DELEGATION, agent.as_bytes()))?
            .into_iter()
            .map(|(_, bytes)| {
                let mut r = NulsReader::new(&bytes);
                let hash = NulsHash::decode(&mut r)?;
                finish(&r)?;
                self.delegation(hash)
            })
            .collect()
    }
    fn schedule_bond(
        &mut self,
        agent: &mut PocAgentAllocation,
        amount: Amount,
        height: u64,
        source: NulsHash,
    ) -> Result<()> {
        if amount == 0 {
            return Ok(());
        }
        if height <= self.height {
            return self.release(agent.owner, amount);
        }
        if agent.pending_bond.len() >= MAX_POC_PENDING_BOND_UNLOCKS
            || self
                .scan(UNLOCK)?
                .iter()
                .filter(|(key, _)| key.get(UNLOCK.len() + 8) == Some(&0))
                .count()
                >= nuls_transaction::MAX_POC_TOTAL_PENDING_BOND_UNLOCKS
        {
            return Err(invalid("PoC pending bond limit reached"));
        }
        agent.pending_bond.push(PocPendingBond {
            amount,
            unlock_height: height,
            source_tx: source,
        });
        self.put(
            queue_key(height, 0, agent.agent_hash, source),
            Some(Vec::new()),
        )
    }
    fn schedule_delegation(
        &mut self,
        delegation: &mut PocDelegationAllocation,
        height: u64,
    ) -> Result<()> {
        if delegation.released {
            return Ok(());
        }
        let height = delegation
            .unlock_height
            .map_or(height, |old| old.min(height));
        if let Some(old) = delegation.unlock_height {
            self.put(
                queue_key(old, 1, delegation.agent_hash, delegation.delegation_hash),
                None,
            )?;
        }
        delegation.unlock_height = Some(height);
        if height <= self.height {
            self.release(delegation.owner, delegation.amount)?;
            delegation.released = true;
            self.put(
                agent_delegation_key(delegation.agent_hash, delegation.delegation_hash),
                None,
            )?;
        } else {
            self.put(
                queue_key(height, 1, delegation.agent_hash, delegation.delegation_hash),
                Some(Vec::new()),
            )?;
        }
        self.save_delegation(delegation)
    }
    fn remove_active_indices(&mut self, agent: &PocAgentAllocation) -> Result<()> {
        for index in [
            key(OWNER, agent.owner.as_bytes()),
            key(PACKER, agent.packing_address.as_bytes()),
        ] {
            if self.get(&index)?.as_deref() == Some(agent.agent_hash.as_bytes().as_slice()) {
                self.put(index, None)?;
            }
        }
        Ok(())
    }
}

impl<E: StorageEngine + ?Sized, C: StateCommitment> Ledger<E, C> {
    pub fn new_with_poc_policy(
        engine: Arc<E>,
        commitment: Arc<Mutex<C>>,
        policy: PocLedgerPolicy,
    ) -> Self {
        Self::new(engine, commitment).with_poc_policy(policy)
    }
    pub fn with_poc_policy(mut self, policy: impl Into<Arc<PocLedgerPolicy>>) -> Self {
        self.poc_policy = Some(policy.into());
        self
    }
    fn poc_policy(&self) -> Result<&PocLedgerPolicy> {
        self.poc_policy
            .as_deref()
            .ok_or_else(|| invalid("PoC ledger is not enabled for this chain"))
    }
    fn poc_chain(&self, expected: u16) -> Result<()> {
        let bytes = self
            .engine
            .get(LEDGER_STATE_CF, GENESIS)
            .map_err(storage_error_to_ledger)?
            .ok_or_else(|| invalid("PoC genesis funding is not initialized"))?;
        let mut r = NulsReader::new(&bytes);
        if u8::decode(&mut r)? != 1 || u16::decode(&mut r)? != expected {
            return Err(invalid("PoC genesis chain mismatch"));
        }
        NulsHash::decode(&mut r)?;
        finish(&r)
    }
    pub fn poc_agent(&self, hash: &NulsHash) -> Result<Option<PocAgentAllocation>> {
        self.engine
            .get(LEDGER_STATE_CF, &key(AGENT, hash.as_bytes()))
            .map_err(storage_error_to_ledger)?
            .map(|bytes| PocAgentAllocation::decode(&bytes))
            .transpose()
    }
    pub fn poc_delegation(&self, hash: &NulsHash) -> Result<Option<PocDelegationAllocation>> {
        self.engine
            .get(LEDGER_STATE_CF, &key(DELEGATION, hash.as_bytes()))
            .map_err(storage_error_to_ledger)?
            .map(|bytes| PocDelegationAllocation::decode(&bytes))
            .transpose()
    }
    pub fn poc_burned_total(&self) -> Result<Amount> {
        match self
            .engine
            .get(LEDGER_STATE_CF, BURNED)
            .map_err(storage_error_to_ledger)?
        {
            Some(bytes) => {
                let mut r = NulsReader::new(&bytes);
                let value = Amount::decode(&mut r)?;
                finish(&r)?;
                Ok(value)
            }
            None => Ok(0),
        }
    }
    fn poc_last_height(&self) -> Result<u64> {
        match self
            .engine
            .get(LEDGER_STATE_CF, LAST_HEIGHT)
            .map_err(storage_error_to_ledger)?
        {
            Some(bytes) => {
                let mut r = NulsReader::new(&bytes);
                let h = u64::decode(&mut r)?;
                finish(&r)?;
                Ok(h)
            }
            None => Err(invalid("PoC genesis height marker missing")),
        }
    }
    pub(super) fn poc_execution_height(&self, height: u64, rollback: bool) -> Result<u64> {
        if self.poc_policy.is_none() || height != 0 {
            return Ok(height);
        }
        let h = self.poc_last_height()?;
        if rollback {
            Ok(h)
        } else {
            h.checked_add(1).ok_or(LedgerError::AmountOverflow)
        }
    }

    pub fn initialize_poc_genesis(
        &self,
        chain_id: u16,
        consensus: &ConsensusConfig,
    ) -> Result<NulsHash>
    where
        C: Clone,
    {
        let hash = consensus
            .poc_genesis_commitment(chain_id)
            .map_err(|e| invalid(&e.to_string()))?;
        let policy = consensus.poc_config();
        policy
            .genesis
            .validate(chain_id, &policy)
            .map_err(|e| invalid(&e.to_string()))?;
        let mut marker = vec![1];
        chain_id.encode(&mut marker);
        hash.encode(&mut marker);
        if let Some(old) = self
            .engine
            .get(LEDGER_STATE_CF, GENESIS)
            .map_err(storage_error_to_ledger)?
        {
            if old != marker {
                return Err(invalid("PoC genesis commitment mismatch"));
            }
            return self.state_root();
        }
        if self
            .engine
            .iterator(LEDGER_STATE_CF, b"")
            .any(|(key, value)| {
                key != AI_RENTAL_PROFILE_KEY
                    || self
                        .rental_policy
                        .as_ref()
                        .is_none_or(|p| value != p.marker())
            })
        {
            return Err(invalid(
                "PoC genesis requires an empty ledger; explicit migration is required",
            ));
        }
        let mut states = BTreeMap::new();
        let mut updates = PrivacyStateUpdates::new(0);
        for allocation in &policy.genesis.allocations {
            let mut account = AccountState::new(allocation.address);
            account.balance = allocation.amount;
            states.insert(account_key(&allocation.address), account);
        }
        for agent in &policy.genesis.agents {
            if updates
                .puts
                .contains_key(&key(OWNER, agent.owner.as_bytes()))
            {
                return Err(invalid("duplicate PoC genesis agent owner"));
            }
            let account = states
                .get_mut(&account_key(&agent.owner))
                .ok_or(LedgerError::AccountNotFound)?;
            if account.balance < agent.deposit {
                return Err(invalid(
                    "PoC genesis bond exceeds its committed owner allocation",
                ));
            }
            account.balance -= agent.deposit;
            account.locked_balance = add(account.locked_balance, agent.deposit)?;
            let record = PocAgentAllocation {
                agent_hash: agent.agent_hash,
                owner: agent.owner,
                packing_address: agent.packing_address,
                reward_address: agent.reward_address,
                deposit: agent.deposit,
                commission_bps: agent.commission_bps,
                stopped: false,
                slashed: false,
                pending_bond: Vec::new(),
                yellow_cards: 0,
            };
            updates.put(key(AGENT, agent.agent_hash.as_bytes()), record.encode());
            updates.put(
                key(OWNER, agent.owner.as_bytes()),
                agent.agent_hash.to_bytes(),
            );
            updates.put(
                key(PACKER, agent.packing_address.as_bytes()),
                agent.agent_hash.to_bytes(),
            );
        }
        updates.put(GENESIS.to_vec(), marker);
        updates.put(LAST_HEIGHT.to_vec(), 0u64.to_bytes());
        self.write_states_privacy_and_commit(
            &states,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &updates,
            &BTreeMap::new(),
            &BTreeMap::new(),
        )
    }

    pub fn begin_poc_block(&self, height: u64) -> Result<NulsHash>
    where
        C: Clone,
    {
        self.poc_policy()?;
        let height = self.poc_execution_height(height, false)?;
        let mut states = BTreeMap::new();
        let mut updates = PrivacyStateUpdates::new(self.load_privacy_next_position()?);
        self.poc_begin_staged(height, &mut states, &mut updates)?;
        self.write_states_privacy_and_commit(
            &states,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &updates,
            &BTreeMap::new(),
            &BTreeMap::new(),
        )
    }

    pub(super) fn poc_begin_staged(
        &self,
        height: u64,
        states: &mut BTreeMap<Vec<u8>, AccountState>,
        updates: &mut PrivacyStateUpdates,
    ) -> Result<()> {
        if self.poc_policy.is_none() {
            return Ok(());
        }
        self.poc_policy()?;
        let mut mutation = Mutation::new(self, updates, states, height, false);
        let old = mutation
            .get(LAST_HEIGHT)?
            .ok_or_else(|| invalid("PoC genesis height marker missing"))?;
        let mut r = NulsReader::new(&old);
        let previous = u64::decode(&mut r)?;
        finish(&r)?;
        if previous == height {
            return Ok(());
        }
        if previous > height {
            return Err(invalid("PoC block height moved backwards without rollback"));
        }
        for (queue, _) in mutation.scan(UNLOCK)? {
            if queue.len() != UNLOCK.len() + 8 + 1 + NulsHash::LENGTH * 2 {
                return Err(invalid("invalid PoC unlock index"));
            }
            let deadline = u64::from_be_bytes(
                queue[UNLOCK.len()..UNLOCK.len() + 8]
                    .try_into()
                    .map_err(|_| invalid("PoC unlock height"))?,
            );
            if deadline > height {
                break;
            }
            let offset = UNLOCK.len() + 9;
            let agent_hash = NulsHash::from_bytes(
                queue[offset..offset + NulsHash::LENGTH]
                    .try_into()
                    .map_err(|_| invalid("PoC unlock agent"))?,
            );
            let allocation = NulsHash::from_bytes(
                queue[offset + NulsHash::LENGTH..]
                    .try_into()
                    .map_err(|_| invalid("PoC unlock allocation"))?,
            );
            match queue[UNLOCK.len() + 8] {
                0 => {
                    let mut agent = mutation.agent(agent_hash)?;
                    let index = agent
                        .pending_bond
                        .iter()
                        .position(|p| p.source_tx == allocation && p.unlock_height == deadline)
                        .ok_or_else(|| invalid("stale PoC bond unlock index"))?;
                    let pending = agent.pending_bond.remove(index);
                    mutation.release(agent.owner, pending.amount)?;
                    mutation.save_agent(&agent)?;
                }
                1 => {
                    let mut delegation = mutation.delegation(allocation)?;
                    if delegation.agent_hash != agent_hash
                        || delegation.released
                        || delegation.unlock_height != Some(deadline)
                    {
                        return Err(invalid("stale PoC delegation unlock index"));
                    }
                    mutation.release(delegation.owner, delegation.amount)?;
                    delegation.released = true;
                    mutation.save_delegation(&delegation)?;
                    mutation.put(agent_delegation_key(agent_hash, allocation), None)?;
                }
                _ => return Err(invalid("unknown PoC unlock kind")),
            }
            mutation.put(queue, None)?;
        }
        mutation.put(LAST_HEIGHT.to_vec(), Some(height.to_bytes()))?;
        let undo = mutation.undo()?;
        if undo.accounts.is_empty()
            && undo.records.len() == 1
            && previous.checked_add(1) == Some(height)
        {
            return Ok(());
        }
        updates.put(height_key(MATURE_UNDO, height), undo.encode()?);
        Ok(())
    }

    pub(super) fn apply_poc_transaction(
        &self,
        tx: &Transaction,
        height: u64,
        states: &mut BTreeMap<Vec<u8>, AccountState>,
        updates: &mut PrivacyStateUpdates,
    ) -> Result<()> {
        let policy = self.poc_policy()?;
        self.poc_chain(tx.chain_id.get())?;
        tx.validate_basic().map_err(|e| invalid(&e.to_string()))?;
        let tx_hash = tx.hash();
        let undo_key = key(UNDO, tx_hash.as_bytes());
        let mut m = Mutation::new(self, updates, states, height, true);
        if m.get(&undo_key)?.is_some() {
            return Err(invalid("PoC transition already applied"));
        }
        let data = tx.poc_data().map_err(|e| invalid(&e.to_string()))?;
        let owner = if tx.is_system_generated() {
            None
        } else {
            Some(tx.primary_sender().map_err(|e| invalid(&e.to_string()))?)
        };
        if let Some(owner) = owner {
            let account = m.account(owner, false)?;
            if account.nonce != tx.nonce {
                return Err(LedgerError::InvalidNonce {
                    expected: account.nonce,
                    actual: tx.nonce,
                });
            }
            account.nonce = account
                .nonce
                .checked_add(1)
                .ok_or(LedgerError::AmountOverflow)?;
        }
        match data {
            PocTxDataV1::RegisterAgent {
                packing_address,
                reward_address,
                deposit,
                commission_bps,
            } => {
                let owner = owner.ok_or_else(|| invalid("PoC registration owner missing"))?;
                if deposit < policy.agent_deposit_min
                    || deposit > policy.agent_deposit_max
                    || commission_bps < u16::from(policy.commission_rate_min) * 100
                    || commission_bps > u16::from(policy.commission_rate_max) * 100
                {
                    return Err(invalid("PoC registration violates staking policy"));
                }
                if m.get(&key(AGENT, tx_hash.as_bytes()))?.is_some()
                    || m.get(&key(OWNER, owner.as_bytes()))?.is_some()
                    || m.get(&key(PACKER, packing_address.as_bytes()))?.is_some()
                {
                    return Err(invalid(
                        "PoC active owner/packer or registration hash is already allocated",
                    ));
                }
                if m.scan(OWNER)?.len() >= policy.max_agents as usize {
                    return Err(invalid("PoC live-agent limit reached"));
                }
                m.lock(owner, deposit)?;
                m.save_agent(&PocAgentAllocation {
                    agent_hash: tx_hash,
                    owner,
                    packing_address,
                    reward_address,
                    deposit,
                    commission_bps,
                    stopped: false,
                    slashed: false,
                    pending_bond: Vec::new(),
                    yellow_cards: 0,
                })?;
                m.put(key(OWNER, owner.as_bytes()), Some(tx_hash.to_bytes()))?;
                m.put(
                    key(PACKER, packing_address.as_bytes()),
                    Some(tx_hash.to_bytes()),
                )?;
            }
            PocTxDataV1::AppendDeposit { agent_hash, amount }
            | PocTxDataV1::ReduceDeposit { agent_hash, amount } => {
                let mut agent = m.agent(agent_hash)?;
                if Some(agent.owner) != owner || agent.stopped {
                    return Err(invalid(
                        "PoC bond transition is not from the active agent owner",
                    ));
                }
                if tx.tx_type == TxType::AppendDeposit {
                    agent.deposit = add(agent.deposit, amount)?;
                    if agent.deposit > policy.agent_deposit_max {
                        return Err(invalid("PoC agent deposit exceeds maximum"));
                    }
                    m.lock(agent.owner, amount)?;
                } else {
                    agent.deposit = agent
                        .deposit
                        .checked_sub(amount)
                        .ok_or_else(|| invalid("PoC reduction exceeds this agent allocation"))?;
                    if agent.deposit < policy.agent_deposit_min {
                        return Err(invalid("PoC reduced deposit is below minimum"));
                    }
                    m.schedule_bond(
                        &mut agent,
                        amount,
                        delay(height, policy.reduce_deposit_lock_blocks)?,
                        tx_hash,
                    )?;
                }
                m.save_agent(&agent)?;
            }
            PocTxDataV1::Delegate { agent_hash, amount } => {
                let agent = m.agent(agent_hash)?;
                if agent.stopped || amount < policy.delegation_min {
                    return Err(invalid(
                        "PoC delegation targets an exited agent or is below minimum",
                    ));
                }
                let existing = m.delegations(agent_hash)?;
                if existing.len() >= MAX_POC_UNRELEASED_DELEGATIONS_PER_AGENT
                    || existing
                        .iter()
                        .filter(|delegation| delegation.unlock_height.is_none())
                        .count()
                        >= nuls_transaction::MAX_POC_ACTIVE_DELEGATIONS_PER_AGENT
                    || m.scan(AGENT_DELEGATION)?.len() >= policy.max_delegations as usize
                {
                    return Err(invalid("PoC live-delegation limit reached"));
                }
                let active = existing
                    .iter()
                    .filter(|d| d.unlock_height.is_none())
                    .try_fold(0, |sum, d| add(sum, d.amount))?;
                if add(active, amount)? > policy.delegation_max {
                    return Err(invalid("PoC agent delegation cap exceeded"));
                }
                if m.get(&key(DELEGATION, tx_hash.as_bytes()))?.is_some() {
                    return Err(invalid("duplicate PoC delegation reference"));
                }
                let owner = owner.ok_or_else(|| invalid("PoC delegation owner missing"))?;
                m.lock(owner, amount)?;
                m.save_delegation(&PocDelegationAllocation {
                    delegation_hash: tx_hash,
                    agent_hash,
                    owner,
                    amount,
                    unlock_height: None,
                    released: false,
                })?;
                m.put(
                    agent_delegation_key(agent_hash, tx_hash),
                    Some(tx_hash.to_bytes()),
                )?;
            }
            PocTxDataV1::CancelDelegate { delegation_hash } => {
                let mut delegation = m.delegation(delegation_hash)?;
                if Some(delegation.owner) != owner
                    || delegation.released
                    || delegation.unlock_height.is_some()
                {
                    return Err(invalid(
                        "PoC delegation cancel is duplicated or has a different owner",
                    ));
                }
                m.schedule_delegation(
                    &mut delegation,
                    delay(height, policy.cancel_delegation_lock_blocks)?,
                )?;
            }
            PocTxDataV1::StopAgent { agent_hash } => {
                let mut agent = m.agent(agent_hash)?;
                if Some(agent.owner) != owner || agent.stopped {
                    return Err(invalid("PoC stop is duplicated or has a different owner"));
                }
                agent.stopped = true;
                let amount = agent.deposit;
                agent.deposit = 0;
                m.schedule_bond(
                    &mut agent,
                    amount,
                    delay(height, policy.stop_agent_lock_blocks)?,
                    tx_hash,
                )?;
                for mut delegation in m.delegations(agent_hash)? {
                    m.schedule_delegation(
                        &mut delegation,
                        delay(height, policy.cancel_delegation_lock_blocks)?,
                    )?;
                }
                m.remove_active_indices(&agent)?;
                m.save_agent(&agent)?;
            }
            PocTxDataV1::YellowCard {
                agent_hash,
                round_index,
                slot_start,
                reference_height,
                evidence,
            } => {
                if reference_height > height {
                    return Err(invalid("PoC yellow card references a future block"));
                }
                let mut agent = m.agent(agent_hash)?;
                if agent.slashed {
                    return Err(invalid(
                        "PoC exited slashed agent cannot receive a new yellow card",
                    ));
                }
                let mut reference = key(b"poc:yellow:v1:", agent_hash.as_bytes());
                round_index.encode(&mut reference);
                slot_start.encode(&mut reference);
                reference.push((!evidence.is_empty()) as u8);
                if m.get(&reference)?.is_some() {
                    return Err(invalid("duplicate PoC penalty reference"));
                }
                m.put(reference, Some(tx_hash.to_bytes()))?;
                // Nonempty payloads carry fork evidence; only missed-slot
                // cards count toward the PRD's 100-yellow threshold.
                if evidence.is_empty() {
                    agent.yellow_cards = agent
                        .yellow_cards
                        .checked_add(1)
                        .ok_or(LedgerError::AmountOverflow)?;
                }
                m.save_agent(&agent)?;
            }
            PocTxDataV1::RedCard {
                agent_hash,
                reference_height,
                deposit,
                delegation_unlock_height,
                destination,
                ..
            } => {
                let mut agent = m.agent(agent_hash)?;
                if agent.slashed
                    || reference_height > height
                    || deposit != agent.locked_bond()?
                    || destination != policy.red_card_destination.address()
                    || delegation_unlock_height
                        != delay(height, policy.cancel_delegation_lock_blocks)?
                {
                    return Err(invalid(
                        "PoC red card does not match the current scoped allocation/policy",
                    ));
                }
                let account = m.account(agent.owner, false)?;
                if account.locked_balance < deposit {
                    return Err(LedgerError::InsufficientLockedBalance {
                        locked: account.locked_balance,
                        required: deposit,
                    });
                }
                account.locked_balance -= deposit;
                if let Some(destination) = destination {
                    let treasury = m.account(destination, true)?;
                    treasury.balance = add(treasury.balance, deposit)?;
                } else {
                    let old = m
                        .get(BURNED)?
                        .map(|bytes| {
                            let mut r = NulsReader::new(&bytes);
                            Amount::decode(&mut r).map_err(LedgerError::from)
                        })
                        .transpose()?
                        .unwrap_or(0);
                    m.put(BURNED.to_vec(), Some(add(old, deposit)?.to_bytes()))?;
                }
                for pending in &agent.pending_bond {
                    m.put(
                        queue_key(pending.unlock_height, 0, agent_hash, pending.source_tx),
                        None,
                    )?;
                }
                agent.deposit = 0;
                agent.pending_bond.clear();
                agent.stopped = true;
                agent.slashed = true;
                for mut delegation in m.delegations(agent_hash)? {
                    m.schedule_delegation(&mut delegation, delegation_unlock_height)?;
                }
                m.remove_active_indices(&agent)?;
                m.save_agent(&agent)?;
            }
        }
        let undo = m.undo()?;
        updates.put(undo_key, undo.encode()?);
        Ok(())
    }

    fn restore_poc_undo(
        &self,
        undo: PocUndo,
        height: u64,
        states: &mut BTreeMap<Vec<u8>, AccountState>,
        deletes: &mut BTreeMap<Vec<u8>, ()>,
        updates: &mut PrivacyStateUpdates,
    ) -> Result<()> {
        if undo.height != height {
            return Err(invalid("PoC rollback height mismatch"));
        }
        let m = Mutation::new(self, updates, states, height, false);
        for (key, _, after) in &undo.records {
            if m.get(key)? != *after {
                return Err(invalid("PoC rollback record order mismatch"));
            }
        }
        drop(m);
        for (address, before, after) in undo.accounts {
            let account_key = account_key(&address);
            if !states.contains_key(&account_key) {
                if let Some(account) = self.load_account(&address)? {
                    states.insert(account_key.clone(), account);
                }
            }
            let current = AccountFunds::of(states.get(&account_key));
            if current.existed != after.existed
                || current.balance != after.balance
                || current.locked != after.locked
                || current.nonce != after.nonce
            {
                return Err(invalid("PoC rollback account order mismatch"));
            }
            if before.existed {
                let account = states
                    .entry(account_key)
                    .or_insert_with(|| AccountState::new(address));
                account.balance = before.balance;
                account.locked_balance = before.locked;
                account.nonce = before.nonce;
            } else {
                states.remove(&account_key);
                deletes.insert(account_key, ());
            }
        }
        for (key, before, _) in undo.records {
            if let Some(value) = before {
                updates.put(key, value);
            } else {
                updates.delete(key);
            }
        }
        Ok(())
    }
    pub(super) fn rollback_poc_transaction(
        &self,
        tx: &Transaction,
        height: u64,
        states: &mut BTreeMap<Vec<u8>, AccountState>,
        deletes: &mut BTreeMap<Vec<u8>, ()>,
        updates: &mut PrivacyStateUpdates,
    ) -> Result<()> {
        self.poc_policy()?;
        let undo_key = key(UNDO, tx.hash().as_bytes());
        let reader = Mutation::new(self, updates, states, height, false);
        let undo = reader
            .get(&undo_key)?
            .ok_or_else(|| invalid("PoC transition undo missing"))?;
        drop(reader);
        self.restore_poc_undo(PocUndo::decode(&undo)?, height, states, deletes, updates)?;
        updates.delete(undo_key);
        Ok(())
    }
    pub(super) fn rollback_poc_maturity(
        &self,
        height: u64,
        states: &mut BTreeMap<Vec<u8>, AccountState>,
        deletes: &mut BTreeMap<Vec<u8>, ()>,
        updates: &mut PrivacyStateUpdates,
    ) -> Result<()> {
        if self.poc_policy.is_none() {
            return Ok(());
        }
        let undo_key = height_key(MATURE_UNDO, height);
        let m = Mutation::new(self, updates, states, height, false);
        let current = m
            .get(LAST_HEIGHT)?
            .ok_or_else(|| invalid("PoC maturity marker missing"))?;
        let mut r = NulsReader::new(&current);
        if u64::decode(&mut r)? != height {
            return Err(invalid("PoC maturity rollback order mismatch"));
        }
        let undo = m.get(&undo_key)?;
        drop(m);
        if let Some(undo) = undo {
            self.restore_poc_undo(PocUndo::decode(&undo)?, height, states, deletes, updates)?;
            updates.delete(undo_key);
        } else if height > 0 {
            updates.put(LAST_HEIGHT.to_vec(), (height - 1).to_bytes());
        }
        Ok(())
    }
}
