//! Genesis-only activation and canonical rental settlement production.
use super::*;
use nuls_ledger::{
    AiRentalLedgerPolicy, AI_RENTAL_APPLICATION_RULES, AI_RENTAL_PROFILE_KEY, LEDGER_STATE_CF,
};
impl NodeConfig {
    pub(super) fn ai_rental_ledger_policy(&self) -> NodeResult<Option<AiRentalLedgerPolicy>> {
        let Some(rules) = self.protocol.ai_rental_application_rules.as_deref() else {
            return Ok(None);
        };
        if rules != AI_RENTAL_APPLICATION_RULES
            || !self.protocol.enabled
            || self.global.genesis_commitment.is_empty()
            || self.protocol.bootstrap_existing_chain_height.is_some()
            || self.protocol.bootstrap_existing_chain_hash.is_some()
        {
            return Err(NodeError::InvalidConfig("funded rentals require explicit funded-rental-v3-per-epoch rules, protocol voting, reviewed genesis commitment and a fresh genesis".into()));
        }
        let kind = self
            .consensus
            .consensus_type
            .parse::<ConsensusType>()
            .map_err(|e| NodeError::InvalidConfig(e.to_string()))?;
        if self
            .protocol
            .profiles
            .iter()
            .any(|p| p.consensus_type.parse::<ConsensusType>().ok().as_ref() != Some(&kind))
        {
            return Err(NodeError::InvalidConfig(
                "rental activation cannot mix independent consensus kinds".into(),
            ));
        }
        Ok(Some(AiRentalLedgerPolicy {
            chain_id: self.global.chain_id,
            consensus_kind: kind.to_string(),
            genesis_commitment: self.genesis_commitment()?,
        }))
    }
}
impl NodeChainStore {
    pub(super) fn with_ai_rental_ledger_policy<E: StorageEngine + ?Sized, C: StateCommitment>(
        &self,
        ledger: Ledger<E, C>,
    ) -> Ledger<E, C> {
        match &self.rental_policy {
            Some(p) => ledger.with_ai_rental_policy(p.clone()),
            None => ledger,
        }
    }
    pub(super) fn initialize_ai_rental_genesis_on<E: StorageEngine + ?Sized>(
        &self,
        engine: Arc<E>,
        has_history: bool,
    ) -> NodeResult<()> {
        let stored = engine
            .get(LEDGER_STATE_CF, AI_RENTAL_PROFILE_KEY)
            .map_err(|e| NodeError::Storage(e.to_string()))?;
        match (&self.rental_policy, stored) {
            (None, None) => Ok(()),
            (None, Some(_)) => Err(NodeError::InvalidConfig(
                "stored funded-rental history requires its explicit committed genesis profile"
                    .into(),
            )),
            (Some(p), Some(marker)) if marker == p.marker() => Ok(()),
            (Some(_), Some(_)) => Err(NodeError::InvalidConfig(
                "stored rental application identity is incompatible; new genesis required".into(),
            )),
            (Some(_), None) if has_history => Err(NodeError::InvalidConfig(
                "legacy unfunded rental history cannot activate funded v3; new genesis required"
                    .into(),
            )),
            (Some(_), None) => {
                self.with_ai_rental_ledger_policy(Ledger::new(
                    engine,
                    Arc::new(Mutex::new(DeterministicStateCommitment::new())),
                ))
                .initialize_ai_rental_genesis()
                .map_err(|e| NodeError::Storage(e.to_string()))?;
                Ok(())
            }
        }
    }
    pub(super) fn ai_rental_settlements_for_parent(
        &self,
        parent: NulsHash,
        height: u64,
        timestamp: u64,
    ) -> NodeResult<Vec<Transaction>> {
        if self.rental_policy.is_none() {
            return Ok(vec![]);
        }
        let tip = self.load_tip()?.map(|(_, h)| h).unwrap_or_default();
        let engine = if tip == parent {
            self.state_memory_snapshot()?
        } else {
            let parent_height = if parent == NulsHash::default() {
                0
            } else {
                self.block_by_hash(parent)?
                    .ok_or_else(|| NodeError::Storage("rental settlement parent missing".into()))?
                    .header
                    .height
            };
            self.rebuild_state_through_height(parent_height, &CryptoRegistry::new())?
        };
        self.with_ai_rental_ledger_policy(Ledger::new(
            engine,
            Arc::new(Mutex::new(DeterministicStateCommitment::new())),
        ))
        .due_ai_rental_settlements(height, timestamp)
        .map_err(|e| NodeError::Storage(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nuls_core::ChainId;
    use nuls_crypto::{KeyPair, PqHighEngine};
    use nuls_transaction::AiServiceTxDataV1;
    fn key(seed: u8) -> KeyPair {
        KeyPair::from_pq_high_seed([seed; 32])
    }
    fn config() -> NodeConfig {
        let mut c = crate::tests::poc_rust_disk_config("unused-memory-rental-test".into());
        c.storage.engine = "memory".into();
        c.production.enabled = false;
        c.production.block_producer_enabled = false;
        c.protocol.enabled = true;
        c.protocol.ai_rental_application_rules = Some(AI_RENTAL_APPLICATION_RULES.into());
        let genesis = c.consensus.poc.as_mut().unwrap().genesis.as_mut().unwrap();
        for seed in [81, 82] {
            genesis.allocations.push(PocGenesisAllocationNodeConfig {
                address: hex_lower(key(seed).address(ChainId::new(1).unwrap()).as_bytes()),
                amount: 200 * nuls_core::NA_PER_NULS,
            });
        }
        c.global.genesis_commitment = hex_lower(c.poc_genesis_commitment().unwrap().as_bytes());
        c
    }
    fn tx(seed: u8, payload: AiServiceTxDataV1, nonce: u64, payment: Option<u128>) -> Transaction {
        let mut tx = Transaction::ai_service_v1(ChainId::new(1).unwrap(), payload, nonce, 1);
        if let Some(amount) = payment {
            tx.coin_data.from[0].amount = amount;
        }
        tx.sign(&PqHighEngine, &key(seed)).unwrap();
        tx
    }
    #[test]
    fn rental_default_gate_covers_every_runtime_mode_and_alias() {
        let owner = key(81).address(ChainId::new(1).unwrap());
        let id = NulsHash::digest(b"order");
        for data in [
            AiServiceTxDataV1::PlaceRentalOrder {
                seller: owner,
                order_id: id,
                energy_amount: 10,
                price_per_energy: 1,
                duration_epochs: 1,
            },
            AiServiceTxDataV1::CancelRentalOrder {
                seller: owner,
                order_id: id,
            },
            AiServiceTxDataV1::MatchRentalOrder {
                buyer: owner,
                order_id: id,
                energy_amount: 10,
                lock_epochs: 1,
            },
            AiServiceTxDataV1::SettleEnergyRental { rental_id: id },
            AiServiceTxDataV1::ReclaimEnergyDelegation {
                delegator: owner,
                delegation_hash: id,
            },
        ] {
            let t = Transaction::ai_service_v1(ChainId::new(1).unwrap(), data, 0, 1);
            for production in [false, true] {
                for privacy in [false, true] {
                    for mask in [0, VM_MASK_EVM, u32::MAX] {
                        assert!(
                            validate_supported_transaction_for_node_v1_with_privacy_and_vm_mask(
                                &t, production, privacy, mask
                            )
                            .unwrap_err()
                            .contains("funded-rental")
                        );
                    }
                }
            }
            assert!(validate_supported_transaction_for_node_v1(&t, false).is_err());
            assert!(
                validate_supported_transaction_for_node_v1_with_privacy(&t, false, true).is_err()
            );
        }
    }
    #[test]
    fn activation_commits_manifest_and_identity_and_rejects_profile_drift() {
        let c = config();
        let profiles = c.protocol_consensus_profiles().unwrap();
        assert!(profiles[0].profile.ai_rental_enabled);
        let mut off = c.clone();
        off.protocol.ai_rental_application_rules = None;
        assert_ne!(
            profiles[0].profile.manifest_hash,
            off.protocol_consensus_profiles().unwrap()[0]
                .profile
                .manifest_hash
        );
        let store = NodeChainStore::from_config(&c).unwrap();
        assert_eq!(
            store
                .engine
                .get(LEDGER_STATE_CF, AI_RENTAL_PROFILE_KEY)
                .unwrap()
                .unwrap(),
            c.ai_rental_ledger_policy().unwrap().unwrap().marker()
        );
        let mut off_store = store.clone();
        off_store.rental_policy = None;
        assert!(off_store
            .initialize_ai_rental_genesis_on(store.engine.clone(), true)
            .is_err());
        let mut invalid = c.clone();
        invalid.protocol.ai_rental_application_rules = Some("unfunded-v1".into());
        assert!(invalid.ai_rental_ledger_policy().is_err());
        invalid = c.clone();
        invalid.protocol.enabled = false;
        assert!(invalid.ai_rental_ledger_policy().is_err());
        invalid = c.clone();
        invalid.protocol.bootstrap_existing_chain_height = Some(1);
        assert!(invalid.ai_rental_ledger_policy().is_err());
        invalid = c.clone();
        invalid
            .protocol
            .profiles
            .push(ProtocolConsensusProfileNodeConfig {
                version: "3.1".into(),
                consensus_type: "pbft".into(),
                packing_interval_secs: None,
                aipow: None,
                parameters: None,
                vm_mask: VM_MASK_EVM,
                wasm_abi_version: WASM_ABI_OUTPUT_ONLY,
                testnet_only: false,
            });
        assert!(invalid.ai_rental_ledger_policy().is_err());
    }
    #[test]
    fn node_execution_uses_canonical_escrow_and_requires_exact_epoch_settlements() {
        let c = config();
        let store = NodeChainStore::from_config(&c).unwrap();
        let chain = ChainId::new(1).unwrap();
        let seller = key(81).address(chain);
        let buyer = key(82).address(chain);
        let id = NulsHash::digest(b"funded-order");
        let stake = tx(
            81,
            AiServiceTxDataV1::StakeForEnergy {
                owner: seller,
                amount_na: 100 * nuls_core::NA_PER_NULS,
            },
            0,
            None,
        );
        let order = tx(
            81,
            AiServiceTxDataV1::PlaceRentalOrder {
                seller,
                order_id: id,
                energy_amount: 100,
                price_per_energy: 7,
                duration_epochs: 3,
            },
            1,
            None,
        );
        let matched = tx(
            82,
            AiServiceTxDataV1::MatchRentalOrder {
                buyer,
                order_id: id,
                energy_amount: 100,
                lock_epochs: 3,
            },
            0,
            Some(2100),
        );
        let commitment = Arc::new(Mutex::new(DeterministicStateCommitment::new()));
        hydrate_commitment_from_engine(&store.engine, &commitment).unwrap();
        let ledger = store
            .with_poc_ledger_policy(
                store.with_ai_rental_ledger_policy(Ledger::new(store.engine.clone(), commitment)),
                1,
            )
            .unwrap();
        ledger
            .commit_block_txs_at_height_with_registry(
                1,
                &[stake, order, matched.clone()],
                &CryptoRegistry::new(),
            )
            .unwrap();
        let due = ledger
            .due_ai_rental_settlements(nuls_ledger::AI_RENTAL_EPOCH_BLOCKS, 100)
            .unwrap();
        assert_eq!(due.len(), 2);
        let before = ledger.state_root().unwrap();
        let empty = store.apply_block_transactions_to_state_engine(
            store.state_memory_snapshot().unwrap(),
            NulsHash::default(),
            nuls_ledger::AI_RENTAL_EPOCH_BLOCKS,
            100,
            &[],
            &CryptoRegistry::new(),
            EvmBlockFeeContext {
                base_fee_per_gas: EVM_INITIAL_BASE_FEE_PER_GAS_NA,
                fee_recipient: None,
            },
        );
        assert!(empty.is_err());
        assert_eq!(ledger.state_root().unwrap(), before);
        let mut forged = due.clone();
        forged[0].timestamp = 101;
        assert!(store
            .apply_block_transactions_to_state_engine(
                store.state_memory_snapshot().unwrap(),
                NulsHash::default(),
                nuls_ledger::AI_RENTAL_EPOCH_BLOCKS,
                100,
                &forged,
                &CryptoRegistry::new(),
                EvmBlockFeeContext {
                    base_fee_per_gas: EVM_INITIAL_BASE_FEE_PER_GAS_NA,
                    fee_recipient: None
                }
            )
            .is_err());
        let applied = store
            .apply_block_transactions_to_state_engine(
                store.state_memory_snapshot().unwrap(),
                NulsHash::default(),
                nuls_ledger::AI_RENTAL_EPOCH_BLOCKS,
                100,
                &due,
                &CryptoRegistry::new(),
                EvmBlockFeeContext {
                    base_fee_per_gas: EVM_INITIAL_BASE_FEE_PER_GAS_NA,
                    fee_recipient: None,
                },
            )
            .unwrap();
        assert_ne!(applied.state_root, before);
        assert_eq!(ledger.state_root().unwrap(), before);
    }
    #[test]
    fn live_node_service_rejects_default_rental_at_submission_and_received_block() {
        let mut c = config();
        c.protocol.ai_rental_application_rules = None;
        c.protocol.enabled = false;
        let seller = key(81).address(ChainId::new(1).unwrap());
        let rental = tx(
            81,
            AiServiceTxDataV1::PlaceRentalOrder {
                seller,
                order_id: NulsHash::digest(b"live-node-order"),
                energy_amount: 100,
                price_per_energy: 7,
                duration_epochs: 3,
            },
            0,
            None,
        );
        let mut node =
            NodeService::start(c, PeerId([219; 64]), 0, NulsHash::default(), false, None).unwrap();
        let before = node.chain_store.load_tip().unwrap();
        assert!(node
            .submit_transaction(rental.clone())
            .unwrap_err()
            .to_string()
            .contains("funded-rental"));
        let block = Block::new(
            NulsHash::default(),
            1,
            1,
            vec![rental],
            NulsHash::default(),
            BlockExtension::default(),
        );
        assert!(node
            .submit_synced_block(&block)
            .unwrap_err()
            .to_string()
            .contains("funded-rental"));
        assert_eq!(node.chain_store.load_tip().unwrap(), before);
        assert_eq!(
            node.node_transaction_service()
                .unwrap()
                .pool
                .lock()
                .unwrap()
                .pending_count(),
            0
        );
        node.stop().unwrap();
    }
    #[test]
    fn epoch_one_to_three_native_and_provider_replay_delegation_reclaim_and_rental_graph() {
        let c = config();
        let store = NodeChainStore::from_config(&c).unwrap();
        let engine = store.state_memory_snapshot().unwrap();
        let chain = ChainId::new(1).unwrap();
        let a = key(81).address(chain);
        let b = key(82).address(chain);
        let auth = Arc::new(nuls_ai_service::MutationAuthenticator::disabled());
        let provider = DurableAiServiceProvider::in_memory_only(
            auth.clone(),
            nuls_ai_service::EnergyTierConfig::default(),
        )
        .unwrap();
        let mut history = Vec::<(Transaction, u64)>::new();
        let mut blocks = Vec::<(u64, Vec<Transaction>)>::new();
        let apply = |height: u64,
                     users: Vec<Transaction>,
                     history: &mut Vec<(Transaction, u64)>,
                     blocks: &mut Vec<(u64, Vec<Transaction>)>| {
            let ledger = store.with_ai_rental_ledger_policy(Ledger::new(
                engine.clone(),
                Arc::new(Mutex::new(DeterministicStateCommitment::new())),
            ));
            let mut transactions = ledger.due_ai_rental_settlements(height, height).unwrap();
            transactions.extend(users);
            store
                .apply_block_transactions_to_state_engine(
                    engine.clone(),
                    NulsHash::default(),
                    height,
                    height,
                    &transactions,
                    &CryptoRegistry::new(),
                    EvmBlockFeeContext {
                        base_fee_per_gas: EVM_INITIAL_BASE_FEE_PER_GAS_NA,
                        fee_recipient: None,
                    },
                )
                .unwrap();
            for transaction in &transactions {
                provider
                    .apply_consensus_transaction(transaction, height)
                    .unwrap();
                history.push((transaction.clone(), height));
            }
            blocks.push((height, transactions));
        };
        let stake_a = tx(
            81,
            AiServiceTxDataV1::StakeForEnergy {
                owner: a,
                amount_na: 100 * nuls_core::NA_PER_NULS,
            },
            0,
            None,
        );
        let stake_b = tx(
            82,
            AiServiceTxDataV1::StakeForEnergy {
                owner: b,
                amount_na: 100 * nuls_core::NA_PER_NULS,
            },
            0,
            None,
        );
        let mut burn_b = Transaction::burn_for_energy_v1(chain, b, nuls_core::NA_PER_NULS, 1, 1);
        burn_b.sign(&PqHighEngine, &key(82)).unwrap();
        let reward_b = tx(
            82,
            AiServiceTxDataV1::ClaimEnergy {
                provider: b,
                reward_id: NulsHash::digest(b"epoch-service-grant"),
                energy_amount: 123,
            },
            2,
            None,
        );
        let order_id = NulsHash::digest(b"epoch-1-order");
        let second_order = NulsHash::digest(b"opposite-order");
        let order = tx(
            81,
            AiServiceTxDataV1::PlaceRentalOrder {
                seller: a,
                order_id,
                energy_amount: 100,
                price_per_energy: 7,
                duration_epochs: 2,
            },
            1,
            None,
        );
        let delegation = tx(
            81,
            AiServiceTxDataV1::DelegateEnergy {
                delegator: a,
                receiver: b,
                amount: 1000,
                lock_epochs: 1,
            },
            2,
            None,
        );
        let matched = tx(
            82,
            AiServiceTxDataV1::MatchRentalOrder {
                buyer: b,
                order_id,
                energy_amount: 100,
                lock_epochs: 2,
            },
            3,
            Some(1400),
        );
        apply(
            nuls_ledger::AI_RENTAL_EPOCH_BLOCKS,
            vec![
                stake_a,
                stake_b,
                burn_b,
                reward_b,
                order,
                delegation.clone(),
                matched.clone(),
            ],
            &mut history,
            &mut blocks,
        );
        assert_eq!(
            provider
                .energy_manager()
                .read()
                .unwrap()
                .get_account(&a)
                .unwrap()
                .energy_from_stake,
            100_000
        );
        let opposite_order = tx(
            82,
            AiServiceTxDataV1::PlaceRentalOrder {
                seller: b,
                order_id: second_order,
                energy_amount: 100,
                price_per_energy: 7,
                duration_epochs: 1,
            },
            4,
            None,
        );
        apply(
            nuls_ledger::AI_RENTAL_EPOCH_BLOCKS + 1,
            vec![opposite_order],
            &mut history,
            &mut blocks,
        );
        let cycle = tx(
            81,
            AiServiceTxDataV1::MatchRentalOrder {
                buyer: a,
                order_id: second_order,
                energy_amount: 100,
                lock_epochs: 1,
            },
            3,
            Some(700),
        );
        let snapshot = Arc::new(MemoryEngine::overlay(engine.create_snapshot().unwrap()));
        assert!(store
            .apply_block_transactions_to_state_engine(
                snapshot,
                NulsHash::default(),
                nuls_ledger::AI_RENTAL_EPOCH_BLOCKS + 2,
                1,
                &[cycle.clone()],
                &CryptoRegistry::new(),
                EvmBlockFeeContext {
                    base_fee_per_gas: EVM_INITIAL_BASE_FEE_PER_GAS_NA,
                    fee_recipient: None
                }
            )
            .is_err());
        assert!(provider
            .apply_consensus_transaction(&cycle, nuls_ledger::AI_RENTAL_EPOCH_BLOCKS + 2)
            .is_err());
        let reclaim = tx(
            81,
            AiServiceTxDataV1::ReclaimEnergyDelegation {
                delegator: a,
                delegation_hash: delegation.hash(),
            },
            3,
            None,
        );
        apply(
            2 * nuls_ledger::AI_RENTAL_EPOCH_BLOCKS,
            vec![reclaim],
            &mut history,
            &mut blocks,
        );
        assert_eq!(
            provider
                .rental_market()
                .read()
                .unwrap()
                .rental(&matched.hash())
                .unwrap()
                .paid_until_epoch,
            2
        );
        let new_match = tx(
            81,
            AiServiceTxDataV1::MatchRentalOrder {
                buyer: a,
                order_id: second_order,
                energy_amount: 100,
                lock_epochs: 1,
            },
            4,
            Some(700),
        );
        apply(
            3 * nuls_ledger::AI_RENTAL_EPOCH_BLOCKS,
            vec![new_match],
            &mut history,
            &mut blocks,
        );
        assert_eq!(
            provider
                .rental_market()
                .read()
                .unwrap()
                .rental(&matched.hash())
                .unwrap()
                .status,
            nuls_ai_service::RentalStatus::Settled
        );
        let grant_bytes = engine
            .get(
                LEDGER_STATE_CF,
                &[b"ai:rental:grants:v3:".as_slice(), b.as_bytes()].concat(),
            )
            .unwrap()
            .unwrap();
        let mut grants = nuls_core::serialize::NulsReader::new(&grant_bytes);
        assert_eq!(u64::decode(&mut grants).unwrap(), 992);
        assert_eq!(u64::decode(&mut grants).unwrap(), 123);
        let replay = NodeChainStore::from_config(&c).unwrap();
        let replay_engine = replay.state_memory_snapshot().unwrap();
        for (height, transactions) in blocks {
            replay
                .apply_block_transactions_to_state_engine(
                    replay_engine.clone(),
                    NulsHash::default(),
                    height,
                    height,
                    &transactions,
                    &CryptoRegistry::new(),
                    EvmBlockFeeContext {
                        base_fee_per_gas: EVM_INITIAL_BASE_FEE_PER_GAS_NA,
                        fee_recipient: None,
                    },
                )
                .unwrap();
        }
        assert_eq!(
            engine.iterator(LEDGER_STATE_CF, b"").collect::<Vec<_>>(),
            replay_engine
                .iterator(LEDGER_STATE_CF, b"")
                .collect::<Vec<_>>()
        );
        let fresh = DurableAiServiceProvider::in_memory_only(
            auth,
            nuls_ai_service::EnergyTierConfig::default(),
        )
        .unwrap();
        fresh.reconcile_consensus_transactions(&history).unwrap();
        for owner in [a, b] {
            assert_eq!(
                provider
                    .energy_manager()
                    .read()
                    .unwrap()
                    .get_account(&owner),
                fresh.energy_manager().read().unwrap().get_account(&owner)
            );
        }
    }
}
