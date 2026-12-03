use super::*;
use nuls_transaction::poc::{
    MAX_POC_ACTIVE_DELEGATIONS_PER_AGENT, MAX_POC_PENDING_BOND_UNLOCKS,
    MAX_POC_TOTAL_PENDING_BOND_UNLOCKS, MAX_POC_UNRELEASED_DELEGATIONS_PER_AGENT,
};

impl PocConsensusEngine {
    fn chain(&self) -> Result<ChainId> {
        Ok(self
            .context
            .ok_or_else(|| bad("PoC context unbound"))?
            .chain_id)
    }
    pub(super) fn recalculate_credit(&self, state: &mut State) -> Result<()> {
        let mut totals: HashMap<NulsHash, Stats> = HashMap::new();
        for history in state.history.iter() {
            for (hash, stats) in &history.stats {
                let sum = totals.entry(*hash).or_default();
                sum.produced += stats.produced;
                sum.expected += stats.expected;
                sum.violations += stats.violations;
            }
        }
        for (hash, agent) in Arc::make_mut(&mut state.agents) {
            let stats = totals.get(hash).copied().unwrap_or_default();
            let credit = if stats.expected == 0 && stats.produced == 0 && stats.violations == 0 {
                500_000
            } else {
                let capability = if stats.expected == 0 {
                    250_000
                } else {
                    (500_000i128 * i128::from(stats.produced))
                        .div_euclid(i128::from(stats.expected))
                };
                let denominator = i128::from(stats.produced) + 10 * i128::from(stats.violations);
                let responsibility = if denominator == 0 {
                    0
                } else {
                    (500_000i128 * (i128::from(stats.produced) - 10 * i128::from(stats.violations)))
                        .div_euclid(denominator)
                };
                (capability + responsibility).clamp(-1_000_000, 1_000_000) as i64
            };
            Arc::make_mut(agent).view.credit_ppm = credit;
        }
        Ok(())
    }
    pub(super) fn close_history(&self, state: &mut State, round: &Round) -> Result<()> {
        if state.produced.is_empty() {
            return Ok(());
        }
        let mut stats = HashMap::new();
        for member in &round.members {
            if let Some(hash) = member.agent_hash {
                stats.insert(
                    hash,
                    Stats {
                        produced: u64::from(state.produced.contains(&member.packing_index)),
                        expected: 1,
                        violations: state.round_violations.get(&hash).copied().unwrap_or(0),
                    },
                );
            }
        }
        let history = Arc::make_mut(&mut state.history);
        history.push_back(History {
            index: round.index,
            stats,
        });
        while history.len() > POC_HISTORY_ROUNDS {
            history.pop_front();
        }
        self.recalculate_credit(state)
    }
    pub(super) fn mark_misses(
        &self,
        state: &mut State,
        round: &Round,
        before: usize,
        height: u64,
        chain: ChainId,
    ) -> Result<Vec<Transaction>> {
        let paused = self.effective_count(state, round) < 3;
        let mut result = Vec::new();
        for member in round.members.iter().take(before) {
            let slot = member.packing_index;
            if state.produced.contains(&slot) || !state.accounted.insert(slot) {
                continue;
            }
            let Some(hash) = member.agent_hash else {
                continue;
            };
            if paused
                || state
                    .agents
                    .get(&hash)
                    .is_none_or(|agent| agent.view.status == PocAgentStatus::RedCarded)
            {
                continue;
            }
            let agent = state.agent_mut(hash)?;
            agent.view.yellow_count = agent
                .view
                .yellow_count
                .checked_add(1)
                .ok_or_else(|| bad("PoC yellow counter overflow"))?;
            *state.round_violations.entry(hash).or_default() += 1;
            result.push(
                Transaction::poc_system(
                    chain,
                    PocTxDataV1::YellowCard {
                        agent_hash: hash,
                        round_index: round.index,
                        slot_start: member.pack_start_time,
                        reference_height: height - 1,
                        evidence: Vec::new(),
                    },
                    round.start,
                )
                .map_err(bad)?,
            );
        }
        Ok(result)
    }
    pub(super) fn due_reds(
        &self,
        state: &mut State,
        height: u64,
        timestamp: u64,
    ) -> Result<Vec<Transaction>> {
        let mut hashes = state.agents.keys().copied().collect::<Vec<_>>();
        hashes.sort_by_key(|hash| hash.as_bytes().to_vec());
        let mut result = Vec::new();
        let policy = self.config.poc_config();
        for hash in hashes {
            let agent = &state.agents[&hash];
            if agent.view.status == PocAgentStatus::RedCarded {
                continue;
            }
            let consecutive = state.forks.get(&hash).is_some_and(|rounds| {
                rounds.iter().any(|round| {
                    round.checked_add(1).is_some_and(|next| {
                        rounds.contains(&next)
                            && next
                                .checked_add(1)
                                .is_some_and(|third| rounds.contains(&third))
                    })
                })
            });
            let reason = if agent.view.yellow_count >= 100 {
                1
            } else if consecutive {
                2
            } else if agent.view.credit_ppm <= -1_000_000 {
                3
            } else {
                continue;
            };
            let deposit = agent
                .pending_bond
                .iter()
                .try_fold(agent.view.deposit, |sum, (amount, _)| add(sum, *amount))?;
            let evidence = if reason == 2 {
                agent
                    .last_fork_evidence
                    .as_ref()
                    .map(|bytes| bytes.as_ref().clone())
                    .ok_or_else(|| bad("PoC fork red lacks chain-recorded proof"))?
            } else {
                Vec::new()
            };
            let unlock = height
                .checked_add(policy.cancel_delegation_lock_blocks)
                .ok_or_else(|| bad("PoC refund height overflow"))?;
            let data = PocTxDataV1::RedCard {
                agent_hash: hash,
                reason,
                reference_height: height - 1,
                deposit,
                delegation_unlock_height: unlock,
                destination: policy.red_card_destination.address(),
                evidence,
            };
            let packing = agent.view.packing_address;
            let agent = state.agent_mut(hash)?;
            agent.view.deposit = 0;
            agent.pending_bond.clear();
            agent.view.total_delegation = 0;
            agent.view.status = PocAgentStatus::RedCarded;
            agent.view.stop_height = Some(height);
            if policy.genesis.validators.contains(&packing) {
                Arc::make_mut(&mut state.bootstrap_revoked).insert(packing);
            }
            for delegation in Arc::make_mut(&mut state.delegations).values_mut() {
                if delegation.agent_hash == hash {
                    let delegation = Arc::make_mut(delegation);
                    delegation.stop_height.get_or_insert(height);
                    delegation.unlock_height = Some(
                        delegation
                            .unlock_height
                            .map_or(unlock, |old| old.min(unlock)),
                    );
                }
            }
            result.push(Transaction::poc_system(self.chain()?, data, timestamp).map_err(bad)?);
        }
        Ok(result)
    }
    fn owner_agent(&self, state: &State, hash: NulsHash, owner: Address) -> Result<()> {
        let agent = state
            .agents
            .get(&hash)
            .ok_or_else(|| bad("unknown PoC agent"))?;
        if agent.view.owner != owner || agent.view.stop_height.is_some() {
            return Err(bad("PoC agent not active or wrong owner"));
        }
        Ok(())
    }
    fn add_pending_bond(
        &self,
        state: &mut State,
        hash: NulsHash,
        amount: u128,
        unlock: u64,
    ) -> Result<()> {
        if state
            .agents
            .values()
            .map(|a| a.pending_bond.len())
            .sum::<usize>()
            >= MAX_POC_TOTAL_PENDING_BOND_UNLOCKS
            || state.agents[&hash].pending_bond.len() >= MAX_POC_PENDING_BOND_UNLOCKS
        {
            return Err(bad("PoC pending bond unlock bound reached"));
        }
        state.agent_mut(hash)?.pending_bond.push((amount, unlock));
        Ok(())
    }
    pub(super) fn apply_user(
        &self,
        state: &mut State,
        transaction: &Transaction,
        height: u64,
    ) -> Result<()> {
        transaction.validate_basic().map_err(bad)?;
        transaction
            .verify_authorization_with_registry(&CryptoRegistry::new())
            .map_err(bad)?;
        let owner = transaction.primary_sender().map_err(bad)?;
        if owner.crypto_suite() != CryptoSuite::PqHigh
            || owner.address_type() != AddressType::External
        {
            return Err(bad("PoC v1 owner must be a PqHigh external account"));
        }
        let policy = self.config.poc_config();
        let data = PocTxDataV1::decode_from_transaction(transaction).map_err(bad)?;
        match data {
            PocTxDataV1::RegisterAgent {
                packing_address,
                reward_address,
                deposit,
                commission_bps,
            } => {
                if state
                    .agents
                    .values()
                    .filter(|a| a.view.stop_height.is_none())
                    .count()
                    >= usize::from(policy.max_agents)
                    || state.agents.len() >= usize::from(policy.max_agents) + 65_536 + 4096
                {
                    return Err(bad("PoC agent registry capacity reached"));
                }
                if state.agents.values().any(|a| {
                    a.view.stop_height.is_none()
                        && (a.view.owner == owner || a.view.packing_address == packing_address)
                }) || deposit < policy.agent_deposit_min
                    || deposit > policy.agent_deposit_max
                    || commission_bps % 100 != 0
                    || commission_bps < u16::from(policy.commission_rate_min) * 100
                    || commission_bps > u16::from(policy.commission_rate_max) * 100
                    || packing_address.crypto_suite() != CryptoSuite::PqHigh
                    || reward_address.crypto_suite() != CryptoSuite::PqHigh
                {
                    return Err(bad("PoC registration identity/stake/commission invalid"));
                }
                let hash = transaction.hash();
                if state.agents.contains_key(&hash) {
                    return Err(bad("duplicate PoC agent registration"));
                }
                Arc::make_mut(&mut state.agents).insert(
                    hash,
                    Arc::new(Agent {
                        view: PocAgentView {
                            agent_hash: hash,
                            owner,
                            packing_address,
                            reward_address,
                            deposit,
                            commission_bps,
                            total_delegation: 0,
                            status: PocAgentStatus::Waiting,
                            credit_ppm: 500_000,
                            yellow_count: 0,
                            register_height: height,
                            stop_height: None,
                        },
                        pending_bond: Vec::new(),
                        last_fork_evidence: None,
                    }),
                );
            }
            PocTxDataV1::Delegate { agent_hash, amount } => {
                let agent = state
                    .agents
                    .get(&agent_hash)
                    .ok_or_else(|| bad("unknown PoC delegate target"))?;
                if agent.view.stop_height.is_some()
                    || amount < policy.delegation_min
                    || add(agent.view.total_delegation, amount)? > policy.delegation_max
                    || state.delegations.len() >= policy.max_delegations as usize
                {
                    return Err(bad("PoC delegation bounds/target invalid"));
                }
                let pending = state
                    .delegations
                    .values()
                    .filter(|d| d.agent_hash == agent_hash)
                    .count();
                let active = state
                    .delegations
                    .values()
                    .filter(|d| d.agent_hash == agent_hash && d.stop_height.is_none())
                    .count();
                if pending >= MAX_POC_UNRELEASED_DELEGATIONS_PER_AGENT
                    || active >= MAX_POC_ACTIVE_DELEGATIONS_PER_AGENT
                {
                    return Err(bad("PoC delegation fanout limit reached"));
                }
                let hash = transaction.hash();
                if state.delegations.contains_key(&hash) {
                    return Err(bad("duplicate PoC delegation"));
                }
                Arc::make_mut(&mut state.delegations).insert(
                    hash,
                    Arc::new(PocDelegationView {
                        delegation_hash: hash,
                        agent_hash,
                        owner,
                        amount,
                        register_height: height,
                        stop_height: None,
                        unlock_height: None,
                    }),
                );
                let agent = state.agent_mut(agent_hash)?;
                agent.view.total_delegation = add(agent.view.total_delegation, amount)?;
            }
            PocTxDataV1::CancelDelegate { delegation_hash } => {
                let d = state
                    .delegations
                    .get(&delegation_hash)
                    .ok_or_else(|| bad("unknown PoC delegation"))?
                    .clone();
                if d.owner != owner || d.stop_height.is_some() {
                    return Err(bad("PoC delegation wrong owner or already canceled"));
                }
                let unlock = height
                    .checked_add(policy.cancel_delegation_lock_blocks)
                    .ok_or_else(|| bad("PoC unlock overflow"))?;
                let d_mut = Arc::make_mut(
                    Arc::make_mut(&mut state.delegations)
                        .get_mut(&delegation_hash)
                        .unwrap(),
                );
                d_mut.stop_height = Some(height);
                d_mut.unlock_height = Some(unlock);
                let agent = state.agent_mut(d.agent_hash)?;
                agent.view.total_delegation = agent
                    .view
                    .total_delegation
                    .checked_sub(d.amount)
                    .ok_or_else(|| bad("PoC delegation total underflow"))?;
            }
            PocTxDataV1::AppendDeposit { agent_hash, amount } => {
                self.owner_agent(state, agent_hash, owner)?;
                let next = add(state.agents[&agent_hash].view.deposit, amount)?;
                if next > policy.agent_deposit_max {
                    return Err(bad("PoC appended deposit exceeds maximum"));
                }
                state.agent_mut(agent_hash)?.view.deposit = next;
            }
            PocTxDataV1::ReduceDeposit { agent_hash, amount } => {
                self.owner_agent(state, agent_hash, owner)?;
                let next = state.agents[&agent_hash]
                    .view
                    .deposit
                    .checked_sub(amount)
                    .ok_or_else(|| bad("PoC reduction exceeds deposit"))?;
                if next < policy.agent_deposit_min {
                    return Err(bad("PoC reduction leaves insufficient deposit"));
                }
                let unlock = height
                    .checked_add(policy.reduce_deposit_lock_blocks)
                    .ok_or_else(|| bad("PoC unlock overflow"))?;
                self.add_pending_bond(state, agent_hash, amount, unlock)?;
                state.agent_mut(agent_hash)?.view.deposit = next;
            }
            PocTxDataV1::StopAgent { agent_hash } => {
                self.owner_agent(state, agent_hash, owner)?;
                let deposit = state.agents[&agent_hash].view.deposit;
                let unlock = height
                    .checked_add(policy.stop_agent_lock_blocks)
                    .ok_or_else(|| bad("PoC unlock overflow"))?;
                self.add_pending_bond(state, agent_hash, deposit, unlock)?;
                let agent = state.agent_mut(agent_hash)?;
                let packing = agent.view.packing_address;
                agent.view.deposit = 0;
                agent.view.total_delegation = 0;
                agent.view.stop_height = Some(height);
                agent.view.status = PocAgentStatus::Stopped;
                if policy.genesis.validators.contains(&packing) {
                    Arc::make_mut(&mut state.bootstrap_revoked).insert(packing);
                }
                let refund = height
                    .checked_add(policy.cancel_delegation_lock_blocks)
                    .ok_or_else(|| bad("PoC unlock overflow"))?;
                for d in Arc::make_mut(&mut state.delegations).values_mut() {
                    if d.agent_hash == agent_hash {
                        let d = Arc::make_mut(d);
                        d.stop_height.get_or_insert(height);
                        d.unlock_height =
                            Some(d.unlock_height.map_or(refund, |old| old.min(refund)));
                    }
                }
            }
            _ => {
                return Err(bad(
                    "PoC system payload cannot be submitted as a user transition",
                ))
            }
        }
        Ok(())
    }
    pub(super) fn apply_block(
        &mut self,
        chain_id: u16,
        block: &Block,
        verify_signature: bool,
    ) -> Result<()> {
        block.validate_merkle_root().map_err(bad)?;
        let mut p = self.check_header(chain_id, &block.header)?;
        if verify_signature {
            self.verify_block_proposer_for_parent(&self.context(chain_id)?, &block.header)?;
        }
        let mut previous_evidence: Option<Vec<u8>> = None;
        let mut evidence_count = 0;
        for transaction in &block.transactions {
            if transaction.is_aipow_consensus()
                || nuls_consensus::PBFT_CONSENSUS_TX_TYPES.contains(&(transaction.tx_type as u16))
            {
                return Err(bad("PoC rejects foreign consensus transactions"));
            }
            if transaction.tx_type == TxType::YellowCard {
                transaction.validate_basic().map_err(bad)?;
                let data = PocTxDataV1::decode_from_transaction(transaction).map_err(bad)?;
                if let PocTxDataV1::YellowCard { ref evidence, .. } = data {
                    if !evidence.is_empty() {
                        evidence_count += 1;
                        if evidence_count > model::MAX_POC_EVIDENCE_PER_BLOCK {
                            return Err(bad("PoC evidence count bound exceeded"));
                        }
                        let proof = PocForkEvidence::decode(evidence)?;
                        let canonical = self.fork_yellow(&proof, &p.state)?;
                        if canonical != data {
                            return Err(bad("PoC evidence context does not match payload"));
                        }
                        let id = proof.id()?.as_bytes().to_vec();
                        if previous_evidence.as_ref().is_some_and(|old| *old >= id) {
                            return Err(bad("PoC evidence must be uniquely byte-sorted"));
                        }
                        previous_evidence = Some(id);
                        self.apply_fork_yellow(&mut p.state, &data, block.header.height)?;
                        p.required.push(
                            Transaction::poc_system(self.chain()?, data, p.round.start)
                                .map_err(bad)?,
                        );
                    }
                }
            }
        }
        p.required
            .extend(self.due_reds(&mut p.state, block.header.height, p.round.start)?);
        if block.transactions.len() < p.required.len() {
            return Err(bad("PoC required penalty transactions missing"));
        }
        for (actual, expected) in block.transactions.iter().zip(&p.required) {
            if actual.to_bytes() != expected.to_bytes() {
                return Err(bad(
                    "PoC penalties do not match deterministic/self-contained evidence rules",
                ));
            }
        }
        // Shared application settlements are validated against canonical escrow
        // by the node/ledger application boundary, independently of PoC issuance.
        let application_rest = block.transactions[p.required.len()..]
            .iter()
            .filter(|tx| {
                !matches!(
                    tx.tx_type,
                    nuls_transaction::TxType::SettleEnergyRental
                        | nuls_transaction::TxType::ServiceEpochTransition
                )
            })
            .cloned()
            .collect::<Vec<_>>();
        let rest = application_rest.as_slice();
        let mut fees = 0u128;
        for transaction in rest.iter().filter(|tx| !tx.is_coinbase()) {
            if transaction.is_system_generated() {
                return Err(bad("unexpected PoC system transaction"));
            }
            fees = add(fees, transaction.fee().map_err(bad)?)?;
        }
        let coinbase = self.coinbase(chain_id, block.header.height, &p.round, p.slot, fees)?;
        let users = if let Some(expected) = coinbase {
            if rest
                .first()
                .is_none_or(|actual| actual.to_bytes() != expected.to_bytes())
            {
                return Err(bad("invalid PoC coinbase reward/distribution/lock"));
            }
            &rest[1..]
        } else {
            rest
        };
        for transaction in users {
            if transaction.is_coinbase() || transaction.is_system_generated() {
                return Err(bad("duplicate/unauthorized PoC issuance"));
            }
            if transaction.is_poc_consensus() {
                self.apply_user(&mut p.state, transaction, block.header.height)?;
            }
        }
        p.state.produced.insert(p.slot);
        p.state.accounted.insert(p.slot);
        let member = &p.view.members[p.slot as usize];
        let context = HeaderContext {
            height: block.header.height,
            parent: block.header.parent_hash,
            parent_time: self.state.last_time,
            round: p.round.index,
            start: p.round.start,
            members: p.round.members.len() as u16,
            slot: p.slot,
            window_start: member.pack_start_time,
            window_end: member.pack_end_time,
            packing: member.packing_address,
            agent: member.agent_hash,
            commitment: self.round_commitment(&p),
            evidence_expires_at: block
                .header
                .height
                .checked_add(self.config.poc_config().evidence_window_blocks)
                .ok_or_else(|| bad("PoC evidence expiry overflow"))?,
        };
        Arc::make_mut(&mut p.state.contexts).insert(block.header.height, context);
        Arc::make_mut(&mut p.state.contexts).retain(|_, ctx| {
            ctx.evidence_expires_at >= block.header.height
                && p.round.index.saturating_sub(ctx.round) < 100
        });
        Arc::make_mut(&mut p.state.seen_evidence).retain(|_, height| {
            block.header.height.saturating_sub(*height) <= POC_EVIDENCE_WINDOW_BLOCKS
        });
        for rounds in Arc::make_mut(&mut p.state.forks).values_mut() {
            rounds.retain(|round| p.round.index.saturating_sub(*round) < 100);
        }
        Arc::make_mut(&mut p.state.forks).retain(|_, rounds| !rounds.is_empty());
        p.state.last_height = block.header.height;
        p.state.last_hash = block.hash();
        p.state.last_time = block.header.time;
        p.state.last_ordinal = Some((p.round.index, p.slot));
        self.undo.insert(block.header.height, self.state.clone());
        self.undo.retain(|height, _| {
            *height > block.header.height.saturating_sub(POC_UNDO_HORIZON_BLOCKS)
        });
        self.state = p.state;
        self.prune_pending_evidence();
        Ok(())
    }
}
