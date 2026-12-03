use super::*;

pub(super) struct Projection {
    pub state: State,
    pub round: Arc<Round>,
    pub slot: u16,
    pub view: PocRoundSnapshot,
    pub required: Vec<Transaction>,
}

fn digest32(bytes: &[u8]) -> [u8; 32] {
    Sha3_256::digest(bytes).into()
}

pub(super) fn split_exact(amount: u128, entries: &[(Vec<u8>, u128)]) -> Result<Vec<u128>> {
    let total = entries
        .iter()
        .try_fold(0u128, |sum, (_, weight)| add(sum, *weight))?;
    if total == 0 {
        return Ok(vec![0; entries.len()]);
    }
    let mut values = Vec::with_capacity(entries.len());
    let mut order = Vec::with_capacity(entries.len());
    let mut allocated = 0;
    for (index, (key, weight)) in entries.iter().enumerate() {
        let (value, remainder) = mul_div_ratio(amount, *weight, total)?;
        allocated = add(allocated, value)?;
        values.push(value);
        order.push((index, remainder, key));
    }
    order.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.2.cmp(b.2)));
    let missing = amount
        .checked_sub(allocated)
        .ok_or_else(|| bad("PoC allocation exceeds budget"))?;
    if missing > entries.len() as u128 {
        return Err(bad("PoC remainder bound violated"));
    }
    for (index, _, _) in order.into_iter().take(missing as usize) {
        values[index] = add(values[index], 1)?;
    }
    Ok(values)
}

impl PocConsensusEngine {
    pub(super) fn eligible(&self, agent: &Agent) -> bool {
        let p = self.config.poc_config();
        agent.view.stop_height.is_none()
            && agent.view.deposit >= p.agent_deposit_min
            && agent.view.total_delegation >= p.activation_delegation_min
            && agent.view.credit_ppm > 0
    }
    fn disabled(&self, state: &State, member: &PocRoundMember) -> bool {
        if member.agent_hash.is_some_and(|hash| {
            state
                .agents
                .get(&hash)
                .is_some_and(|agent| agent.view.status == PocAgentStatus::RedCarded)
        }) {
            return true;
        }
        if member.genesis
            && state.last_height.saturating_add(1) > self.config.poc_config().genesis.max_height
        {
            return true;
        }
        member.agent_hash.is_none() && state.bootstrap_revoked.contains(&member.packing_address)
    }
    pub(super) fn effective_count(&self, state: &State, round: &Round) -> usize {
        round
            .members
            .iter()
            .filter(|m| !self.disabled(state, m))
            .count()
    }
    pub(super) fn round_view(&self, state: &State, round: &Round) -> PocRoundSnapshot {
        let degraded = self.effective_count(state, round) < 3;
        let window = round.interval * if degraded { 2 } else { 1 };
        let mut members = round.members.clone();
        for member in &mut members {
            member.pack_end_time = member.pack_start_time.saturating_add(window);
            member.disabled = self.disabled(state, member);
        }
        let end = members.last().map_or(round.start, |m| m.pack_end_time);
        PocRoundSnapshot {
            round_index: round.index,
            start_time: round.start,
            end_time: end,
            degraded,
            members,
        }
    }
    fn member_set(&self, state: &State, height: u64) -> Result<Vec<PocRoundMember>> {
        let policy = self.config.poc_config();
        let mut agents = state
            .agents
            .values()
            .filter(|a| self.eligible(a))
            .collect::<Vec<_>>();
        agents.sort_by(|a, b| {
            let aw = integer_sqrt_u128(a.view.deposit + a.view.total_delegation)
                * (a.view.credit_ppm.max(0) as u128);
            let bw = integer_sqrt_u128(b.view.deposit + b.view.total_delegation)
                * (b.view.credit_ppm.max(0) as u128);
            bw.cmp(&aw).then_with(|| {
                a.view
                    .agent_hash
                    .as_bytes()
                    .cmp(b.view.agent_hash.as_bytes())
            })
        });
        let mut members = agents
            .into_iter()
            .take(usize::from(policy.max_round_members))
            .map(|agent| PocRoundMember {
                agent_hash: Some(agent.view.agent_hash),
                packing_address: agent.view.packing_address,
                reward_address: agent.view.reward_address,
                credit_ppm: agent.view.credit_ppm,
                weight: integer_sqrt_u128(agent.view.deposit + agent.view.total_delegation)
                    * (agent.view.credit_ppm.max(0) as u128),
                packing_index: 0,
                pack_start_time: 0,
                pack_end_time: 0,
                genesis: false,
                disabled: false,
            })
            .collect::<Vec<_>>();
        if members.is_empty() && height <= policy.genesis.max_height {
            for address in &policy.genesis.validators {
                if state.bootstrap_revoked.contains(address) {
                    continue;
                }
                let agent = state.agents.values().find(|agent| {
                    agent.view.packing_address == *address
                        && agent.view.stop_height.is_none()
                        && agent.view.credit_ppm > 0
                });
                if policy.genesis.require_stake
                    && agent.is_none_or(|a| a.view.deposit < policy.agent_deposit_min)
                {
                    continue;
                }
                members.push(PocRoundMember {
                    agent_hash: agent.map(|a| a.view.agent_hash),
                    packing_address: *address,
                    reward_address: agent.map_or(*address, |a| a.view.reward_address),
                    credit_ppm: agent.map_or(500_000, |a| a.view.credit_ppm),
                    weight: agent.map_or(1, |a| {
                        integer_sqrt_u128(a.view.deposit + a.view.total_delegation)
                            * (a.view.credit_ppm.max(0) as u128)
                    }),
                    packing_index: 0,
                    pack_start_time: 0,
                    pack_end_time: 0,
                    genesis: true,
                    disabled: false,
                });
            }
        }
        if members.is_empty() {
            return Err(bad(
                "PoC has no eligible formal or permitted genesis members",
            ));
        }
        Ok(members)
    }
    fn make_round(&self, state: &State, index: u64, start: u64, height: u64) -> Result<Round> {
        u32::try_from(index).map_err(|_| bad("PoC round index exceeds header encoding"))?;
        let interval = u64::from(self.config.packing_interval_secs);
        let mut members = self.member_set(state, height)?;
        start
            .checked_add(
                (members.len() as u64 + 1)
                    .checked_mul(interval)
                    .ok_or_else(|| bad("PoC round span overflow"))?,
            )
            .ok_or_else(|| bad("PoC degraded round end overflow"))?;
        members.sort_by(|a, b| {
            let mut ab = a.packing_address.as_bytes().to_vec();
            ab.extend_from_slice(&start.to_le_bytes());
            let mut bb = b.packing_address.as_bytes().to_vec();
            bb.extend_from_slice(&start.to_le_bytes());
            digest32(&ab)
                .cmp(&digest32(&bb))
                .then_with(|| {
                    a.packing_address
                        .as_bytes()
                        .cmp(b.packing_address.as_bytes())
                })
                .then_with(|| {
                    a.agent_hash
                        .map(|h| h.as_bytes().to_vec())
                        .cmp(&b.agent_hash.map(|h| h.as_bytes().to_vec()))
                })
        });
        for (index, member) in members.iter_mut().enumerate() {
            member.packing_index = u16::try_from(index).map_err(bad)?;
            member.pack_start_time = start
                .checked_add(
                    (index as u64)
                        .checked_mul(interval)
                        .ok_or_else(|| bad("PoC slot overflow"))?,
                )
                .ok_or_else(|| bad("PoC slot overflow"))?;
            member.pack_end_time = member
                .pack_start_time
                .checked_add(interval)
                .ok_or_else(|| bad("PoC slot overflow"))?;
        }
        let unit = calculate_block_reward_na(
            &self.config.inflation,
            self.config.packing_interval_secs,
            height,
        );
        let budget = unit
            .checked_mul(members.len() as u128)
            .ok_or_else(|| bad("PoC round reward overflow"))?;
        let weighted = members
            .iter()
            .map(|m| (m.packing_address.as_bytes().to_vec(), m.weight))
            .collect::<Vec<_>>();
        let shares = split_exact(budget, &weighted)?;
        let mut rewards = Vec::new();
        for (member, share) in members.iter().zip(shares) {
            rewards.push(self.member_rewards(state, member, share)?);
        }
        Ok(Round {
            index,
            start,
            interval,
            members,
            rewards,
        })
    }
    fn member_rewards(
        &self,
        state: &State,
        member: &PocRoundMember,
        share: u128,
    ) -> Result<Vec<CoinTo>> {
        let Some(hash) = member.agent_hash else {
            return Ok(if share == 0 {
                vec![]
            } else {
                vec![CoinTo {
                    address: member.reward_address,
                    amount: share,
                }]
            });
        };
        let agent = state
            .agents
            .get(&hash)
            .ok_or_else(|| bad("PoC reward agent missing"))?;
        let mut delegates = state
            .delegations
            .values()
            .filter(|d| d.agent_hash == hash && d.stop_height.is_none())
            .collect::<Vec<_>>();
        delegates.sort_by_key(|d| d.delegation_hash.as_bytes().to_vec());
        let mut entries = vec![(vec![0], agent.view.deposit)];
        entries.extend(
            delegates
                .iter()
                .map(|d| (d.delegation_hash.as_bytes().to_vec(), d.amount)),
        );
        let allocations = split_exact(share, &entries)?;
        let mut owner = allocations[0];
        let mut outputs = Vec::new();
        for (d, amount) in delegates.into_iter().zip(allocations.into_iter().skip(1)) {
            let commission =
                mul_div_floor_ratio(amount, u128::from(agent.view.commission_bps), 10_000)?;
            owner = add(owner, commission)?;
            push_output(&mut outputs, d.owner, amount - commission)?;
        }
        push_output(&mut outputs, member.reward_address, owner)?;
        sort_outputs(&mut outputs);
        Ok(outputs)
    }
    pub(super) fn project(&self, height: u64, time: u64, parent: NulsHash) -> Result<Projection> {
        let chain = self
            .context
            .ok_or_else(|| bad("PoC signing context unbound"))?
            .chain_id;
        if height
            != self
                .state
                .last_height
                .checked_add(1)
                .ok_or_else(|| bad("PoC height overflow"))?
            || parent != self.state.last_hash
            || time < self.config.poc_config().genesis.start_time
            || time <= self.state.last_time
        {
            return Err(bad("PoC candidate parent/height/time mismatch"));
        }
        let mut state = self.state.clone();
        state.expire(height);
        let mut required = Vec::new();
        let old = state.round.clone();
        let (index, start) = if let Some(round) = &old {
            let view = self.round_view(&state, round);
            if time < view.end_time {
                (round.index, round.start)
            } else {
                required.extend(self.mark_misses(
                    &mut state,
                    round,
                    round.members.len(),
                    height,
                    chain,
                )?);
                self.close_history(&mut state, round)?;
                required.extend(self.due_reds(&mut state, height, view.end_time)?);
                state.produced.clear();
                state.accounted.clear();
                state.round_violations.clear();
                let members = self.member_set(&state, height)?;
                let width = (members.len() as u64 + u64::from(members.len() < 3))
                    .checked_mul(u64::from(self.config.packing_interval_secs))
                    .ok_or_else(|| bad("PoC round duration overflow"))?;
                let skipped = (time - view.end_time) / width;
                (
                    round
                        .index
                        .checked_add(1)
                        .and_then(|v| v.checked_add(skipped))
                        .ok_or_else(|| bad("PoC round index overflow"))?,
                    view.end_time
                        .checked_add(
                            skipped
                                .checked_mul(width)
                                .ok_or_else(|| bad("PoC time gap overflow"))?,
                        )
                        .ok_or_else(|| bad("PoC time gap overflow"))?,
                )
            }
        } else {
            let members = self.member_set(&state, height)?;
            let start = self.config.poc_config().genesis.start_time;
            let width = (members.len() as u64 + u64::from(members.len() < 3))
                * u64::from(self.config.packing_interval_secs);
            let skipped = (time - start) / width;
            (
                skipped,
                start
                    .checked_add(
                        skipped
                            .checked_mul(width)
                            .ok_or_else(|| bad("PoC gap overflow"))?,
                    )
                    .ok_or_else(|| bad("PoC gap overflow"))?,
            )
        };
        let round = if old.as_ref().is_some_and(|r| r.index == index) {
            old.unwrap()
        } else {
            Arc::new(self.make_round(&state, index, start, height)?)
        };
        let view = self.round_view(&state, &round);
        let slot = view
            .members
            .iter()
            .find(|m| {
                !self.disabled(&state, m)
                    && time >= m.pack_start_time
                    && time < m.pack_end_time
                    && state
                        .last_ordinal
                        .is_none_or(|ordinal| (index, m.packing_index) > ordinal)
            })
            .ok_or_else(|| bad("PoC timestamp has no unconsumed eligible slot"))?
            .packing_index;
        // Degraded mode for this header is derived before this block's new
        // penalties. Red cards affect subsequent slots/headers, not the past.
        required.extend(self.mark_misses(&mut state, &round, slot as usize, height, chain)?);
        required.extend(self.due_reds(&mut state, height, round.start)?);
        state.round = Some(round.clone());
        Ok(Projection {
            state,
            round,
            slot,
            view,
            required,
        })
    }
    pub(super) fn round_commitment(&self, preview: &Projection) -> [u8; 32] {
        let mut bytes = b"NULS-POC-ROUND-SNAPSHOT-V1".to_vec();
        preview.round.index.encode(&mut bytes);
        preview.round.start.encode(&mut bytes);
        preview.round.interval.encode(&mut bytes);
        u8::from(preview.view.degraded).encode(&mut bytes);
        for (member, outputs) in preview.view.members.iter().zip(&preview.round.rewards) {
            u8::from(member.genesis).encode(&mut bytes);
            u8::from(member.disabled).encode(&mut bytes);
            member.packing_address.encode(&mut bytes);
            member.reward_address.encode(&mut bytes);
            member.agent_hash.unwrap_or_default().encode(&mut bytes);
            bytes.extend_from_slice(&member.credit_ppm.to_le_bytes());
            member.weight.encode(&mut bytes);
            member.packing_index.encode(&mut bytes);
            member.pack_start_time.encode(&mut bytes);
            member.pack_end_time.encode(&mut bytes);
            for output in outputs {
                output.address.encode(&mut bytes);
                output.amount.encode(&mut bytes);
            }
        }
        digest32(&bytes)
    }
    pub(super) fn extension(&self, p: &Projection) -> Result<ConsensusBlockData> {
        Ok(ConsensusBlockData {
            poc_round_commitment: Some(self.round_commitment(p)),
            round_index: u32::try_from(p.round.index).map_err(bad)?,
            consensus_member_count: u16::try_from(p.round.members.len()).map_err(bad)?,
            round_start_time: p.round.start,
            slot_index_in_round: p.slot,
            aipow_compute_score: 0,
            aipow_service_multiplier_ppm: 0,
            pbft_commit_vote_count: 0,
            pbft_commit_quorum: 0,
            pbft_validator_set_id: 0,
        })
    }
    pub(super) fn check_header(&self, chain_id: u16, header: &BlockHeader) -> Result<Projection> {
        self.context(chain_id)?;
        let p = self.project(header.height, header.time, header.parent_hash)?;
        let e = self.extension(&p)?;
        let actual = &header.extension;
        if actual.round_index != e.round_index
            || actual.round_start_time != e.round_start_time
            || actual.consensus_member_count != e.consensus_member_count
            || actual.slot_index_in_round != e.slot_index_in_round
            || actual.seed != e.poc_round_commitment
            || actual.next_seed_hash.is_some()
            || actual.aipow_compute_score != 0
            || actual.aipow_service_multiplier_ppm != 0
            || actual.pbft_commit_vote_count != 0
            || actual.pbft_commit_quorum != 0
            || actual.pbft_validator_set_id != 0
        {
            return Err(bad("PoC header snapshot/slot/reserved metadata mismatch"));
        }
        Ok(p)
    }
    pub(super) fn coinbase(
        &self,
        chain: u16,
        height: u64,
        round: &Round,
        slot: u16,
        fees: u128,
    ) -> Result<Option<Transaction>> {
        let mut outputs = round.rewards[slot as usize].clone();
        push_output(
            &mut outputs,
            round.members[slot as usize].reward_address,
            fees,
        )?;
        sort_outputs(&mut outputs);
        if outputs.is_empty() {
            return Ok(None);
        }
        let unlock = height
            .checked_add(1000)
            .ok_or_else(|| bad("PoC reward lock overflow"))?;
        Ok(Some(Transaction::coinbase_with_outputs_and_unlock_height(
            ChainId::new(chain).map_err(bad)?,
            outputs,
            height,
            unlock,
            round.start,
        )))
    }
    pub(super) fn time_for_round(&self, round: &RoundInfo) -> Result<u64> {
        let interval = self
            .state
            .round
            .as_ref()
            .filter(|r| r.index == round.index)
            .map_or(u64::from(self.config.packing_interval_secs), |r| r.interval);
        let window = if round.member_count < 3 { 2 } else { 1 };
        let earliest = if round.packing_index == 0 {
            round.start_time
        } else {
            round
                .start_time
                .checked_add((u64::from(round.packing_index) + window - 1) * interval)
                .ok_or_else(|| bad("PoC slot timestamp overflow"))?
        };
        Ok(earliest.max(self.state.last_time.saturating_add(1)))
    }
}

pub(super) fn push_output(outputs: &mut Vec<CoinTo>, address: Address, amount: u128) -> Result<()> {
    if amount == 0 {
        return Ok(());
    }
    if let Some(output) = outputs.iter_mut().find(|o| o.address == address) {
        output.amount = add(output.amount, amount)?;
    } else {
        outputs.push(CoinTo { address, amount });
    }
    Ok(())
}
fn sort_outputs(outputs: &mut [CoinTo]) {
    outputs.sort_by_key(|o| o.address.as_bytes().to_vec());
}
