use super::*;
use nuls_transaction::poc::MAX_POC_EVIDENCE_BYTES;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PocForkEvidence {
    pub first: BlockHeader,
    pub second: BlockHeader,
}
impl PocForkEvidence {
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        if self.first.hash() == self.second.hash() {
            return Err(bad("PoC evidence requires different header hashes"));
        }
        let (first, second) = if self.first.hash().as_bytes() < self.second.hash().as_bytes() {
            (&self.first, &self.second)
        } else {
            (&self.second, &self.first)
        };
        let mut bytes = b"POCF1".to_vec();
        write_var_bytes(&mut bytes, &first.to_bytes());
        write_var_bytes(&mut bytes, &second.to_bytes());
        if bytes.len() > MAX_POC_EVIDENCE_BYTES {
            return Err(bad("PoC fork evidence exceeds wire limit"));
        }
        Ok(bytes)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_POC_EVIDENCE_BYTES {
            return Err(bad("PoC evidence size limit"));
        }
        let mut reader = NulsReader::new(bytes);
        let magic: [u8; 5] = reader.read_array().map_err(bad)?;
        if &magic != b"POCF1" {
            return Err(bad("unsupported PoC evidence version"));
        }
        let read_header = |bytes: Vec<u8>| -> Result<BlockHeader> {
            let header = BlockHeader::from_bytes(&bytes).map_err(bad)?;
            if header.to_bytes() != bytes {
                return Err(bad("noncanonical PoC evidence header"));
            }
            Ok(header)
        };
        let first = read_header(reader.read_var_bytes(MAX_POC_EVIDENCE_BYTES).map_err(bad)?)?;
        let second = read_header(reader.read_var_bytes(MAX_POC_EVIDENCE_BYTES).map_err(bad)?)?;
        let evidence = Self { first, second };
        if !reader.is_finished() || evidence.to_bytes()?.as_slice() != bytes {
            return Err(bad("PoC evidence must use canonical header order"));
        }
        Ok(evidence)
    }
    pub fn id(&self) -> Result<NulsHash> {
        Ok(NulsHash::digest(self.to_bytes()?))
    }
}

impl PocConsensusEngine {
    fn evidence_context<'a>(
        &self,
        proof: &PocForkEvidence,
        state: &'a State,
    ) -> Result<&'a HeaderContext> {
        if proof.first.height != proof.second.height || proof.first.hash() == proof.second.hash() {
            return Err(bad("PoC conflicting headers must share height"));
        }
        let ctx = state
            .contexts
            .get(&proof.first.height)
            .ok_or_else(|| bad("PoC evidence context is unknown or expired"))?;
        if state.last_height.saturating_add(1) > ctx.evidence_expires_at
            || state
                .round
                .as_ref()
                .is_some_and(|round| round.index.saturating_sub(ctx.round) >= 100)
        {
            return Err(bad("PoC evidence expired"));
        }
        let context = self
            .context
            .ok_or_else(|| bad("PoC evidence chain context unbound"))?;
        for header in [&proof.first, &proof.second] {
            let e = &header.extension;
            if header.parent_hash != ctx.parent
                || header.time <= ctx.parent_time
                || header.time < ctx.window_start
                || header.time >= ctx.window_end
                || e.round_index != u32::try_from(ctx.round).map_err(bad)?
                || e.round_start_time != ctx.start
                || e.consensus_member_count != ctx.members
                || e.slot_index_in_round != ctx.slot
                || e.seed != Some(ctx.commitment)
                || e.next_seed_hash.is_some()
                || e.aipow_compute_score != 0
                || e.aipow_service_multiplier_ppm != 0
                || e.pbft_commit_vote_count != 0
                || e.pbft_commit_quorum != 0
                || e.pbft_validator_set_id != 0
                || header
                    .signature
                    .as_ref()
                    .is_none_or(|signature| signature.suite != CryptoSuite::PqHigh)
            {
                return Err(bad(
                    "PoC evidence header does not match its historical canonical slot",
                ));
            }
            header
                .verify_proposer_signature(&context, &ctx.packing, &CryptoRegistry::new())
                .map_err(bad)?;
        }
        Ok(ctx)
    }
    pub fn queue_equivocation_evidence(&mut self, proof: PocForkEvidence) -> Result<NulsHash> {
        self.prune_pending_evidence();
        self.fork_yellow(&proof, &self.state)?;
        let id = proof.id()?;
        if self.pending_evidence.len() >= 64 && !self.pending_evidence.contains_key(&id) {
            return Err(bad("PoC pending evidence capacity reached"));
        }
        self.pending_evidence.insert(id, proof);
        Ok(id)
    }
    pub(super) fn prune_pending_evidence(&mut self) {
        let valid = self
            .pending_evidence
            .iter()
            .filter_map(|(id, proof)| self.fork_yellow(proof, &self.state).ok().map(|_| *id))
            .collect::<HashSet<_>>();
        self.pending_evidence.retain(|id, _| valid.contains(id));
    }
    pub fn submit_fork_evidence(
        &mut self,
        first: BlockHeader,
        second: BlockHeader,
    ) -> Result<NulsHash> {
        self.queue_equivocation_evidence(PocForkEvidence { first, second })
    }
    pub fn queue_fork_evidence(&mut self, bytes: &[u8]) -> Result<NulsHash> {
        self.queue_equivocation_evidence(PocForkEvidence::decode(bytes)?)
    }
    pub(super) fn fork_yellow(
        &self,
        proof: &PocForkEvidence,
        state: &State,
    ) -> Result<PocTxDataV1> {
        let ctx = self.evidence_context(proof, state)?;
        let hash = ctx
            .agent
            .ok_or_else(|| bad("unstaked bootstrap header has no agent bond to punish"))?;
        if !state.agents.contains_key(&hash) {
            return Err(bad("PoC evidence agent has fully retired"));
        }
        if state.seen_evidence.contains_key(&proof.id()?)
            || state
                .forks
                .get(&hash)
                .is_some_and(|rounds| rounds.contains(&ctx.round))
        {
            return Err(bad("duplicate PoC fork evidence for the same agent/round"));
        }
        Ok(PocTxDataV1::YellowCard {
            agent_hash: hash,
            round_index: ctx.round,
            slot_start: ctx.window_start,
            reference_height: ctx.height,
            evidence: proof.to_bytes()?,
        })
    }
    pub(super) fn apply_fork_yellow(
        &self,
        state: &mut State,
        data: &PocTxDataV1,
        height: u64,
    ) -> Result<()> {
        let PocTxDataV1::YellowCard {
            agent_hash,
            round_index,
            evidence,
            ..
        } = data
        else {
            return Err(bad("not a PoC fork-evidence record"));
        };
        let proof = PocForkEvidence::decode(evidence)?;
        if self.fork_yellow(&proof, state)? != *data {
            return Err(bad("PoC evidence fields mismatch"));
        }
        Arc::make_mut(&mut state.seen_evidence).insert(proof.id()?, height);
        Arc::make_mut(&mut state.forks)
            .entry(*agent_hash)
            .or_default()
            .insert(*round_index);
        state.agent_mut(*agent_hash)?.last_fork_evidence = Some(Arc::new(evidence.clone()));
        if state
            .round
            .as_ref()
            .is_some_and(|round| round.index == *round_index)
        {
            *state.round_violations.entry(*agent_hash).or_default() += 1;
        } else {
            let history = Arc::make_mut(&mut state.history)
                .iter_mut()
                .find(|history| history.index == *round_index)
                .ok_or_else(|| bad("PoC evidence round is outside retained credit history"))?;
            let stats = history
                .stats
                .get_mut(agent_hash)
                .ok_or_else(|| bad("PoC evidence agent was not in historical round"))?;
            stats.violations = stats
                .violations
                .checked_add(1)
                .ok_or_else(|| bad("PoC violation counter overflow"))?;
        }
        Ok(())
    }
}
