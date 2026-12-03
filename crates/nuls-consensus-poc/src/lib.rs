//! Independent deterministic Proof-of-Credit. The node/ledger atomically
//! applies the exact balance transitions authorized by this state machine.
use nuls_block::{Block, BlockHeader, BlockSigningContext};
use nuls_consensus::{
    calculate_block_reward_na, integer_sqrt_u128, mul_div_floor_ratio, mul_div_ratio,
    ConsensusBlockData, ConsensusConfig, ConsensusEngine, ConsensusEngineRegistry, ConsensusError,
    ConsensusForkChoiceWeight, ConsensusSafetyMode, ConsensusState, ConsensusStatus, ConsensusType,
    PackerInfo, PackingInfo, PenaltyReason, RoundInfo, POC_CONSENSUS_TX_TYPES,
};
use nuls_core::serialize::{write_var_bytes, NulsEncode, NulsReader};
use nuls_core::{Address, AddressType, Amount, ChainId, CryptoSuite, NulsHash};
use nuls_crypto::CryptoRegistry;
use nuls_module::{Module, ModuleContext, ModuleId};
use nuls_transaction::{CoinTo, PocTxDataV1, Transaction, TxType};
use sha3::{Digest, Sha3_256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;
mod application;
mod evidence;
mod model;
mod schedule;
pub use evidence::PocForkEvidence;
use model::*;
pub use model::{
    PocAgentStatus, PocAgentView, PocDelegationView, PocRoundMember, PocRoundSnapshot,
    POC_EVIDENCE_WINDOW_BLOCKS, POC_HISTORY_ROUNDS, POC_UNDO_HORIZON_BLOCKS,
};
pub type Result<T> = std::result::Result<T, ConsensusError>;
fn bad(message: impl ToString) -> ConsensusError {
    ConsensusError::BlockHeaderVerification(message.to_string())
}
fn add(a: u128, b: u128) -> Result<u128> {
    a.checked_add(b).ok_or_else(|| bad("PoC amount overflow"))
}

#[derive(Debug, Clone)]
pub struct PocConsensusEngine {
    config: ConsensusConfig,
    context: Option<BlockSigningContext>,
    state: State,
    undo: BTreeMap<u64, State>,
    lifecycle: ConsensusState,
    pending_evidence: HashMap<NulsHash, PocForkEvidence>,
}

impl PocConsensusEngine {
    pub fn new(config: ConsensusConfig) -> Result<Self> {
        if config.consensus_type != ConsensusType::Poc {
            return Err(bad(
                "PoC constructor cannot change a chain's consensus kind",
            ));
        }
        config.validate()?;
        if config.initial_member_count != 0 {
            return Err(bad(
                "PoC membership comes from genesis/registry; initial_member_count must be zero",
            ));
        }
        if config.coinbase_unlock_height != 1000 {
            return Err(bad("PoC v1 rewards require a 1000-block lock"));
        }
        Ok(Self {
            state: State::initial(&config),
            config,
            context: None,
            undo: BTreeMap::new(),
            lifecycle: ConsensusState::Initializing,
            pending_evidence: HashMap::new(),
        })
    }
    pub fn bind_signing_context(&mut self, context: BlockSigningContext) -> Result<()> {
        let initial = self.config.clone();
        self.bind_signing_context_for_profile(context, &initial)
    }
    pub fn bind_signing_context_for_profile(
        &mut self,
        context: BlockSigningContext,
        initial: &ConsensusConfig,
    ) -> Result<()> {
        if initial.consensus_type != ConsensusType::Poc
            || initial.poc_config().genesis != self.config.poc_config().genesis
            || initial.poc_genesis_commitment(context.chain_id.get())? != context.genesis_commitment
        {
            return Err(bad(
                "PoC signing context does not match initial committed genesis/profile",
            ));
        }
        if initial.poc_config().evidence_window_blocks
            != self.config.poc_config().evidence_window_blocks
        {
            return Err(bad("PoC evidence window changes require an explicit migration, not an in-place profile"));
        }
        if self.context.is_some_and(|old| old != context) {
            return Err(bad("cannot rebind PoC chain identity"));
        }
        self.context = Some(context);
        Ok(())
    }
    fn context(&self, chain_id: u16) -> Result<BlockSigningContext> {
        let context = self
            .context
            .ok_or_else(|| bad("PoC signing context must be explicitly bound"))?;
        if context.chain_id.get() != chain_id {
            return Err(bad("PoC chain id mismatch"));
        }
        Ok(context)
    }
    pub fn sync_chain_state_from(&mut self, source: &Self) -> Result<()> {
        if self.context != source.context
            || self.config.poc_config().genesis != source.config.poc_config().genesis
        {
            return Err(bad(
                "PoC profile sync cannot replace genesis or chain identity",
            ));
        }
        self.state = source.state.clone();
        self.undo = source.undo.clone();
        self.lifecycle = source.lifecycle;
        Ok(())
    }
    pub fn restore_confirmed_tip(&mut self, height: u64, hash: NulsHash) -> Result<()> {
        if self.state.last_height == height && self.state.last_hash == hash {
            return Ok(());
        }
        Err(bad(
            "PoC requires full replay; a height/hash is not consensus state",
        ))
    }
    pub fn replay_trusted_block(&mut self, c: u16, b: &Block) -> Result<()> {
        self.receive_block(c, b)
    }
    pub fn fresh_for_replay(&self) -> Result<Self> {
        Ok(Self {
            config: self.config.clone(),
            context: self.context,
            state: State::initial(&self.config),
            undo: BTreeMap::new(),
            lifecycle: self.lifecycle,
            pending_evidence: HashMap::new(),
        })
    }
    pub fn agent_deposit_bounds(&self) -> (u128, u128) {
        let p = self.config.poc_config();
        (p.agent_deposit_min, p.agent_deposit_max)
    }
    pub fn delegation_bounds(&self) -> (u128, u128) {
        let p = self.config.poc_config();
        (p.delegation_min, p.delegation_max)
    }
    pub fn commission_rate_bounds(&self) -> (u8, u8) {
        let p = self.config.poc_config();
        (p.commission_rate_min, p.commission_rate_max)
    }
    pub fn agents(&self) -> Vec<PocAgentView> {
        let mut result = self
            .state
            .agents
            .values()
            .map(|agent| {
                let mut v = agent.view.clone();
                if v.stop_height.is_none() {
                    v.status = if self.eligible(agent) {
                        PocAgentStatus::Active
                    } else {
                        PocAgentStatus::Waiting
                    };
                }
                v
            })
            .collect::<Vec<_>>();
        result.sort_by_key(|agent| agent.agent_hash.as_bytes().to_vec());
        result
    }
    pub fn delegations(&self) -> Vec<PocDelegationView> {
        let mut result = self
            .state
            .delegations
            .values()
            .map(|d| (**d).clone())
            .collect::<Vec<_>>();
        result.sort_by_key(|d| d.delegation_hash.as_bytes().to_vec());
        result
    }
    pub fn round_snapshot(&self) -> Option<PocRoundSnapshot> {
        self.state
            .round
            .as_ref()
            .map(|r| self.round_view(&self.state, r))
            .or_else(|| {
                self.project(
                    self.state.last_height.saturating_add(1),
                    self.config.poc_config().genesis.start_time,
                    self.state.last_hash,
                )
                .ok()
                .map(|p| p.view)
            })
    }
    pub fn expected_block_proposer_for_parent(
        &self,
        c: u16,
        h: u64,
        t: u64,
        parent: NulsHash,
    ) -> Result<Address> {
        self.context(c)?;
        let p = self.project(h, t, parent)?;
        Ok(p.round.members[p.slot as usize].packing_address)
    }
    pub fn should_pack_for_parent(
        &self,
        c: u16,
        h: u64,
        t: u64,
        parent: NulsHash,
    ) -> Result<Option<PackingInfo>> {
        self.context(c)?;
        if !matches!(
            self.lifecycle,
            ConsensusState::Running | ConsensusState::Degraded
        ) {
            return Ok(None);
        }
        let p = match self.project(h, t, parent) {
            Ok(p) => p,
            Err(_) => return Ok(None),
        };
        let view = &p.view;
        let m = &view.members[p.slot as usize];
        if self.config.local_packing_address != Some(m.packing_address) {
            return Ok(None);
        }
        Ok(Some(PackingInfo {
            packing_address: m.packing_address,
            pack_start_time: m.pack_start_time,
            pack_end_time: m.pack_end_time,
            round: RoundInfo {
                index: view.round_index,
                start_time: view.start_time,
                end_time: view.end_time,
                member_count: view.members.len() as u16,
                packing_index: p.slot,
                consensus_type: ConsensusType::Poc,
            },
        }))
    }
    pub fn build_block_extension_for_parent(
        &self,
        h: u64,
        t: u64,
        parent: NulsHash,
    ) -> Result<ConsensusBlockData> {
        let p = self.project(h, t, parent)?;
        self.extension(&p)
    }
    pub fn build_system_transactions_for_parent(
        &self,
        c: u16,
        h: u64,
        t: u64,
        parent: NulsHash,
    ) -> Result<Vec<Transaction>> {
        self.context(c)?;
        let mut p = self.project(h, t, parent)?;
        let mut evidence = self.pending_evidence.iter().collect::<Vec<_>>();
        evidence.sort_by_key(|(hash, _)| hash.as_bytes().to_vec());
        let mut count = 0;
        for (_, proof) in evidence {
            if let Ok(data) = self.fork_yellow(proof, &p.state) {
                self.apply_fork_yellow(&mut p.state, &data, h)?;
                p.required.push(
                    Transaction::poc_system(ChainId::new(c).map_err(bad)?, data, p.round.start)
                        .map_err(bad)?,
                );
                count += 1;
                if count == model::MAX_POC_EVIDENCE_PER_BLOCK {
                    break;
                }
            }
        }
        p.required
            .extend(self.due_reds(&mut p.state, h, p.round.start)?);
        Ok(p.required)
    }
    pub fn build_coinbase_for_parent(
        &self,
        c: u16,
        h: u64,
        t: u64,
        fees: u128,
        parent: NulsHash,
    ) -> Result<Option<Transaction>> {
        self.context(c)?;
        let p = self.project(h, t, parent)?;
        self.coinbase(c, h, &p.round, p.slot, fees)
    }
    pub fn verify_block_proposer_for_parent(
        &self,
        context: &BlockSigningContext,
        header: &BlockHeader,
    ) -> Result<()> {
        if Some(*context) != self.context {
            return Err(bad("PoC proposer context mismatch"));
        }
        let p = self.check_header(context.chain_id.get(), header)?;
        if header
            .signature
            .as_ref()
            .is_none_or(|sig| sig.suite != CryptoSuite::PqHigh)
        {
            return Err(bad("PoC requires PqHigh proposer signature"));
        }
        header
            .verify_proposer_signature(
                context,
                &p.round.members[p.slot as usize].packing_address,
                &CryptoRegistry::new(),
            )
            .map_err(bad)
    }
    pub fn preview_unsigned_block(&self, c: u16, b: &Block, expected: Address) -> Result<Self> {
        if b.header.signature.is_some() {
            return Err(bad("unsigned PoC preview received a signed header"));
        }
        if self.expected_block_proposer_for_parent(
            c,
            b.header.height,
            b.header.time,
            b.header.parent_hash,
        )? != expected
        {
            return Err(bad("wrong scheduled PoC packing address"));
        }
        let mut result = self.clone();
        result.apply_block(c, b, false)?;
        Ok(result)
    }
    pub fn register_with_registry(registry: &mut ConsensusEngineRegistry) {
        registry.replace(ConsensusType::Poc, |c| Ok(Box::new(Self::new(c.clone())?)));
    }
}
pub fn register_with_registry(r: &mut ConsensusEngineRegistry) {
    PocConsensusEngine::register_with_registry(r);
}
impl Module for PocConsensusEngine {
    fn id(&self) -> ModuleId {
        ModuleId::Consensus
    }
    fn name(&self) -> &str {
        "consensus-poc"
    }
    fn dependencies(&self) -> Vec<ModuleId> {
        vec![
            ModuleId::Storage,
            ModuleId::Ledger,
            ModuleId::Block,
            ModuleId::Transaction,
            ModuleId::Network,
        ]
    }
    fn init(&mut self, _: &ModuleContext) -> nuls_module::Result<()> {
        self.lifecycle = ConsensusState::Syncing;
        Ok(())
    }
    fn start(&mut self, _: &ModuleContext) -> nuls_module::Result<()> {
        self.lifecycle = ConsensusState::Running;
        Ok(())
    }
    fn stop(&mut self) -> nuls_module::Result<()> {
        self.lifecycle = ConsensusState::Stopped;
        Ok(())
    }
}
impl ConsensusEngine for PocConsensusEngine {
    fn consensus_type(&self) -> ConsensusType {
        ConsensusType::Poc
    }
    fn should_pack(&self, c: u16, h: u64, t: u64) -> Result<Option<PackingInfo>> {
        self.should_pack_for_parent(c, h, t, self.state.last_hash)
    }
    fn build_block_extension(&self, _: u16, h: u64, t: u64) -> Result<ConsensusBlockData> {
        self.build_block_extension_for_parent(h, t, self.state.last_hash)
    }
    fn build_coinbase(
        &self,
        c: u16,
        h: u64,
        r: &RoundInfo,
        f: Amount,
    ) -> Result<Option<Transaction>> {
        self.build_coinbase_for_parent(c, h, self.time_for_round(r)?, f, self.state.last_hash)
    }
    fn build_system_transactions(&self, c: u16, h: u64, r: &RoundInfo) -> Result<Vec<Transaction>> {
        self.build_system_transactions_for_parent(
            c,
            h,
            self.time_for_round(r)?,
            self.state.last_hash,
        )
    }
    fn get_system_tx_types(&self, _: u64) -> Vec<u16> {
        POC_CONSENSUS_TX_TYPES.to_vec()
    }
    fn verify_block_header(&self, c: u16, h: &BlockHeader) -> Result<()> {
        self.check_header(c, h).map(|_| ())
    }
    fn fork_choice_weight(&self, _: u16, b: &Block) -> Result<ConsensusForkChoiceWeight> {
        let ctx = self
            .state
            .contexts
            .get(&b.header.height)
            .ok_or_else(|| bad("PoC fork score requires validated context"))?;
        if ctx.parent != b.header.parent_hash {
            return Err(bad("PoC fork-score parent mismatch"));
        }
        Ok(ConsensusForkChoiceWeight::unit())
    }
    fn receive_block(&mut self, c: u16, b: &Block) -> Result<()> {
        self.apply_block(c, b, true)
    }
    fn rollback_block(&mut self, _: u16, b: &Block) -> Result<()> {
        if self.state.last_height != b.header.height || self.state.last_hash != b.hash() {
            return Err(bad("PoC rollback must remove exact tip"));
        }
        self.state = self
            .undo
            .remove(&b.header.height)
            .ok_or_else(|| bad("PoC rollback beyond undo horizon"))?;
        self.pending_evidence.clear();
        Ok(())
    }
    fn get_current_round(&self) -> Result<RoundInfo> {
        if let Some(r) = self.round_snapshot() {
            Ok(RoundInfo {
                index: r.round_index,
                start_time: r.start_time,
                end_time: r.end_time,
                member_count: r.members.len() as u16,
                packing_index: 0,
                consensus_type: ConsensusType::Poc,
            })
        } else {
            Ok(RoundInfo {
                index: 0,
                start_time: self.config.poc_config().genesis.start_time,
                end_time: self.config.poc_config().genesis.start_time,
                member_count: 0,
                packing_index: 0,
                consensus_type: ConsensusType::Poc,
            })
        }
    }
    fn get_packer_info(&self) -> Result<Option<PackerInfo>> {
        Ok(self
            .round_snapshot()
            .and_then(|round| {
                round.members.into_iter().find(|member| {
                    Some(member.packing_address) == self.config.local_packing_address
                        && !member.disabled
                })
            })
            .map(|member| PackerInfo {
                packing_address: member.packing_address,
                pack_start_time: member.pack_start_time,
                pack_end_time: member.pack_end_time,
            }))
    }
    fn get_consensus_status(&self) -> Result<ConsensusStatus> {
        let r = self.get_current_round()?;
        let count = self.round_snapshot().map_or(0, |r| {
            r.members.iter().filter(|member| !member.disabled).count() as u16
        });
        let d = count < 3;
        Ok(ConsensusStatus {
            consensus_type: ConsensusType::Poc,
            state: if self.lifecycle == ConsensusState::Running && count == 0 {
                ConsensusState::SafeHalted
            } else if self.lifecycle == ConsensusState::Running && d {
                ConsensusState::Degraded
            } else {
                self.lifecycle
            },
            current_round: r.clone(),
            active_member_count: count,
            safety_mode: if count == 0 {
                ConsensusSafetyMode::SafeHalt
            } else if d {
                ConsensusSafetyMode::Degraded
            } else {
                ConsensusSafetyMode::Normal
            },
            last_confirmed_height: self.state.last_height,
            last_confirmed_hash: self.state.last_hash,
        })
    }
    fn report_yellow_card(
        &mut self,
        _: u16,
        _: &Address,
        _: u64,
        _: PenaltyReason,
    ) -> Result<Option<Transaction>> {
        Err(bad("PoC missed slots derive from committed rounds"))
    }
    fn report_red_card(
        &mut self,
        _: u16,
        _: &Address,
        _: u64,
        _: PenaltyReason,
    ) -> Result<Option<Transaction>> {
        Err(bad(
            "PoC red cards require deterministic state or signed header evidence",
        ))
    }
    fn consensus_specific_tx_types(&self) -> Vec<u16> {
        POC_CONSENSUS_TX_TYPES.to_vec()
    }
}
#[cfg(test)]
mod tests;
