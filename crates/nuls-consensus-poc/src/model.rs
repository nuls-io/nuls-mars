use super::*;

pub const POC_UNDO_HORIZON_BLOCKS: u64 = 128;
pub const POC_EVIDENCE_WINDOW_BLOCKS: u64 = 4096;
pub const POC_HISTORY_ROUNDS: usize = 100;
pub const MAX_POC_EVIDENCE_PER_BLOCK: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PocAgentStatus {
    Waiting,
    Active,
    Stopped,
    RedCarded,
}
impl PocAgentStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Waiting => "waiting",
            Self::Active => "active",
            Self::Stopped => "stopped",
            Self::RedCarded => "red_carded",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PocAgentView {
    pub agent_hash: NulsHash,
    pub owner: Address,
    pub packing_address: Address,
    pub reward_address: Address,
    pub deposit: u128,
    pub commission_bps: u16,
    pub total_delegation: u128,
    pub status: PocAgentStatus,
    pub credit_ppm: i64,
    pub yellow_count: u32,
    pub register_height: u64,
    pub stop_height: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PocDelegationView {
    pub delegation_hash: NulsHash,
    pub agent_hash: NulsHash,
    pub owner: Address,
    pub amount: u128,
    pub register_height: u64,
    pub stop_height: Option<u64>,
    pub unlock_height: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PocRoundMember {
    pub agent_hash: Option<NulsHash>,
    pub packing_address: Address,
    pub reward_address: Address,
    pub credit_ppm: i64,
    pub weight: u128,
    pub packing_index: u16,
    pub pack_start_time: u64,
    pub pack_end_time: u64,
    pub genesis: bool,
    pub disabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PocRoundSnapshot {
    pub round_index: u64,
    pub start_time: u64,
    pub end_time: u64,
    pub degraded: bool,
    pub members: Vec<PocRoundMember>,
}

#[derive(Debug, Clone)]
pub(super) struct Agent {
    pub view: PocAgentView,
    pub pending_bond: Vec<(u128, u64)>,
    pub last_fork_evidence: Option<Arc<Vec<u8>>>,
}

#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Stats {
    pub produced: u64,
    pub expected: u64,
    pub violations: u64,
}

#[derive(Debug, Clone)]
pub(super) struct History {
    pub index: u64,
    pub stats: HashMap<NulsHash, Stats>,
}

#[derive(Debug, Clone)]
pub(super) struct Round {
    pub index: u64,
    pub start: u64,
    pub interval: u64,
    pub members: Vec<PocRoundMember>,
    pub rewards: Vec<Vec<CoinTo>>,
}

#[derive(Debug, Clone)]
pub(super) struct HeaderContext {
    pub height: u64,
    pub parent: NulsHash,
    pub parent_time: u64,
    pub round: u64,
    pub start: u64,
    pub members: u16,
    pub slot: u16,
    pub window_start: u64,
    pub window_end: u64,
    pub packing: Address,
    pub agent: Option<NulsHash>,
    pub commitment: [u8; 32],
    pub evidence_expires_at: u64,
}

/// Arc-backed immutable map snapshots bound undo memory without recursively
/// cloning the engine or its undo history. Only touched maps/records copy.
#[derive(Debug, Clone)]
pub(super) struct State {
    pub agents: Arc<HashMap<NulsHash, Arc<Agent>>>,
    pub delegations: Arc<HashMap<NulsHash, Arc<PocDelegationView>>>,
    pub round: Option<Arc<Round>>,
    pub produced: BTreeSet<u16>,
    pub accounted: BTreeSet<u16>,
    pub round_violations: HashMap<NulsHash, u64>,
    pub history: Arc<VecDeque<History>>,
    pub contexts: Arc<BTreeMap<u64, HeaderContext>>,
    pub forks: Arc<HashMap<NulsHash, BTreeSet<u64>>>,
    pub seen_evidence: Arc<HashMap<NulsHash, u64>>,
    pub bootstrap_revoked: Arc<HashSet<Address>>,
    pub last_height: u64,
    pub last_hash: NulsHash,
    pub last_time: u64,
    pub last_ordinal: Option<(u64, u16)>,
}

impl State {
    pub fn initial(config: &ConsensusConfig) -> Self {
        let agents = config
            .poc_config()
            .genesis
            .agents
            .into_iter()
            .map(|agent| {
                let hash = agent.agent_hash;
                (
                    hash,
                    Arc::new(Agent {
                        view: PocAgentView {
                            agent_hash: hash,
                            owner: agent.owner,
                            packing_address: agent.packing_address,
                            reward_address: agent.reward_address,
                            deposit: agent.deposit,
                            commission_bps: agent.commission_bps,
                            total_delegation: 0,
                            status: PocAgentStatus::Waiting,
                            credit_ppm: 500_000,
                            yellow_count: 0,
                            register_height: 0,
                            stop_height: None,
                        },
                        pending_bond: Vec::new(),
                        last_fork_evidence: None,
                    }),
                )
            })
            .collect();
        Self {
            agents: Arc::new(agents),
            delegations: Arc::new(HashMap::new()),
            round: None,
            produced: BTreeSet::new(),
            accounted: BTreeSet::new(),
            round_violations: HashMap::new(),
            history: Arc::new(VecDeque::new()),
            contexts: Arc::new(BTreeMap::new()),
            forks: Arc::new(HashMap::new()),
            seen_evidence: Arc::new(HashMap::new()),
            bootstrap_revoked: Arc::new(HashSet::new()),
            last_height: 0,
            last_hash: NulsHash::default(),
            last_time: 0,
            last_ordinal: None,
        }
    }

    pub fn agent_mut(&mut self, hash: NulsHash) -> Result<&mut Agent> {
        let agent = Arc::make_mut(&mut self.agents)
            .get_mut(&hash)
            .ok_or_else(|| bad("unknown PoC agent"))?;
        Ok(Arc::make_mut(agent))
    }

    pub fn expire(&mut self, height: u64) {
        if self
            .agents
            .values()
            .any(|agent| agent.pending_bond.iter().any(|(_, end)| *end <= height))
        {
            for agent in Arc::make_mut(&mut self.agents).values_mut() {
                if agent.pending_bond.iter().any(|(_, end)| *end <= height) {
                    Arc::make_mut(agent)
                        .pending_bond
                        .retain(|(_, end)| *end > height);
                }
            }
        }
        if self
            .delegations
            .values()
            .any(|delegation| delegation.unlock_height.is_some_and(|end| end <= height))
        {
            Arc::make_mut(&mut self.delegations)
                .retain(|_, delegation| !delegation.unlock_height.is_some_and(|end| end <= height));
        }
        let mut protected = self
            .delegations
            .values()
            .map(|d| d.agent_hash)
            .collect::<HashSet<_>>();
        protected.extend(
            self.contexts
                .values()
                .filter(|context| context.evidence_expires_at >= height)
                .filter_map(|context| context.agent),
        );
        if let Some(round) = &self.round {
            protected.extend(round.members.iter().filter_map(|member| member.agent_hash));
        }
        let removable = |hash: &NulsHash, agent: &Arc<Agent>| {
            agent.view.stop_height.is_some()
                && agent.view.deposit == 0
                && agent.pending_bond.is_empty()
                && !protected.contains(hash)
        };
        if self
            .agents
            .iter()
            .any(|(hash, agent)| removable(hash, agent))
        {
            Arc::make_mut(&mut self.agents).retain(|hash, agent| !removable(hash, agent));
        }
    }
}
