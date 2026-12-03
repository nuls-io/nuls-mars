//! PoC-specific configuration and genesis binding. PBFT admission is unrelated.
use super::*;
use nuls_consensus::{
    PocGenesisAgent, PocGenesisAllocation, PocGenesisConfig, PocSlashDestination,
};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PocGenesisAllocationNodeConfig {
    pub address: String,
    #[serde(deserialize_with = "deserialize_u128")]
    pub amount: u128,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PocGenesisAgentNodeConfig {
    pub agent_hash: String,
    pub owner: String,
    pub packing_address: String,
    pub reward_address: String,
    #[serde(deserialize_with = "deserialize_u128")]
    pub deposit: u128,
    pub commission_bps: u16,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PocGenesisNodeConfig {
    pub start_time: u64,
    pub validators: Vec<String>,
    pub max_height: u64,
    pub require_stake: bool,
    pub allocations: Vec<PocGenesisAllocationNodeConfig>,
    #[serde(default)]
    pub agents: Vec<PocGenesisAgentNodeConfig>,
}

fn address(value: &str, field: &str) -> NodeResult<Address> {
    let bytes =
        decode_hex(value).map_err(|error| NodeError::InvalidConfig(format!("{field}: {error}")))?;
    let parsed = Address::try_from_slice(&bytes)
        .map_err(|error| NodeError::InvalidConfig(format!("{field}: {error}")))?;
    if hex_lower(parsed.as_bytes()) != value {
        return Err(NodeError::InvalidConfig(format!(
            "{field} must use canonical lowercase address hex"
        )));
    }
    Ok(parsed)
}

pub(super) fn apply_extended_poc_config(
    target: &mut PocConsensusConfig,
    config: &PocNodeConfig,
) -> NodeResult<()> {
    if let Some(value) = config.activation_delegation_min {
        target.activation_delegation_min = value;
    }
    if let Some(value) = config.stop_agent_lock_blocks {
        target.stop_agent_lock_blocks = value;
    }
    if let Some(value) = config.reduce_deposit_lock_blocks {
        target.reduce_deposit_lock_blocks = value;
    }
    if let Some(value) = config.cancel_delegation_lock_blocks {
        target.cancel_delegation_lock_blocks = value;
    }
    if let Some(value) = config.max_agents {
        target.max_agents = value;
    }
    if let Some(value) = config.max_delegations {
        target.max_delegations = value;
    }
    if let Some(value) = config.max_round_members {
        target.max_round_members = value;
    }
    if let Some(value) = config.evidence_window_blocks {
        target.evidence_window_blocks = value;
    }
    if let Some(value) = &config.red_card_destination {
        target.red_card_destination = if value == "burn" {
            PocSlashDestination::Burn
        } else {
            PocSlashDestination::Governance(address(value, "consensus.poc.red_card_destination")?)
        };
    }
    if let Some(genesis) = &config.genesis {
        target.genesis = PocGenesisConfig {
            start_time: genesis.start_time,
            validators: genesis
                .validators
                .iter()
                .map(|v| address(v, "PoC genesis validator"))
                .collect::<NodeResult<_>>()?,
            max_height: genesis.max_height,
            require_stake: genesis.require_stake,
            allocations: genesis
                .allocations
                .iter()
                .map(|entry| {
                    Ok(PocGenesisAllocation {
                        address: address(&entry.address, "PoC genesis allocation")?,
                        amount: entry.amount,
                    })
                })
                .collect::<NodeResult<_>>()?,
            agents: genesis
                .agents
                .iter()
                .map(|entry| {
                    let bytes = decode_hex(&entry.agent_hash)
                        .map_err(|error| NodeError::InvalidConfig(error.to_owned()))?;
                    let hash: [u8; NulsHash::LENGTH] = bytes.try_into().map_err(|_| {
                        NodeError::InvalidConfig(
                            "PoC genesis agent hash must be 64 bytes".to_owned(),
                        )
                    })?;
                    if hex_lower(&hash) != entry.agent_hash {
                        return Err(NodeError::InvalidConfig(
                            "PoC genesis agent hash must be canonical lowercase hex".to_owned(),
                        ));
                    }
                    Ok(PocGenesisAgent {
                        agent_hash: NulsHash::from_bytes(hash),
                        owner: address(&entry.owner, "PoC genesis owner")?,
                        packing_address: address(&entry.packing_address, "PoC genesis packer")?,
                        reward_address: address(&entry.reward_address, "PoC genesis reward")?,
                        deposit: entry.deposit,
                        commission_bps: entry.commission_bps,
                    })
                })
                .collect::<NodeResult<_>>()?,
        };
    }
    Ok(())
}

impl NodeConfig {
    pub fn poc_genesis_commitment(&self) -> NodeResult<NulsHash> {
        if self
            .consensus
            .consensus_type
            .parse::<ConsensusType>()
            .map_err(|error| NodeError::InvalidConfig(error.to_string()))?
            != ConsensusType::Poc
        {
            return Err(NodeError::InvalidConfig(
                "PoC genesis validation requires a PoC chain".to_owned(),
            ));
        }
        let mut offline = self.clone();
        offline.production.enabled = false;
        let config = offline.to_consensus_config()?;
        let poc = config.poc_config();
        poc.genesis
            .validate_ready(self.global.chain_id, &poc)
            .map_err(|error| NodeError::InvalidConfig(error.to_string()))?;
        config
            .poc_genesis_commitment(self.global.chain_id)
            .map_err(|error| NodeError::InvalidConfig(error.to_string()))
    }

    pub(super) fn validate_poc_genesis_binding(&self, config: &ConsensusConfig) -> NodeResult<()> {
        if config.consensus_type != ConsensusType::Poc {
            return Ok(());
        }
        if self.sync.is_execution_light() {
            return Err(NodeError::InvalidConfig("PoC execution_light requires a proof-bound credit/round registry snapshot; use full history replay for this profile".to_owned()));
        }
        let source = self.consensus.poc.as_ref().ok_or_else(|| {
            NodeError::InvalidConfig(
                "PoC requires an explicit consensus.poc policy and genesis descriptor".to_owned(),
            )
        })?;
        if source.genesis.is_none() {
            return Err(NodeError::InvalidConfig("PoC requires explicit consensus.poc.genesis; network seed nodes never grant consensus authority".to_owned()));
        }
        let poc = config.poc_config();
        if config.initial_member_count != 0 {
            return Err(NodeError::InvalidConfig("PoC initial_member_count must be zero; authenticated genesis and registered agents determine membership".to_owned()));
        }
        poc.genesis
            .validate_ready(self.global.chain_id, &poc)
            .map_err(|error| NodeError::InvalidConfig(error.to_string()))?;
        let expected = config
            .poc_genesis_commitment(self.global.chain_id)
            .map_err(|error| NodeError::InvalidConfig(error.to_string()))?;
        if expected != self.genesis_commitment()? {
            return Err(NodeError::InvalidConfig(format!(
                "PoC genesis descriptor commitment mismatch: expected {}",
                hex_lower(expected.as_bytes())
            )));
        }
        if self.production.enabled
            && (source.activation_delegation_min.is_none()
                || source.stop_agent_lock_blocks.is_none()
                || source.reduce_deposit_lock_blocks.is_none()
                || source.cancel_delegation_lock_blocks.is_none()
                || source.red_card_destination.is_none()
                || source.evidence_window_blocks.is_none())
        {
            return Err(NodeError::InvalidConfig("PoC producing nodes require explicit activation, unlock-delay and red-card destination policy".to_owned()));
        }
        Ok(())
    }

    pub(super) fn validate_poc_profile_genesis(&self, target: &ConsensusConfig) -> NodeResult<()> {
        if target.consensus_type != ConsensusType::Poc {
            return Ok(());
        }
        let source = self.to_consensus_config()?;
        let source_genesis = source
            .poc_config()
            .genesis
            .commitment(self.global.chain_id)
            .map_err(|error| NodeError::InvalidConfig(error.to_string()))?;
        let target_genesis = target
            .poc_config()
            .genesis
            .commitment(self.global.chain_id)
            .map_err(|error| NodeError::InvalidConfig(error.to_string()))?;
        if source_genesis != target_genesis {
            return Err(NodeError::InvalidConfig("PoC profile upgrades cannot replace genesis allocations, bootstrap authorities or time origin".to_owned()));
        }
        let initial = source.poc_config();
        let next = target.poc_config();
        if initial.max_round_members != next.max_round_members
            || initial.evidence_window_blocks != next.evidence_window_blocks
        {
            return Err(NodeError::InvalidConfig("PoC v1 cannot change the round-member cap or evidence window through a profile upgrade; an explicit migration is required to preserve pending bond liability".to_owned()));
        }
        Ok(())
    }
}

impl NodeProfileEngine {
    pub(super) fn bind_poc_signing_context(
        &mut self,
        context: BlockSigningContext,
        initial: &ConsensusConfig,
    ) -> nuls_consensus::Result<()> {
        match self {
            Self::Poc(engine) => engine.bind_signing_context_for_profile(context, initial),
            _ => Ok(()),
        }
    }
}

impl NodeConsensusEngine {
    pub(super) fn fresh_poc_for_replay(&self) -> nuls_consensus::Result<Self> {
        match self {
            Self::Poc(engine) => Ok(Self::Poc(Box::new(engine.fresh_for_replay()?))),
            Self::ProtocolProfiles(profiles) => {
                let mut profiles = profiles.clone();
                for engine in profiles.engines.values_mut() {
                    match engine {
                        NodeProfileEngine::Poc(poc) => {
                            **poc = poc.fresh_for_replay()?;
                        }
                        _ => {
                            return Err(nuls_consensus::ConsensusError::InvalidConfig(
                                "PoC replay cannot cross consensus mechanisms".to_owned(),
                            ))
                        }
                    }
                }
                Ok(Self::ProtocolProfiles(profiles))
            }
            _ => Err(nuls_consensus::ConsensusError::InvalidConfig(
                "chain is not PoC".to_owned(),
            )),
        }
    }

    pub(super) fn queue_poc_fork_evidence(
        &mut self,
        bytes: &[u8],
    ) -> nuls_consensus::Result<NulsHash> {
        match self {
            Self::Poc(engine) => engine.queue_fork_evidence(bytes),
            Self::ProtocolProfiles(profiles) => {
                let next = profiles
                    .active_engine()?
                    .get_consensus_status()?
                    .last_confirmed_height
                    .checked_add(1)
                    .ok_or_else(|| {
                        nuls_consensus::ConsensusError::InvalidConfig(
                            "PoC height overflow".to_owned(),
                        )
                    })?;
                let version = profiles.profile_version_at(next)?;
                match profiles.engine_for_version_mut(version)? {
                    NodeProfileEngine::Poc(engine) => engine.queue_fork_evidence(bytes),
                    _ => Err(nuls_consensus::ConsensusError::InvalidConfig(
                        "chain is not PoC".to_owned(),
                    )),
                }
            }
            _ => Err(nuls_consensus::ConsensusError::InvalidConfig(
                "chain is not PoC".to_owned(),
            )),
        }
    }
    pub(super) fn poc_at(&self, height: u64) -> nuls_consensus::Result<&PocEngine> {
        match self {
            Self::Poc(engine) => Ok(engine),
            Self::ProtocolProfiles(profiles) => match profiles.engine_at(height)? {
                NodeProfileEngine::Poc(engine) => Ok(engine),
                _ => Err(nuls_consensus::ConsensusError::InvalidConfig(
                    "height is not PoC".to_owned(),
                )),
            },
            _ => Err(nuls_consensus::ConsensusError::InvalidConfig(
                "chain is not PoC".to_owned(),
            )),
        }
    }

    pub(super) fn coinbase_for_candidate(
        &self,
        chain_id: u16,
        height: u64,
        timestamp: u64,
        round: &nuls_consensus::RoundInfo,
        tx_fees: u128,
        parent: NulsHash,
    ) -> nuls_consensus::Result<Option<Transaction>> {
        match self.poc_at(height) {
            Ok(engine) => {
                engine.build_coinbase_for_parent(chain_id, height, timestamp, tx_fees, parent)
            }
            Err(_) => self.build_coinbase_for_parent(chain_id, height, round, tx_fees, parent),
        }
    }

    pub(super) fn system_transactions_for_candidate(
        &self,
        chain_id: u16,
        height: u64,
        timestamp: u64,
        round: &nuls_consensus::RoundInfo,
        parent: NulsHash,
    ) -> nuls_consensus::Result<Vec<Transaction>> {
        match self.poc_at(height) {
            Ok(engine) => {
                engine.build_system_transactions_for_parent(chain_id, height, timestamp, parent)
            }
            Err(_) => self.build_system_transactions(chain_id, height, round),
        }
    }

    pub(super) fn preview_poc_unsigned_block(
        &self,
        chain_id: u16,
        block: &Block,
        expected_packing_address: Address,
    ) -> nuls_consensus::Result<Self> {
        let mut result = self.clone();
        match &mut result {
            Self::Poc(engine) => {
                **engine =
                    engine.preview_unsigned_block(chain_id, block, expected_packing_address)?;
            }
            Self::ProtocolProfiles(profiles) => {
                let version = profiles.profile_version_at(block.header.height)?;
                match profiles.engine_for_version_mut(version)? {
                    NodeProfileEngine::Poc(engine) => {
                        **engine = engine.preview_unsigned_block(
                            chain_id,
                            block,
                            expected_packing_address,
                        )?;
                    }
                    _ => {
                        return Err(nuls_consensus::ConsensusError::InvalidConfig(
                            "unsigned preview is not PoC".to_owned(),
                        ))
                    }
                }
                profiles.synchronize_chain_state(version)?;
            }
            _ => {
                return Err(nuls_consensus::ConsensusError::InvalidConfig(
                    "unsigned preview is not PoC".to_owned(),
                ))
            }
        }
        Ok(result)
    }
    pub(super) fn bind_poc_signing_context(
        &mut self,
        context: BlockSigningContext,
        initial: &ConsensusConfig,
    ) -> nuls_consensus::Result<()> {
        match self {
            Self::Poc(engine) => engine.bind_signing_context_for_profile(context, initial),
            Self::ProtocolProfiles(profiles) => {
                for engine in profiles.engines.values_mut() {
                    engine.bind_poc_signing_context(context, initial)?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct PocChainExecutionConfig {
    chain_id: u16,
    base: ConsensusConfig,
    profiles: HashMap<ProtocolVersion, ConsensusConfig>,
}

impl PocChainExecutionConfig {
    pub(super) fn from_node_config(config: &NodeConfig) -> NodeResult<Option<Self>> {
        if config
            .consensus
            .consensus_type
            .parse::<ConsensusType>()
            .map_err(|error| NodeError::InvalidConfig(error.to_string()))?
            != ConsensusType::Poc
        {
            return Ok(None);
        }
        let base = config.to_consensus_config()?;
        config.validate_poc_genesis_binding(&base)?;
        let profiles = if config.protocol.enabled {
            config
                .protocol_consensus_profiles()?
                .into_iter()
                .map(|profile| (profile.profile.version, profile.consensus_config))
                .collect()
        } else {
            HashMap::new()
        };
        Ok(Some(Self {
            chain_id: config.global.chain_id,
            base,
            profiles,
        }))
    }
}

impl NodeChainStore {
    pub(super) fn initialize_poc_genesis_on<E: StorageEngine + ?Sized>(
        &self,
        engine: Arc<E>,
    ) -> NodeResult<()> {
        let Some(poc) = &self.poc else {
            return Ok(());
        };
        let ledger = Ledger::new_with_privacy_policy(
            engine,
            Arc::new(Mutex::new(DeterministicStateCommitment::new())),
            self.privacy_policy,
        )
        .with_poc_policy(poc.base.poc_config());
        self.with_ai_rental_ledger_policy(ledger)
            .initialize_poc_genesis(poc.chain_id, &poc.base)
            .map(|_| ())
            .map_err(|error| {
                NodeError::Storage(format!("PoC genesis initialization refused: {error}"))
            })
    }

    pub(super) fn with_poc_ledger_policy<E, C>(
        &self,
        ledger: Ledger<E, C>,
        height: u64,
    ) -> NodeResult<Ledger<E, C>>
    where
        E: StorageEngine + ?Sized,
        C: StateCommitment,
    {
        let Some(poc) = &self.poc else {
            return Ok(ledger);
        };
        let config = if poc.profiles.is_empty() {
            &poc.base
        } else {
            let guard = self
                .protocol_service
                .lock()
                .map_err(|_| NodeError::Storage("PoC protocol lock poisoned".to_owned()))?;
            let version = match guard.as_ref() {
                Some(protocol) => {
                    protocol
                        .profile_at_height(height)
                        .map_err(|error| NodeError::Storage(error.to_string()))?
                        .version
                }
                None => return Ok(ledger.with_poc_policy(poc.base.poc_config())),
            };
            poc.profiles.get(&version).ok_or_else(|| {
                NodeError::Storage(format!(
                    "missing PoC execution policy for profile {version}"
                ))
            })?
        };
        Ok(ledger.with_poc_policy(config.poc_config()))
    }
}

impl NodeBlockMessageHandler {
    pub(super) fn queue_poc_fork_proof(&self, bytes: &[u8]) -> NodeResult<NulsHash> {
        if self.chain_store.consensus_kind != ConsensusProfileKind::Poc {
            return Err(NodeError::InvalidConfig(
                "fork evidence requires an independent PoC chain".to_owned(),
            ));
        }
        if bytes.len() > nuls_transaction::poc::MAX_POC_EVIDENCE_BYTES {
            return Err(NodeError::InvalidConfig(
                "PoC fork evidence exceeds 64 KiB".to_owned(),
            ));
        }
        self.engine
            .lock()
            .map_err(|_| NodeError::Storage("PoC engine lock poisoned".to_owned()))?
            .queue_poc_fork_evidence(bytes)
            .map_err(|error| NodeError::InvalidConfig(format!("PoC fork proof refused: {error}")))
    }

    pub(super) fn observe_poc_header_conflict(&self, incoming: &BlockHeader) {
        if self.chain_store.consensus_kind != ConsensusProfileKind::Poc {
            return;
        }
        let Ok(Some(canonical)) = self.chain_store.block_by_height(incoming.height) else {
            return;
        };
        if canonical.header.hash() == incoming.hash()
            || canonical.header.parent_hash != incoming.parent_hash
        {
            return;
        }
        let proof = nuls_consensus_poc::PocForkEvidence {
            first: canonical.header,
            second: incoming.clone(),
        };
        let Ok(bytes) = proof.to_bytes() else {
            return;
        };
        // Different parents/slots or an invalid signer are ordinary rejected
        // evidence, not caller authority to penalize an agent. The engine
        // checks the retained historical duty and both signatures.
        if let Err(error) = self.queue_poc_fork_proof(&bytes) {
            log::debug!(target: "nuls-node", "PoC header conflict is not admissible evidence: {error}");
        }
    }

    pub(super) fn observe_cached_poc_header_conflicts(&self, height: u64) {
        if self.chain_store.consensus_kind != ConsensusProfileKind::Poc {
            return;
        }
        let headers = match self.orphan_pool.lock() {
            Ok(pool) => pool
                .by_hash
                .values()
                .filter(|entry| entry.block.header.height == height)
                .take(64)
                .map(|entry| entry.block.header.clone())
                .collect::<Vec<_>>(),
            Err(_) => return,
        };
        for header in headers {
            self.observe_poc_header_conflict(&header);
        }
    }

    pub(super) fn poc_engine_for_ancestor(
        &self,
        mut preview: NodeConsensusEngine,
        ancestor: u64,
    ) -> NetworkResult<NodeConsensusEngine> {
        let height = preview
            .get_consensus_status()
            .map_err(|error| NetworkError::InvalidCommand(error.to_string()))?
            .last_confirmed_height;
        if ancestor > height {
            return Err(NetworkError::InvalidCommand(
                "PoC candidate ancestor exceeds the canonical tip".to_owned(),
            ));
        }
        if height - ancestor > nuls_consensus_poc::POC_UNDO_HORIZON_BLOCKS {
            preview = preview
                .fresh_poc_for_replay()
                .map_err(|error| NetworkError::InvalidCommand(error.to_string()))?;
            for current in 1..=ancestor {
                let block = self
                    .chain_store
                    .block_by_height(current)
                    .map_err(|error| NetworkError::InvalidCommand(error.to_string()))?
                    .ok_or_else(|| {
                        NetworkError::InvalidCommand(format!(
                            "missing PoC cold replay block {current}"
                        ))
                    })?;
                self.verify_block_consensus_with_engine(&preview, &block)?;
                preview
                    .receive_block(self.chain_id, &block)
                    .map_err(|error| {
                        NetworkError::InvalidCommand(format!("PoC cold replay: {error}"))
                    })?;
            }
        } else if ancestor < height {
            for current in (ancestor + 1..=height).rev() {
                let block = self
                    .chain_store
                    .block_by_height(current)
                    .map_err(|error| NetworkError::InvalidCommand(error.to_string()))?
                    .ok_or_else(|| {
                        NetworkError::InvalidCommand(format!(
                            "missing PoC ancestor replay block {current}"
                        ))
                    })?;
                preview
                    .rollback_block(self.chain_id, &block)
                    .map_err(|error| {
                        NetworkError::InvalidCommand(format!("PoC ancestor undo: {error}"))
                    })?;
            }
        }
        Ok(preview)
    }

    pub(super) fn poc_candidate_path_score(
        &self,
        path: &NodeBlockCandidatePath,
    ) -> NetworkResult<NodeForkChoiceScore> {
        for block in &path.blocks {
            self.ensure_poc_live_time(block)?;
        }
        let source = self
            .engine
            .lock()
            .map_err(|_| NetworkError::Io("PoC engine lock poisoned".to_owned()))?
            .clone();
        let mut preview = self.poc_engine_for_ancestor(source, path.ancestor_height)?;
        let mut score = NodeForkChoiceScore {
            anchored_block_count: path.blocks.len() as u64,
            consensus_weight: 0,
        };
        for block in &path.blocks {
            self.verify_block_consensus_with_engine(&preview, block)?;
            preview
                .receive_block(self.chain_id, block)
                .map_err(|error| {
                    NetworkError::InvalidCommand(format!("PoC candidate replay: {error}"))
                })?;
            let weight = preview
                .fork_choice_weight(self.chain_id, block)
                .map_err(|error| NetworkError::InvalidCommand(error.to_string()))?
                .score;
            score.consensus_weight =
                score.consensus_weight.checked_add(weight).ok_or_else(|| {
                    NetworkError::InvalidCommand("PoC fork score overflow".to_owned())
                })?;
        }
        Ok(score)
    }
}
