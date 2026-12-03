//! Authenticated PoC genesis adapter; uses the consensus crate's unique hash.
use super::*;
use nuls_consensus::{
    ConsensusConfig, ConsensusType, PocGenesisAgent, PocGenesisAllocation, PocGenesisConfig,
    PocSlashDestination,
};
use nuls_core::Address;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PocGenesisAgentSpec {
    pub agent_hash: String,
    pub owner: String,
    pub packing_address: String,
    pub reward_address: String,
    pub deposit_na: String,
    pub commission_bps: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PocGenesisSpec {
    pub start_time: u64,
    pub validators: Vec<String>,
    pub max_height: u64,
    pub require_stake: bool,
    #[serde(default)]
    pub agents: Vec<PocGenesisAgentSpec>,
}

fn invalid(message: impl Into<String>) -> ChainBoxError {
    ChainBoxError::Invalid(message.into())
}
fn amount(value: &str) -> Result<u128> {
    let parsed = value
        .parse::<u128>()
        .map_err(|_| invalid("invalid PoC amount"))?;
    if parsed.to_string() != value {
        return Err(invalid("PoC amounts must be canonical integer strings"));
    }
    Ok(parsed)
}
fn bytes(value: &str) -> Result<Vec<u8>> {
    if value.len() % 2 != 0
        || !value
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return Err(invalid("PoC identities must use canonical lowercase hex"));
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let digit = |b: u8| if b <= b'9' { b - b'0' } else { b - b'a' + 10 };
            Ok((digit(pair[0]) << 4) | digit(pair[1]))
        })
        .collect()
}
fn address(value: &str) -> Result<Address> {
    Address::try_from_slice(&bytes(value)?).map_err(|e| invalid(e.to_string()))
}

impl ChainSpec {
    pub fn poc_consensus_config(&self) -> Result<ConsensusConfig> {
        if self.consensus.genesis != ConsensusKind::Poc {
            return Err(invalid("not a PoC chain"));
        }
        let spec = &self.economics.consensus.poc;
        let genesis = spec.genesis.as_ref().ok_or_else(|| invalid("PoC rendering requires an explicit genesis descriptor; network seeds do not confer consensus authority"))?;
        let mut config = ConsensusConfig::for_type(ConsensusType::Poc);
        config.packing_interval_secs = self.consensus.packing_interval_secs;
        config.coinbase_unlock_height = self.economics.issuance.coinbase_unlock_height;
        config.initial_member_count = 0;
        config.inflation.inflation_amount =
            amount(&self.economics.issuance.block_reward_per_period_na)?;
        config.inflation.deflation_ratio_ppm =
            self.economics.issuance.reduction.deflation_ratio_ppm();
        config.inflation.deflation_time_interval_secs =
            self.economics.issuance.reduction.interval_secs;
        let mut policy = config.poc_config();
        policy.agent_deposit_min = amount(&spec.agent_deposit_min_na)?;
        policy.agent_deposit_max = amount(&spec.agent_deposit_max_na)?;
        policy.delegation_min = amount(&spec.delegation_min_na)?;
        policy.delegation_max = amount(&spec.delegation_max_na)?;
        policy.commission_rate_min = spec.commission_rate_min;
        policy.commission_rate_max = spec.commission_rate_max;
        if let Some(value) = &spec.activation_delegation_min_na {
            policy.activation_delegation_min = amount(value)?;
        }
        if let Some(value) = spec.stop_agent_lock_blocks {
            policy.stop_agent_lock_blocks = value;
        }
        if let Some(value) = spec.reduce_deposit_lock_blocks {
            policy.reduce_deposit_lock_blocks = value;
        }
        if let Some(value) = spec.cancel_delegation_lock_blocks {
            policy.cancel_delegation_lock_blocks = value;
        }
        if let Some(value) = spec.max_agents {
            policy.max_agents = value;
        }
        if let Some(value) = spec.max_delegations {
            policy.max_delegations = value;
        }
        if let Some(value) = spec.max_round_members {
            policy.max_round_members = value;
        }
        if let Some(value) = spec.evidence_window_blocks {
            policy.evidence_window_blocks = value;
        }
        if let Some(value) = &spec.red_card_destination {
            policy.red_card_destination = if value == "burn" {
                PocSlashDestination::Burn
            } else {
                PocSlashDestination::Governance(address(value)?)
            };
        }
        let allocations = self
            .economics
            .genesis_allocations
            .iter()
            .map(|allocation| {
                Ok(PocGenesisAllocation {
                    address: address(&allocation.address)?,
                    amount: amount(&allocation.amount_na)?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let total = allocations
            .iter()
            .try_fold(0u128, |sum, allocation| sum.checked_add(allocation.amount))
            .ok_or_else(|| invalid("PoC genesis supply overflow"))?;
        if total != amount(&self.economics.issuance.initial_supply_na)? {
            return Err(invalid(
                "PoC initial supply must equal explicit genesis allocations",
            ));
        }
        policy.genesis = PocGenesisConfig {
            start_time: genesis.start_time,
            validators: genesis
                .validators
                .iter()
                .map(|s| address(s))
                .collect::<Result<_>>()?,
            max_height: genesis.max_height,
            require_stake: genesis.require_stake,
            allocations,
            agents: genesis
                .agents
                .iter()
                .map(|agent| {
                    let hash: [u8; NulsHash::LENGTH] = bytes(&agent.agent_hash)?
                        .try_into()
                        .map_err(|_| invalid("PoC agent hash must be 64 bytes"))?;
                    Ok(PocGenesisAgent {
                        agent_hash: NulsHash::from_bytes(hash),
                        owner: address(&agent.owner)?,
                        packing_address: address(&agent.packing_address)?,
                        reward_address: address(&agent.reward_address)?,
                        deposit: amount(&agent.deposit_na)?,
                        commission_bps: agent.commission_bps,
                    })
                })
                .collect::<Result<_>>()?,
        };
        config.poc = Some(policy);
        config
            .poc_config()
            .genesis
            .validate_ready(self.chain.chain_id, &config.poc_config())
            .map_err(|e| invalid(e.to_string()))?;
        config
            .poc_genesis_commitment(self.chain.chain_id)
            .map_err(|e| invalid(e.to_string()))?;
        Ok(config)
    }

    pub fn poc_genesis_commitment(&self) -> Result<String> {
        let hash = self
            .poc_consensus_config()?
            .poc_genesis_commitment(self.chain.chain_id)
            .map_err(|e| invalid(e.to_string()))?;
        Ok(hex_lower(hash.as_bytes()))
    }

    pub(super) fn render_poc_sections(&self, source: String) -> Result<String> {
        if self.consensus.genesis != ConsensusKind::Poc {
            return Ok(source);
        }
        let config = self.poc_consensus_config()?;
        let expected = hex_lower(
            config
                .poc_genesis_commitment(self.chain.chain_id)
                .map_err(|e| invalid(e.to_string()))?
                .as_bytes(),
        );
        if self.chain.genesis_commitment.as_deref() != Some(&expected) {
            return Err(invalid(format!(
                "PoC genesis commitment mismatch; expected {expected}"
            )));
        }
        let policy = config.poc_config();
        let mut document: toml::Value = source
            .parse()
            .map_err(|e: toml::de::Error| invalid(e.to_string()))?;
        let table = document
            .get_mut("consensus")
            .and_then(|value| value.get_mut("poc"))
            .and_then(toml::Value::as_table_mut)
            .ok_or_else(|| invalid("missing rendered PoC table"))?;
        table.insert(
            "activation_delegation_min".to_owned(),
            toml::Value::String(policy.activation_delegation_min.to_string()),
        );
        for (key, value) in [
            ("max_agents", u64::from(policy.max_agents)),
            ("max_delegations", u64::from(policy.max_delegations)),
            ("max_round_members", u64::from(policy.max_round_members)),
        ] {
            table.insert(key.to_owned(), toml::Value::Integer(value as i64));
        }
        for (key, value) in [
            ("stop_agent_lock_blocks", policy.stop_agent_lock_blocks),
            (
                "reduce_deposit_lock_blocks",
                policy.reduce_deposit_lock_blocks,
            ),
            (
                "cancel_delegation_lock_blocks",
                policy.cancel_delegation_lock_blocks,
            ),
            ("evidence_window_blocks", policy.evidence_window_blocks),
        ] {
            table.insert(
                key.to_owned(),
                toml::Value::Integer(
                    i64::try_from(value).map_err(|_| invalid("PoC delay is too large"))?,
                ),
            );
        }
        table.insert(
            "red_card_destination".to_owned(),
            toml::Value::String(match &policy.red_card_destination {
                PocSlashDestination::Burn => "burn".to_owned(),
                PocSlashDestination::Governance(address) => hex_lower(address.as_bytes()),
            }),
        );
        let genesis = serde_json::json!({"start_time":policy.genesis.start_time,"max_height":policy.genesis.max_height,
            "require_stake":policy.genesis.require_stake,"validators":policy.genesis.validators.iter().map(|v|hex_lower(v.as_bytes())).collect::<Vec<_>>(),
            "allocations":policy.genesis.allocations.iter().map(|v|serde_json::json!({"address":hex_lower(v.address.as_bytes()),"amount":v.amount.to_string()})).collect::<Vec<_>>(),
            "agents":policy.genesis.agents.iter().map(|v|serde_json::json!({"agent_hash":hex_lower(v.agent_hash.as_bytes()),"owner":hex_lower(v.owner.as_bytes()),
                "packing_address":hex_lower(v.packing_address.as_bytes()),"reward_address":hex_lower(v.reward_address.as_bytes()),"deposit":v.deposit.to_string(),"commission_bps":v.commission_bps})).collect::<Vec<_>>()});
        table.insert(
            "genesis".to_owned(),
            toml::Value::try_from(genesis).map_err(|e| invalid(e.to_string()))?,
        );
        toml::to_string_pretty(&document).map_err(Into::into)
    }
}
