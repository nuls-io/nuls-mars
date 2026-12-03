use super::*;
use nuls_core::serialize::write_var_u64;
use nuls_core::{AddressType, CryptoSuite};
use std::collections::HashSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PocSlashDestination {
    Burn,
    Governance(Address),
}

impl PocSlashDestination {
    pub fn address(&self) -> Option<Address> {
        match self {
            Self::Burn => None,
            Self::Governance(address) => Some(*address),
        }
    }
    pub(super) fn encode_canonical(&self, out: &mut Vec<u8>) {
        match self {
            Self::Burn => 0u8.encode(out),
            Self::Governance(address) => {
                1u8.encode(out);
                address.encode(out);
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PocGenesisAllocation {
    pub address: Address,
    pub amount: u128,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PocGenesisAgent {
    pub agent_hash: NulsHash,
    pub owner: Address,
    pub packing_address: Address,
    pub reward_address: Address,
    pub deposit: u128,
    pub commission_bps: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PocGenesisConfig {
    pub start_time: u64,
    pub validators: Vec<Address>,
    pub max_height: u64,
    pub require_stake: bool,
    pub allocations: Vec<PocGenesisAllocation>,
    pub agents: Vec<PocGenesisAgent>,
}

impl Default for PocGenesisConfig {
    fn default() -> Self {
        Self {
            start_time: 0,
            validators: Vec::new(),
            max_height: 86_400,
            require_stake: true,
            allocations: Vec::new(),
            agents: Vec::new(),
        }
    }
}

fn bad(message: &str) -> ConsensusError {
    ConsensusError::InvalidConfig(message.to_owned())
}

impl PocGenesisConfig {
    pub fn validate_shape(&self) -> Result<()> {
        if self.max_height == 0
            || self.max_height > 86_400
            || self.validators.len() > 1024
            || self.agents.len() > 1024
            || self.allocations.len() > 65_536
        {
            return Err(bad("PoC genesis size/max-height bound exceeded"));
        }
        if !self.validators.is_empty() && self.start_time == 0 {
            return Err(bad(
                "PoC genesis requires an explicit nonzero slot start time",
            ));
        }
        let mut validators = HashSet::new();
        for address in &self.validators {
            if address.address_type() != AddressType::External
                || address.crypto_suite() != CryptoSuite::PqHigh
                || !validators.insert(*address)
            {
                return Err(bad(
                    "PoC genesis validators must be unique PqHigh external addresses",
                ));
            }
        }
        let mut allocations = HashMap::new();
        for allocation in &self.allocations {
            if allocation.amount == 0
                || allocations
                    .insert(allocation.address, allocation.amount)
                    .is_some()
            {
                return Err(bad("PoC genesis allocations must be positive and unique"));
            }
        }
        let mut hashes = HashSet::new();
        let mut packers = HashSet::new();
        let mut owners = HashSet::new();
        let mut deposits = HashMap::new();
        for agent in &self.agents {
            if agent.agent_hash == NulsHash::default()
                || !hashes.insert(agent.agent_hash)
                || !packers.insert(agent.packing_address)
                || !owners.insert(agent.owner)
                || agent.deposit == 0
            {
                return Err(bad(
                    "PoC genesis agent identity/deposit is invalid or duplicated",
                ));
            }
            let total = deposits.entry(agent.owner).or_insert(0u128);
            *total = total
                .checked_add(agent.deposit)
                .ok_or_else(|| bad("PoC genesis deposit overflow"))?;
        }
        for (owner, deposits) in deposits {
            if allocations.get(&owner).copied().unwrap_or(0) < deposits {
                return Err(bad("PoC genesis agents lack matching owner allocations"));
            }
        }
        if self.require_stake
            && self
                .validators
                .iter()
                .any(|packing| !packers.contains(packing))
        {
            return Err(bad(
                "staked PoC genesis validator has no matching preallocated agent",
            ));
        }
        self.allocations
            .iter()
            .try_fold(0u128, |total, allocation| {
                total.checked_add(allocation.amount)
            })
            .ok_or_else(|| bad("PoC genesis supply overflow"))?;
        Ok(())
    }

    pub fn validate(&self, chain_id: u16, policy: &PocConsensusConfig) -> Result<()> {
        self.validate_shape()?;
        let valid_address = |address: &Address| {
            address.chain_id().get() == chain_id && address.crypto_suite() == CryptoSuite::PqHigh
        };
        if self
            .validators
            .iter()
            .any(|address| !valid_address(address))
            || self
                .allocations
                .iter()
                .any(|allocation| !valid_address(&allocation.address))
        {
            return Err(bad("PoC genesis address chain/suite mismatch"));
        }
        for agent in &self.agents {
            if !valid_address(&agent.owner)
                || !valid_address(&agent.packing_address)
                || !valid_address(&agent.reward_address)
                || agent.packing_address.address_type() != AddressType::External
                || agent.owner.address_type() != AddressType::External
                || agent.reward_address.address_type() != AddressType::External
                || agent.deposit < policy.agent_deposit_min
                || agent.deposit > policy.agent_deposit_max
                || agent.commission_bps < u16::from(policy.commission_rate_min) * 100
                || agent.commission_bps > u16::from(policy.commission_rate_max) * 100
                || agent.commission_bps % 100 != 0
            {
                return Err(bad(
                    "PoC genesis agent violates the committed staking policy",
                ));
            }
        }
        if self.agents.len() > usize::from(policy.max_agents)
            || self.validators.len() > usize::from(policy.max_round_members)
        {
            return Err(bad("PoC genesis exceeds committed registry/member bounds"));
        }
        if policy
            .red_card_destination
            .address()
            .as_ref()
            .is_some_and(|address| !valid_address(address))
        {
            return Err(bad("PoC slash destination chain/suite mismatch"));
        }
        Ok(())
    }

    pub(super) fn encode_canonical(&self, out: &mut Vec<u8>) {
        self.start_time.encode(out);
        self.max_height.encode(out);
        u8::from(self.require_stake).encode(out);
        let mut validators = self.validators.clone();
        validators.sort_by_key(|address| address.as_bytes().to_vec());
        write_var_u64(out, validators.len() as u64);
        for address in validators {
            address.encode(out);
        }
        let mut allocations = self.allocations.clone();
        allocations.sort_by_key(|allocation| allocation.address.as_bytes().to_vec());
        write_var_u64(out, allocations.len() as u64);
        for allocation in allocations {
            allocation.address.encode(out);
            allocation.amount.encode(out);
        }
        let mut agents = self.agents.clone();
        agents.sort_by_key(|agent| agent.agent_hash.as_bytes().to_vec());
        write_var_u64(out, agents.len() as u64);
        for agent in agents {
            agent.agent_hash.encode(out);
            agent.owner.encode(out);
            agent.packing_address.encode(out);
            agent.reward_address.encode(out);
            agent.deposit.encode(out);
            agent.commission_bps.encode(out);
        }
    }

    pub fn validate_ready(&self, chain_id: u16, policy: &PocConsensusConfig) -> Result<()> {
        self.validate(chain_id, policy)?;
        let ready_agent = self.agents.iter().any(|agent| {
            agent.deposit >= policy.agent_deposit_min && policy.activation_delegation_min == 0
        });
        if self.validators.is_empty() && !ready_agent {
            return Err(bad(
                "PoC genesis has neither eligible agents nor bootstrap validators",
            ));
        }
        if self.start_time == 0 {
            return Err(bad("PoC genesis requires an explicit nonzero slot start"));
        }
        Ok(())
    }

    /// Descriptor-only digest. Use ConsensusConfig::poc_genesis_commitment for
    /// the signing domain, which additionally binds every profile parameter.
    pub fn commitment(&self, chain_id: u16) -> Result<NulsHash> {
        self.validate_shape()?;
        let mut out = b"NULS-MARS-POC-GENESIS-DESCRIPTOR-V1".to_vec();
        chain_id.encode(&mut out);
        self.encode_canonical(&mut out);
        Ok(NulsHash::digest(out))
    }
}

impl ConsensusConfig {
    pub fn poc_genesis_commitment(&self, chain_id: u16) -> Result<NulsHash> {
        if self.consensus_type != ConsensusType::Poc {
            return Err(bad("not a PoC chain"));
        }
        self.validate()?;
        let policy = self.poc_config();
        policy.genesis.validate_ready(chain_id, &policy)?;
        let mut out = b"NULS-MARS-POC-GENESIS-PROFILE-V1".to_vec();
        chain_id.encode(&mut out);
        self.protocol_manifest_hash().encode(&mut out);
        Ok(NulsHash::digest(out))
    }
}

pub fn integer_sqrt_u128(value: u128) -> u128 {
    value.isqrt()
}

/// Exact quotient and remainder for amount*numerator/denominator, without an
/// overflowing intermediate product. Ratios are constrained to [0,1].
pub fn mul_div_ratio(amount: u128, numerator: u128, denominator: u128) -> Result<(u128, u128)> {
    if denominator == 0 || numerator > denominator {
        return Err(bad("invalid exact allocation ratio"));
    }
    let add = |remainder: u128, value: u128| -> (u128, u128) {
        if remainder >= denominator - value {
            (remainder - (denominator - value), 1)
        } else {
            (remainder + value, 0)
        }
    };
    let mut quotient = 0u128;
    let mut remainder = 0u128;
    for bit in (0..128).rev() {
        let (next, carry) = add(remainder, remainder);
        remainder = next;
        quotient = quotient
            .checked_mul(2)
            .and_then(|q| q.checked_add(carry))
            .ok_or_else(|| bad("allocation quotient overflow"))?;
        if (amount >> bit) & 1 != 0 {
            let (next, carry) = add(remainder, numerator);
            remainder = next;
            quotient = quotient
                .checked_add(carry)
                .ok_or_else(|| bad("allocation quotient overflow"))?;
        }
    }
    Ok((quotient, remainder))
}

pub fn mul_div_floor_ratio(amount: u128, numerator: u128, denominator: u128) -> Result<u128> {
    Ok(mul_div_ratio(amount, numerator, denominator)?.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_ratio_handles_full_width_values_and_remainders() {
        assert_eq!(
            mul_div_ratio(u128::MAX, u128::MAX, u128::MAX).unwrap(),
            (u128::MAX, 0)
        );
        assert_eq!(
            mul_div_ratio(u128::MAX, u128::MAX - 1, u128::MAX).unwrap(),
            (u128::MAX - 1, 0)
        );
        for amount in 0..25u128 {
            for denominator in 1..25u128 {
                for numerator in 0..=denominator {
                    assert_eq!(
                        mul_div_ratio(amount, numerator, denominator).unwrap(),
                        (
                            amount * numerator / denominator,
                            amount * numerator % denominator
                        )
                    );
                }
            }
        }
        assert_eq!(integer_sqrt_u128(u128::MAX), u64::MAX as u128);
        assert!(mul_div_ratio(1, 2, 1).is_err());
    }
}
