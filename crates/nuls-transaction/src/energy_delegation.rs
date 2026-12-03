//! Shared deterministic rules for the chain and its AI energy projection.
use nuls_core::{Address, Amount, NA_PER_NULS};
use std::collections::HashSet;
pub const ENERGY_BURN_DECAY_PERCENT: u64 = 5;
pub const ENERGY_ADDRESS_LIMIT: u64 = 500_000_000;
pub const ENERGY_DELEGATION_LIMIT: usize = 10;
pub const ENERGY_DELEGATION_DEPTH: u8 = 3;
pub const ENERGY_DELEGATION_FEE_PER_MILLE: u64 = 5;
#[derive(Debug, Clone, Copy)]
pub struct EnergyDelegationEdge {
    pub from: Address,
    pub to: Address,
    pub gross: u64,
}
pub fn delegated_energy_net(gross: u64) -> Option<u64> {
    gross
        .checked_mul(ENERGY_DELEGATION_FEE_PER_MILLE)
        .map(|fee| gross - fee / 1000)
}
pub fn stake_energy_v3(amount: Amount) -> Option<u64> {
    let mut total = 0u128;
    for (min, max, rate) in [
        (0, 10_000 * NA_PER_NULS, 1000),
        (10_000 * NA_PER_NULS, 100_000 * NA_PER_NULS, 800),
        (100_000 * NA_PER_NULS, u128::MAX, 500),
    ] {
        total = total
            .checked_add((amount.min(max).saturating_sub(min) / NA_PER_NULS).checked_mul(rate)?)?;
    }
    Some(total.min(u128::from(ENERGY_ADDRESS_LIMIT)) as u64)
}
pub fn energy_delegation_cycle(edges: &[EnergyDelegationEdge], from: Address, to: Address) -> bool {
    let mut edges = edges.to_vec();
    edges.sort_by_key(|e| (*e.from.as_bytes(), *e.to.as_bytes(), e.gross));
    let mut stack = vec![(to, 0u8)];
    let mut visited = HashSet::new();
    while let Some((current, depth)) = stack.pop() {
        if current == from {
            return true;
        }
        if depth >= ENERGY_DELEGATION_DEPTH {
            if edges.iter().any(|e| e.from == current) {
                return true;
            }
            continue;
        }
        if !visited.insert(current) {
            return true;
        }
        for e in edges.iter().filter(|e| e.from == current) {
            stack.push((e.to, depth + 1));
        }
    }
    false
}
pub fn validate_energy_delegation_v3(
    edges: &[EnergyDelegationEdge],
    from: Address,
    to: Address,
    gross: u64,
    stake_energy: u64,
    sender_granted: u64,
    receiver_granted: u64,
) -> Result<(), &'static str> {
    if gross == 0 || from == to {
        return Err("invalid delegation amount or owner");
    }
    if energy_delegation_cycle(edges, from, to) {
        return Err("delegation cycle or depth exceeded");
    }
    if edges.iter().filter(|e| e.from == from).count() >= ENERGY_DELEGATION_LIMIT {
        return Err("delegation count exceeded");
    }
    let outgoing = edges
        .iter()
        .filter(|e| e.from == from)
        .try_fold(0u64, |sum, e| sum.checked_add(e.gross))
        .ok_or("delegation overflow")?;
    if outgoing.checked_add(gross).ok_or("delegation overflow")? > stake_energy / 2 {
        return Err("delegation stake ratio exceeded");
    }
    let sender_total = energy_total_v3(edges, from, sender_granted)?
        .checked_sub(gross)
        .ok_or("delegation total overflow")?;
    if sender_total > ENERGY_ADDRESS_LIMIT {
        return Err("sender energy limit exceeded");
    }
    let total = energy_total_v3(edges, to, receiver_granted)?
        .checked_add(delegated_energy_net(gross).ok_or("delegation overflow")?)
        .ok_or("delegation overflow")?;
    if total > ENERGY_ADDRESS_LIMIT {
        return Err("receiver energy limit exceeded");
    }
    Ok(())
}
pub fn energy_total_v3(
    edges: &[EnergyDelegationEdge],
    owner: Address,
    granted: u64,
) -> Result<u64, &'static str> {
    let incoming = edges
        .iter()
        .filter(|e| e.to == owner)
        .try_fold(0u64, |sum, e| {
            sum.checked_add(delegated_energy_net(e.gross)?)
        })
        .ok_or("delegation overflow")?;
    let outgoing = edges
        .iter()
        .filter(|e| e.from == owner)
        .try_fold(0u64, |sum, e| sum.checked_add(e.gross))
        .ok_or("delegation overflow")?;
    granted
        .checked_add(incoming)
        .and_then(|v| v.checked_sub(outgoing))
        .ok_or("delegation total overflow")
}

#[cfg(test)]
mod tests {
    use super::*;
    use nuls_core::{AddressType, ChainId, CryptoSuite, NulsHash};
    fn address(seed: u8) -> Address {
        Address::from_public_key_hash(
            ChainId::new(1).unwrap(),
            AddressType::External,
            CryptoSuite::PqHigh,
            [seed; NulsHash::LENGTH],
        )
    }
    #[test]
    fn shared_delegation_policy_uses_real_decimals_fee_cap_cycles_and_depth() {
        assert_eq!(stake_energy_v3(100 * NA_PER_NULS), Some(100_000));
        assert_eq!(delegated_energy_net(1000), Some(995));
        let (a, b, c, d, e, f) = (
            address(1),
            address(2),
            address(3),
            address(4),
            address(5),
            address(6),
        );
        let edges = [
            EnergyDelegationEdge {
                from: a,
                to: b,
                gross: 1000,
            },
            EnergyDelegationEdge {
                from: b,
                to: c,
                gross: 1000,
            },
            EnergyDelegationEdge {
                from: c,
                to: d,
                gross: 1000,
            },
            EnergyDelegationEdge {
                from: d,
                to: e,
                gross: 1000,
            },
        ];
        assert!(energy_delegation_cycle(&edges, e, a));
        assert!(energy_delegation_cycle(&edges, f, a));
        assert!(!energy_delegation_cycle(&edges, a, f));
        assert!(validate_energy_delegation_v3(
            &[],
            a,
            b,
            1000,
            100_000,
            100_000,
            ENERGY_ADDRESS_LIMIT - 995
        )
        .is_ok());
        assert!(validate_energy_delegation_v3(
            &[],
            a,
            b,
            1000,
            100_000,
            100_000,
            ENERGY_ADDRESS_LIMIT - 994
        )
        .is_err());
        assert!(validate_energy_delegation_v3(&[], a, b, 50_001, 100_000, 100_000, 0).is_err());
    }
}
