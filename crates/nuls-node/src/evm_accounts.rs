//! Authenticated bridges between native accounts and their EVM aliases.

use super::*;

const ALIAS_PREFIX: &[u8] = b"evm:meta:native-alias:";
const UNCLAIMED_PREFIX: &[u8] = b"evm:meta:unclaimed-credit:";

fn alias_key(prefix: &[u8], alias: [u8; 20]) -> Vec<u8> {
    let mut key = prefix.to_vec();
    key.extend_from_slice(&alias);
    key
}

pub(super) fn resolve(
    state: &dyn StateAccessor,
    chain_id: ChainId,
    alias: [u8; 20],
) -> NodeResult<Option<Address>> {
    let Some(bytes) = state
        .get(&alias_key(ALIAS_PREFIX, alias))
        .map_err(map_state_error_to_node)?
    else {
        return Ok(None);
    };
    let address = Address::try_from_slice(&bytes).map_err(|error| {
        NodeError::Storage(format!("invalid native EVM alias binding: {error}"))
    })?;
    if address.chain_id() != chain_id
        || !matches!(
            address.address_type(),
            AddressType::External | AddressType::MultiSig
        )
        || EvmVmEngine::to_evm_address(&address).into_array() != alias
    {
        return Err(NodeError::Storage(
            "native EVM alias binding does not match its identity".to_owned(),
        ));
    }
    Ok(Some(address))
}

fn unclaimed_balance(state: &dyn StateAccessor, alias: [u8; 20]) -> NodeResult<Option<u128>> {
    state
        .get(&alias_key(UNCLAIMED_PREFIX, alias))
        .map_err(map_state_error_to_node)?
        .map(|bytes| {
            let bytes: [u8; 16] = bytes
                .try_into()
                .map_err(|_| NodeError::Storage("invalid unclaimed EVM credit".to_owned()))?;
            Ok(u128::from_be_bytes(bytes))
        })
        .transpose()
}

/// Native gifts to an execution alias must not poison its later authenticated
/// binding. Only the credit from this validated transaction is accounted for;
/// unmarked pre-profile balances remain quarantined rather than laundered.
pub(super) fn account_native_transfer(
    ledger: &Ledger<MemoryEngine, DeterministicStateCommitment>,
    state: &dyn StateAccessor,
    transaction: &Transaction,
) -> NodeResult<()> {
    if transaction.tx_type != nuls_transaction::TxType::Transfer {
        return Ok(());
    }
    for output in &transaction.coin_data.to {
        let alias = EvmVmEngine::to_evm_address(&output.address).into_array();
        let padded =
            EvmVmEngine::address_from_evm_bytes(transaction.chain_id, AddressType::External, alias);
        if output.address != padded || alias == EvmVmEngine::fee_burn_address() {
            continue;
        }
        let balance = ledger
            .balance(&padded)
            .map_err(|error| NodeError::Storage(error.to_string()))?
            .ok_or_else(|| NodeError::Storage("native alias credit is missing".to_owned()))?;
        let before = balance
            .available
            .checked_sub(output.amount)
            .ok_or_else(|| NodeError::Storage("native alias credit underflow".to_owned()))?;
        if let Some(owner) = resolve(state, transaction.chain_id, alias)? {
            if owner != padded {
                let owner_balance = ledger
                    .balance(&owner)
                    .map_err(|error| NodeError::Storage(error.to_string()))?
                    .ok_or_else(|| {
                        NodeError::Storage("bound native alias owner is missing".to_owned())
                    })?;
                let credited = owner_balance
                    .available
                    .checked_add(output.amount)
                    .ok_or_else(|| {
                        NodeError::Storage("native alias owner credit overflow".to_owned())
                    })?;
                ledger
                    .synchronize_evm_eoa_states(&[
                        EvmEoaState {
                            address: padded,
                            balance: before,
                            nonce: balance.nonce,
                        },
                        EvmEoaState {
                            address: owner,
                            balance: credited,
                            nonce: owner_balance.nonce,
                        },
                    ])
                    .map_err(|error| NodeError::Storage(error.to_string()))?;
            }
        } else if balance.frozen == 0
            && balance.nonce == 0
            && unclaimed_balance(state, alias)?.unwrap_or(0) == before
        {
            record_unclaimed(state, transaction.chain_id, alias, balance.available)?;
        }
    }
    Ok(())
}

/// Called only after native transaction authorization and nonce validation.
/// Old unbound alias balances are never silently promoted into native funds.
pub(super) fn bind_sender(
    ledger: &Ledger<MemoryEngine, DeterministicStateCommitment>,
    state: &dyn StateAccessor,
    sender: Address,
) -> NodeResult<()> {
    let alias = EvmVmEngine::to_evm_address(&sender).into_array();
    if alias == EvmVmEngine::fee_burn_address() {
        return Err(NodeError::Storage(
            "reserved EVM burn alias cannot authorize transactions".to_owned(),
        ));
    }
    if let Some(bound) = resolve(state, sender.chain_id(), alias)? {
        if bound != sender {
            return Err(NodeError::Storage(
                "EVM alias is already bound to another native identity".to_owned(),
            ));
        }
        return Ok(());
    }
    let contract =
        EvmVmEngine::address_from_evm_bytes(sender.chain_id(), AddressType::Contract, alias);
    if state
        .get(&EvmStateLayout::code_key(&contract))
        .map_err(map_state_error_to_node)?
        .is_some()
    {
        return Err(NodeError::Storage(
            "native caller alias conflicts with deployed EVM code".to_owned(),
        ));
    }
    let padded =
        EvmVmEngine::address_from_evm_bytes(sender.chain_id(), AddressType::External, alias);
    if padded != sender {
        if let Some(balance) = ledger
            .balance(&padded)
            .map_err(|error| NodeError::Storage(error.to_string()))?
        {
            if balance.total > 0 || balance.nonce > 0 {
                if balance.frozen > 0
                    || balance.nonce != 0
                    || unclaimed_balance(state, alias)? != Some(balance.available)
                {
                    return Err(NodeError::Storage("unbound EVM alias has legacy or conflicting state; explicit reviewed migration is required".to_owned()));
                }
                let owner = ledger
                    .balance(&sender)
                    .map_err(|error| NodeError::Storage(error.to_string()))?
                    .ok_or_else(|| {
                        NodeError::Storage("authenticated EVM sender is missing".to_owned())
                    })?;
                let merged = owner
                    .available
                    .checked_add(balance.available)
                    .ok_or_else(|| NodeError::Storage("claimed EVM credit overflow".to_owned()))?;
                ledger
                    .synchronize_evm_eoa_states(&[
                        EvmEoaState {
                            address: sender,
                            balance: merged,
                            nonce: owner.nonce,
                        },
                        EvmEoaState {
                            address: padded,
                            balance: 0,
                            nonce: 0,
                        },
                    ])
                    .map_err(|error| NodeError::Storage(error.to_string()))?;
            }
        }
    }
    state
        .delete(&alias_key(UNCLAIMED_PREFIX, alias))
        .map_err(map_state_error_to_node)?;
    state
        .put(&alias_key(ALIAS_PREFIX, alias), sender.as_bytes())
        .map_err(map_state_error_to_node)
}

pub(super) fn read_account<E: StorageEngine + ?Sized, C: StateCommitment>(
    ledger: &Ledger<E, C>,
    state: &dyn StateAccessor,
    chain_id: ChainId,
    alias: [u8; 20],
) -> NodeResult<Option<EvmExternalAccount>> {
    let binding = resolve(state, chain_id, alias)?;
    let address = binding.unwrap_or_else(|| {
        EvmVmEngine::address_from_evm_bytes(chain_id, AddressType::External, alias)
    });
    let balance = ledger
        .balance(&address)
        .map_err(|error| NodeError::Storage(error.to_string()))?;
    if binding.is_none()
        && balance
            .as_ref()
            .is_some_and(|balance| balance.available > 0 || balance.nonce > 0)
    {
        let balance = balance.as_ref().expect("nonzero account was checked");
        if balance.nonce != 0 || unclaimed_balance(state, alias)? != Some(balance.available) {
            return Err(NodeError::Storage(
                "unbound EVM account has unverified legacy state".to_owned(),
            ));
        }
    }
    Ok(balance.map(|balance| EvmExternalAccount {
        balance: balance.available,
        nonce: balance.nonce,
    }))
}

/// Tracks only balances credited by this authenticated execution pipeline, so
/// an owner may later claim them without importing pre-fix alias inflation.
pub(super) fn record_unclaimed(
    state: &dyn StateAccessor,
    chain_id: ChainId,
    alias: [u8; 20],
    balance: u128,
) -> NodeResult<()> {
    if resolve(state, chain_id, alias)?.is_none() && balance > 0 {
        state
            .put(&alias_key(UNCLAIMED_PREFIX, alias), &balance.to_be_bytes())
            .map_err(map_state_error_to_node)?;
    }
    Ok(())
}
