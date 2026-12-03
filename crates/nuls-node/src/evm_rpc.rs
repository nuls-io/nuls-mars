//! EVM queries execute against isolated, stable canonical state snapshots.

use super::*;
use nuls_storage::StorageSnapshot;

fn gas_limit(call: &EvmJsonRpcCallObject) -> std::result::Result<u64, String> {
    let gas = call
        .gas
        .as_deref()
        .map(parse_jsonrpc_u64_quantity)
        .transpose()?
        .unwrap_or(EVM_BLOCK_GAS_LIMIT);
    if gas == 0 || gas > EVM_BLOCK_GAS_LIMIT {
        return Err(format!(
            "simulation gas must be in 1..={EVM_BLOCK_GAS_LIMIT}"
        ));
    }
    Ok(gas)
}

fn quantity_u128(value: Option<&str>) -> std::result::Result<u128, String> {
    let value = value.unwrap_or("0x0").trim();
    u128::from_str_radix(value.strip_prefix("0x").unwrap_or(value), 16)
        .map_err(|_| "value must fit the native u128 amount representation".to_owned())
}

pub(super) fn execute(
    service: &NodeService,
    call: EvmJsonRpcCallObject,
) -> std::result::Result<nuls_contract::VmExecutionResult, String> {
    let snapshot = Arc::from(
        service
            .chain_store
            .engine
            .create_snapshot()
            .map_err(|error| error.to_string())?,
    );
    execute_on_snapshot(service, call, snapshot)
}

pub(super) fn estimate(
    service: &NodeService,
    call: EvmJsonRpcCallObject,
) -> std::result::Result<u64, String> {
    let snapshot: Arc<dyn StorageSnapshot> = Arc::from(
        service
            .chain_store
            .engine
            .create_snapshot()
            .map_err(|error| error.to_string())?,
    );
    let mut upper = gas_limit(&call)?;
    let initial = execute_on_snapshot(service, call.clone(), snapshot.clone())?;
    if initial.status != VmExecutionStatus::Success {
        return Err(format!("eth_estimateGas failed: {:?}", initial.status));
    }
    let mut spent = initial.gas_used;
    let mut lower = 0;
    for _ in 0..24 {
        if upper <= lower + 1 {
            break;
        }
        let candidate = lower + (upper - lower) / 2;
        // Return the last verified sufficient limit if more probing would
        // exceed two block gas budgets. Refunds cannot turn gas_used itself
        // into an unverified transaction limit.
        if spent.saturating_add(candidate) > EVM_BLOCK_GAS_LIMIT * 2 {
            break;
        }
        let mut probe = call.clone();
        probe.gas = Some(format!("0x{candidate:x}"));
        match execute_on_snapshot(service, probe, snapshot.clone()) {
            Ok(result) => {
                spent = spent.saturating_add(result.gas_used);
                if result.status == VmExecutionStatus::Success {
                    upper = candidate;
                } else {
                    lower = candidate;
                }
            }
            Err(_) => {
                spent = spent.saturating_add(candidate);
                lower = candidate;
            }
        }
    }
    Ok(upper)
}

fn execute_on_snapshot(
    service: &NodeService,
    call: EvmJsonRpcCallObject,
    snapshot: Arc<dyn StorageSnapshot>,
) -> std::result::Result<nuls_contract::VmExecutionResult, String> {
    let chain_id =
        ChainId::new(service.config.global.chain_id).map_err(|error| error.to_string())?;
    let gas = gas_limit(&call)?;
    let value = quantity_u128(call.value.as_deref())?;
    let input = call
        .data
        .as_deref()
        .map(parse_jsonrpc_data_bytes)
        .transpose()?
        .unwrap_or_default();
    let memory = Arc::new(MemoryEngine::overlay_shared(snapshot));
    let mut view = (*service.chain_store).clone();
    view.engine = memory.clone();
    let state: Arc<dyn StateAccessor> = Arc::new(StorageBackedStateAccessor::new(
        memory.clone(),
        view.evm_world_state_namespace,
    ));
    let ledger = Ledger::new_with_privacy_policy(
        memory,
        Arc::new(Mutex::new(DeterministicStateCommitment::new())),
        view.privacy_policy,
    );
    let requested = match call.from.as_deref() {
        Some(address) => {
            parse_jsonrpc_nuls_or_evm_address(address, chain_id, AddressType::External)?
        }
        None => EvmVmEngine::address_from_evm_bytes(chain_id, AddressType::External, [0; 20]),
    };
    let alias = EvmVmEngine::to_evm_address(&requested).into_array();
    let padded = EvmVmEngine::address_from_evm_bytes(chain_id, AddressType::External, alias);
    let sender = match evm_accounts::resolve(state.as_ref(), chain_id, alias)
        .map_err(|error| error.to_string())?
    {
        Some(bound) if requested != padded && requested != bound => {
            return Err("simulation sender conflicts with authenticated alias binding".to_owned())
        }
        Some(bound) => bound,
        None => requested,
    };
    if ledger
        .balance(&sender)
        .map_err(|error| error.to_string())?
        .is_none()
    {
        ledger
            .create_account(sender)
            .map_err(|error| error.to_string())?;
    }
    // This binding is confined to the disposable overlay and never authorizes
    // a canonical mutation or persists an unsigned request.
    evm_accounts::bind_sender(&ledger, state.as_ref(), sender)
        .map_err(|error| error.to_string())?;
    let balance = ledger
        .balance(&sender)
        .map_err(|error| error.to_string())?
        .ok_or("simulation sender missing")?;
    let nonce = call
        .nonce
        .as_deref()
        .map(parse_jsonrpc_u64_quantity)
        .transpose()?
        .unwrap_or(balance.nonce);
    let tip = view
        .load_tip()
        .map_err(|error| error.to_string())?
        .map(|(height, _)| height)
        .unwrap_or(0);
    let block = if tip > 0 {
        view.block_by_height(tip)
            .map_err(|error| error.to_string())?
    } else {
        None
    };
    let parent = block
        .as_ref()
        .map(|block| block.header.parent_hash)
        .unwrap_or_default();
    let timestamp = block.as_ref().map(|block| block.header.time).unwrap_or(0);
    let base_fee = block
        .as_ref()
        .map(|block| block.header.extension.base_fee_per_byte)
        .unwrap_or(view.evm_initial_base_fee_per_gas);
    let recipient = block
        .as_ref()
        .and_then(|block| block.transactions.iter().find(|tx| tx.is_coinbase()))
        .and_then(|tx| tx.coin_data.to.first())
        .map(|coin| EvmVmEngine::to_evm_address(&coin.address).into_array())
        .unwrap_or_else(EvmVmEngine::fee_burn_address);
    let gas_price = match (
        call.gas_price.as_deref(),
        call.max_fee_per_gas.as_deref(),
        call.max_priority_fee_per_gas.as_deref(),
    ) {
        (Some(price), None, None) => parse_jsonrpc_u64_quantity(price)?,
        (None, Some(maximum), priority) => {
            let maximum = parse_jsonrpc_u64_quantity(maximum)?;
            let priority = priority
                .map(parse_jsonrpc_u64_quantity)
                .transpose()?
                .unwrap_or(0);
            if priority > maximum {
                return Err("maxPriorityFeePerGas exceeds maxFeePerGas".to_owned());
            }
            maximum.min(base_fee.saturating_add(priority))
        }
        (None, None, None) => 0,
        _ => return Err("provide gasPrice or EIP-1559 fee fields, not both".to_owned()),
    };
    let provider = LedgerEvmExternalAccountProvider {
        ledger: &ledger,
        state: state.as_ref(),
        chain_id,
    };
    let engine = EvmVmEngine::new(node_contract_vm_config());
    let target = call
        .to
        .as_deref()
        .map(|to| parse_jsonrpc_nuls_or_evm_address(to, chain_id, AddressType::Contract))
        .transpose()?;
    let contract = target.unwrap_or_else(|| EvmVmEngine::predict_create_address(&sender, nonce));
    let context = VmExecutionContext {
        chain_id: chain_id.get(),
        contract_address: Some(contract),
        caller: Some(sender),
        block_hash: parent,
        block_height: tip,
        timestamp,
        gas_limit: gas,
        state: Some(state.clone()),
    };
    let environment = view
        .evm_block_environment(&context)
        .map_err(|error| error.to_string())?;
    let details = if target.is_some() {
        if let Some(metadata) = state
            .get(&evm_contract_vm_type_key(&contract))
            .map_err(|error| error.to_string())?
        {
            if metadata != vec![TransactionVmType::Evm.as_u8()] {
                return Err("target is not an EVM contract".to_owned());
            }
        }
        let code = state
            .get(&EvmStateLayout::code_key(&contract))
            .map_err(|error| error.to_string())?
            .unwrap_or_default();
        engine.simulate_execute_transaction_detailed_with_block_environment(
            &context,
            &code,
            &input,
            nonce,
            value,
            balance.available,
            balance.nonce,
            Some(&provider),
            gas_price,
            base_fee,
            recipient,
            &environment,
        )
    } else {
        engine.simulate_deploy_transaction_detailed_with_block_environment(
            &context,
            &input,
            nonce,
            value,
            balance.available,
            balance.nonce,
            Some(&provider),
            gas_price,
            base_fee,
            recipient,
            &environment,
        )
    }
    .map_err(|error| error.to_string())?;
    Ok(details.execution)
}
