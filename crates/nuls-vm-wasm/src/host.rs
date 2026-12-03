use std::sync::Arc;

use nuls_vm_core::{
    Address, BufferedStateAccessor, ContractError, StateAccessor, StateAccessorError,
    VmExecutionContext, ADDRESS_LENGTH,
};

use super::{WasmHostContext, WasmRuntimeState, WASM_ABI_OUTPUT_ONLY, WASM_ABI_STATEFUL_ASSETS};

const MAX_STATE_KEY_BYTES: usize = 128;
const MAX_STATE_VALUE_BYTES: usize = 64 * 1024;
const MAX_PENDING_WRITE_BYTES: usize = 1024 * 1024;
const MAX_PENDING_MUTATIONS: usize = 1024;
const TOKEN_AMOUNT_BYTES: usize = 16;
const NFT_ID_BYTES: usize = 32;
const HOST_CALL_BASE_GAS: u64 = 100;
const HOST_CALL_BYTE_GAS: u64 = 2;
const USER_STATE_PREFIX: &[u8] = b"wasm:v2:user:";
const TOKEN_BALANCE_PREFIX: &[u8] = b"wasm:v2:token:balance:";
const TOKEN_SUPPLY_KEY: &[u8] = b"wasm:v2:token:total_supply";
const NFT_OWNER_PREFIX: &[u8] = b"wasm:v2:nft:owner:";

pub(crate) struct WasmHostState {
    abi_version: u16,
    state: Option<Arc<BufferedStateAccessor>>,
    contract_address: Option<Address>,
    caller: Option<Address>,
    contract_owner: Option<Address>,
    pending_write_bytes: usize,
}

impl std::fmt::Debug for WasmHostState {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WasmHostState")
            .field("has_state", &self.state.is_some())
            .field("has_contract_address", &self.contract_address.is_some())
            .field("has_caller", &self.caller.is_some())
            .field("has_contract_owner", &self.contract_owner.is_some())
            .field("pending_write_bytes", &self.pending_write_bytes)
            .finish()
    }
}

impl WasmHostState {
    pub(crate) fn new(context: &VmExecutionContext, host: WasmHostContext) -> Self {
        let state = (host.abi_version >= WASM_ABI_STATEFUL_ASSETS)
            .then(|| {
                context.state.clone().map(|state| {
                    if host.commit_state {
                        Arc::new(BufferedStateAccessor::new(state))
                    } else {
                        Arc::new(BufferedStateAccessor::new_simulation(state))
                    }
                })
            })
            .flatten();
        Self {
            abi_version: host.abi_version,
            state,
            contract_address: context.contract_address,
            caller: context.caller,
            contract_owner: host.contract_owner,
            pending_write_bytes: 0,
        }
    }

    pub(crate) fn commit(&self) -> Result<(), StateAccessorError> {
        match &self.state {
            Some(state) => state.commit(),
            None => Ok(()),
        }
    }

    pub(crate) fn meter_output(
        caller: &mut wasmtime::Caller<'_, WasmRuntimeState>,
        byte_count: usize,
    ) -> wasmtime::Result<()> {
        if caller.data().host.abi_version >= WASM_ABI_STATEFUL_ASSETS {
            charge_host_gas(caller, byte_count)?;
        }
        Ok(())
    }

    fn state(&self) -> wasmtime::Result<&BufferedStateAccessor> {
        self.state
            .as_deref()
            .ok_or_else(|| wasmtime::format_err!("WASM state host is unavailable"))
    }

    fn scoped_key(&self, key: &[u8]) -> wasmtime::Result<Vec<u8>> {
        let contract = self.contract_address.ok_or_else(|| {
            wasmtime::format_err!("WASM contract address is required for persistent state")
        })?;
        Ok(wasm_contract_state_key(&contract, key))
    }

    fn caller(&self) -> wasmtime::Result<Address> {
        self.caller
            .ok_or_else(|| wasmtime::format_err!("authenticated WASM caller is required"))
    }

    fn require_contract_owner(&self) -> wasmtime::Result<()> {
        if self.caller()?
            != self
                .contract_owner
                .ok_or_else(|| wasmtime::format_err!("WASM contract owner metadata is required"))?
        {
            return Err(wasmtime::format_err!(
                "WASM asset mint requires the authenticated contract owner"
            ));
        }
        Ok(())
    }

    fn reserve_write(
        &mut self,
        key_len: usize,
        value_len: usize,
        mutation_count: usize,
    ) -> wasmtime::Result<()> {
        let state = self.state()?;
        let pending_mutations = state.pending_mutation_count().map_err(state_error)?;
        if pending_mutations
            .checked_add(mutation_count)
            .is_none_or(|count| count > MAX_PENDING_MUTATIONS)
        {
            return Err(wasmtime::format_err!(
                "WASM execution exceeds the pending mutation limit"
            ));
        }
        let bytes = key_len
            .checked_add(value_len)
            .ok_or_else(|| wasmtime::format_err!("WASM state write size overflow"))?;
        self.pending_write_bytes = self
            .pending_write_bytes
            .checked_add(bytes)
            .ok_or_else(|| wasmtime::format_err!("WASM pending write size overflow"))?;
        if self.pending_write_bytes > MAX_PENDING_WRITE_BYTES {
            return Err(wasmtime::format_err!(
                "WASM execution exceeds the {} byte pending-write limit",
                MAX_PENDING_WRITE_BYTES
            ));
        }
        Ok(())
    }
}

pub(crate) fn validate_imports(
    module: &wasmtime::Module,
    abi_version: u16,
) -> Result<(), ContractError> {
    for import in module.imports() {
        let signature = match import.name() {
            "nuls_store_output" => Some((2, 0, WASM_ABI_OUTPUT_ONLY)),
            "nuls_state_get" | "nuls_state_put" => Some((4, 1, WASM_ABI_STATEFUL_ASSETS)),
            "nuls_token_mint"
            | "nuls_token_transfer"
            | "nuls_token_balance"
            | "nuls_nft_mint"
            | "nuls_nft_transfer"
            | "nuls_nft_owner" => Some((2, 1, WASM_ABI_STATEFUL_ASSETS)),
            "nuls_state_delete" | "nuls_caller" | "nuls_contract_owner" => {
                Some((2, 1, WASM_ABI_STATEFUL_ASSETS))
            }
            "nuls_token_total_supply" => Some((1, 1, WASM_ABI_STATEFUL_ASSETS)),
            _ => None,
        };
        let allowed = import.module() == "env"
            && signature.is_some_and(|(params, results, minimum_abi)| {
                abi_version >= minimum_abi && i32_function_signature(&import.ty(), params, results)
            });
        if !allowed {
            return Err(ContractError::InvalidBytecode(format!(
                "WASM import {}::{} has an unavailable name, ABI version, or function signature in host ABI v{}",
                import.module(),
                import.name(),
                abi_version
            )));
        }
    }
    if abi_version < WASM_ABI_OUTPUT_ONLY {
        return Err(ContractError::InvalidConfig(
            "WASM host ABI version must be positive".to_owned(),
        ));
    }
    Ok(())
}

pub(crate) fn i32_function_signature(
    ty: &wasmtime::ExternType,
    parameter_count: usize,
    result_count: usize,
) -> bool {
    let wasmtime::ExternType::Func(function) = ty else {
        return false;
    };
    function.params().count() == parameter_count
        && function
            .params()
            .all(|parameter| matches!(parameter, wasmtime::ValType::I32))
        && function.results().count() == result_count
        && function
            .results()
            .all(|result| matches!(result, wasmtime::ValType::I32))
}

pub(crate) fn read_guest_bytes(
    caller: &mut wasmtime::Caller<'_, WasmRuntimeState>,
    ptr: i32,
    len: i32,
    max_len: usize,
    label: &str,
) -> wasmtime::Result<Vec<u8>> {
    let memory = caller
        .get_export("memory")
        .and_then(|export| export.into_memory())
        .ok_or_else(|| wasmtime::format_err!("guest memory export `memory` missing"))?;
    let ptr = usize::try_from(ptr)
        .map_err(|_| wasmtime::format_err!("{label} pointer must be non-negative"))?;
    let len = usize::try_from(len)
        .map_err(|_| wasmtime::format_err!("{label} length must be non-negative"))?;
    if len > max_len {
        return Err(wasmtime::format_err!(
            "{label} exceeds the {max_len} byte limit"
        ));
    }
    let end = ptr
        .checked_add(len)
        .ok_or_else(|| wasmtime::format_err!("{label} range overflow"))?;
    let data = memory.data(&*caller);
    if end > data.len() {
        return Err(wasmtime::format_err!(
            "{label} range is outside guest linear memory"
        ));
    }
    Ok(data[ptr..end].to_vec())
}

fn write_guest_bytes(
    caller: &mut wasmtime::Caller<'_, WasmRuntimeState>,
    ptr: i32,
    capacity: i32,
    value: &[u8],
    label: &str,
) -> wasmtime::Result<i32> {
    let capacity = usize::try_from(capacity)
        .map_err(|_| wasmtime::format_err!("{label} capacity must be non-negative"))?;
    if value.len() > capacity {
        return Err(wasmtime::format_err!(
            "{label} capacity {capacity} is below required length {}",
            value.len()
        ));
    }
    let ptr = usize::try_from(ptr)
        .map_err(|_| wasmtime::format_err!("{label} pointer must be non-negative"))?;
    let memory = caller
        .get_export("memory")
        .and_then(|export| export.into_memory())
        .ok_or_else(|| wasmtime::format_err!("guest memory export `memory` missing"))?;
    memory
        .write(&mut *caller, ptr, value)
        .map_err(|error| wasmtime::format_err!("write {label}: {error}"))?;
    i32::try_from(value.len()).map_err(|_| wasmtime::format_err!("{label} length overflow"))
}

fn charge_host_gas(
    caller: &mut wasmtime::Caller<'_, WasmRuntimeState>,
    byte_count: usize,
) -> wasmtime::Result<()> {
    let byte_count = u64::try_from(byte_count)
        .map_err(|_| wasmtime::format_err!("WASM host gas byte count overflow"))?;
    let charge = HOST_CALL_BASE_GAS
        .checked_add(byte_count.saturating_mul(HOST_CALL_BYTE_GAS))
        .ok_or_else(|| wasmtime::format_err!("WASM host gas charge overflow"))?;
    let remaining = caller.get_fuel()?;
    let new_remaining = remaining
        .checked_sub(charge)
        .ok_or_else(|| wasmtime::format_err!("WASM host call exhausted fuel"))?;
    caller.set_fuel(new_remaining)
}

fn state_error(error: StateAccessorError) -> wasmtime::Error {
    wasmtime::format_err!("WASM state access failed: {error}")
}

fn user_state_key(key: &[u8]) -> Vec<u8> {
    let mut namespaced = Vec::with_capacity(USER_STATE_PREFIX.len() + key.len());
    namespaced.extend_from_slice(USER_STATE_PREFIX);
    namespaced.extend_from_slice(key);
    namespaced
}

pub fn wasm_contract_state_prefix(contract: &Address) -> Vec<u8> {
    let mut key = Vec::with_capacity(b"wasm:contract:".len() + ADDRESS_LENGTH + 1);
    key.extend_from_slice(b"wasm:contract:");
    key.extend_from_slice(contract.as_bytes());
    key.push(b':');
    key
}

fn wasm_contract_state_key(contract: &Address, logical_key: &[u8]) -> Vec<u8> {
    let mut key = wasm_contract_state_prefix(contract);
    key.extend_from_slice(logical_key);
    key
}

pub fn wasm_token_balance_key(contract: &Address, address: &Address) -> Vec<u8> {
    let mut logical = Vec::with_capacity(TOKEN_BALANCE_PREFIX.len() + ADDRESS_LENGTH);
    logical.extend_from_slice(TOKEN_BALANCE_PREFIX);
    logical.extend_from_slice(address.as_bytes());
    wasm_contract_state_key(contract, &logical)
}

fn token_supply_key(contract: &Address) -> Vec<u8> {
    wasm_contract_state_key(contract, TOKEN_SUPPLY_KEY)
}

pub fn wasm_nft_owner_key(contract: &Address, token_id: &[u8; NFT_ID_BYTES]) -> Vec<u8> {
    let mut logical = Vec::with_capacity(NFT_OWNER_PREFIX.len() + NFT_ID_BYTES);
    logical.extend_from_slice(NFT_OWNER_PREFIX);
    logical.extend_from_slice(token_id);
    let mut key = wasm_contract_state_prefix(contract);
    key.extend_from_slice(&logical);
    key
}

fn read_address(
    caller: &mut wasmtime::Caller<'_, WasmRuntimeState>,
    ptr: i32,
    label: &str,
) -> wasmtime::Result<Address> {
    let bytes = read_guest_bytes(caller, ptr, ADDRESS_LENGTH as i32, ADDRESS_LENGTH, label)?;
    Address::try_from_slice(&bytes)
        .map_err(|error| wasmtime::format_err!("invalid {label}: {error}"))
}

fn read_u128(
    caller: &mut wasmtime::Caller<'_, WasmRuntimeState>,
    ptr: i32,
    label: &str,
) -> wasmtime::Result<u128> {
    let bytes = read_guest_bytes(
        caller,
        ptr,
        TOKEN_AMOUNT_BYTES as i32,
        TOKEN_AMOUNT_BYTES,
        label,
    )?;
    let array: [u8; TOKEN_AMOUNT_BYTES] = bytes
        .try_into()
        .map_err(|_| wasmtime::format_err!("invalid {label} length"))?;
    Ok(u128::from_le_bytes(array))
}

fn stored_u128(value: Option<Vec<u8>>, label: &str) -> wasmtime::Result<u128> {
    let Some(value) = value else { return Ok(0) };
    let bytes: [u8; TOKEN_AMOUNT_BYTES] = value
        .try_into()
        .map_err(|_| wasmtime::format_err!("stored {label} is not a canonical u128"))?;
    Ok(u128::from_le_bytes(bytes))
}

pub(crate) fn register_v2_hosts(
    linker: &mut wasmtime::Linker<WasmRuntimeState>,
) -> Result<(), ContractError> {
    linker
        .func_wrap(
            "env",
            "nuls_state_get",
            |mut caller: wasmtime::Caller<'_, WasmRuntimeState>,
             key_ptr: i32,
             key_len: i32,
             out_ptr: i32,
             out_cap: i32|
             -> wasmtime::Result<i32> {
                let key = read_guest_bytes(
                    &mut caller,
                    key_ptr,
                    key_len,
                    MAX_STATE_KEY_BYTES,
                    "state key",
                )?;
                let value = caller
                    .data()
                    .host
                    .state()?
                    .get(&caller.data().host.scoped_key(&user_state_key(&key))?)
                    .map_err(state_error)?;
                match value {
                    Some(value) => {
                        charge_host_gas(&mut caller, key.len().saturating_add(value.len()))?;
                        write_guest_bytes(&mut caller, out_ptr, out_cap, &value, "state value")
                    }
                    None => {
                        charge_host_gas(&mut caller, key.len())?;
                        Ok(-1)
                    }
                }
            },
        )
        .map_err(register_error)?;
    linker
        .func_wrap(
            "env",
            "nuls_state_put",
            |mut caller: wasmtime::Caller<'_, WasmRuntimeState>,
             key_ptr: i32,
             key_len: i32,
             value_ptr: i32,
             value_len: i32|
             -> wasmtime::Result<i32> {
                let key = read_guest_bytes(
                    &mut caller,
                    key_ptr,
                    key_len,
                    MAX_STATE_KEY_BYTES,
                    "state key",
                )?;
                let value = read_guest_bytes(
                    &mut caller,
                    value_ptr,
                    value_len,
                    MAX_STATE_VALUE_BYTES,
                    "state value",
                )?;
                charge_host_gas(&mut caller, key.len().saturating_add(value.len()))?;
                let namespaced = caller.data().host.scoped_key(&user_state_key(&key))?;
                caller
                    .data_mut()
                    .host
                    .reserve_write(namespaced.len(), value.len(), 1)?;
                caller
                    .data()
                    .host
                    .state()?
                    .put(&namespaced, &value)
                    .map_err(state_error)?;
                Ok(0)
            },
        )
        .map_err(register_error)?;
    linker
        .func_wrap(
            "env",
            "nuls_state_delete",
            |mut caller: wasmtime::Caller<'_, WasmRuntimeState>,
             key_ptr: i32,
             key_len: i32|
             -> wasmtime::Result<i32> {
                let key = read_guest_bytes(
                    &mut caller,
                    key_ptr,
                    key_len,
                    MAX_STATE_KEY_BYTES,
                    "state key",
                )?;
                charge_host_gas(&mut caller, key.len())?;
                let namespaced = caller.data().host.scoped_key(&user_state_key(&key))?;
                caller
                    .data_mut()
                    .host
                    .reserve_write(namespaced.len(), 0, 1)?;
                caller
                    .data()
                    .host
                    .state()?
                    .delete(&namespaced)
                    .map_err(state_error)?;
                Ok(0)
            },
        )
        .map_err(register_error)?;
    linker
        .func_wrap(
            "env",
            "nuls_caller",
            |mut caller: wasmtime::Caller<'_, WasmRuntimeState>,
             out_ptr: i32,
             out_cap: i32|
             -> wasmtime::Result<i32> {
                charge_host_gas(&mut caller, ADDRESS_LENGTH)?;
                let address = caller.data().host.caller()?;
                write_guest_bytes(
                    &mut caller,
                    out_ptr,
                    out_cap,
                    address.as_bytes(),
                    "caller address",
                )
            },
        )
        .map_err(register_error)?;
    linker
        .func_wrap(
            "env",
            "nuls_contract_owner",
            |mut caller: wasmtime::Caller<'_, WasmRuntimeState>,
             out_ptr: i32,
             out_cap: i32|
             -> wasmtime::Result<i32> {
                charge_host_gas(&mut caller, ADDRESS_LENGTH)?;
                let owner = caller.data().host.contract_owner.ok_or_else(|| {
                    wasmtime::format_err!("WASM contract owner metadata is required")
                })?;
                write_guest_bytes(
                    &mut caller,
                    out_ptr,
                    out_cap,
                    owner.as_bytes(),
                    "contract owner",
                )
            },
        )
        .map_err(register_error)?;
    register_token_hosts(linker).map_err(register_error)?;
    register_nft_hosts(linker).map_err(register_error)?;
    Ok(())
}

fn register_error(error: wasmtime::Error) -> ContractError {
    ContractError::InvalidConfig(format!("register WASM ABI v2 host: {error}"))
}

fn register_token_hosts(linker: &mut wasmtime::Linker<WasmRuntimeState>) -> wasmtime::Result<()> {
    linker.func_wrap(
        "env",
        "nuls_token_mint",
        |mut caller: wasmtime::Caller<'_, WasmRuntimeState>,
         to_ptr: i32,
         amount_ptr: i32|
         -> wasmtime::Result<i32> {
            let to = read_address(&mut caller, to_ptr, "token recipient")?;
            let amount = read_u128(&mut caller, amount_ptr, "token amount")?;
            if amount == 0 {
                return Err(wasmtime::format_err!("token mint amount must be positive"));
            }
            charge_host_gas(&mut caller, ADDRESS_LENGTH + TOKEN_AMOUNT_BYTES)?;
            caller.data().host.require_contract_owner()?;
            let contract = caller
                .data()
                .host
                .contract_address
                .ok_or_else(|| wasmtime::format_err!("WASM contract address is required"))?;
            let balance_key = wasm_token_balance_key(&contract, &to);
            let supply_key = token_supply_key(&contract);
            let balance = stored_u128(
                caller
                    .data()
                    .host
                    .state()?
                    .get(&balance_key)
                    .map_err(state_error)?,
                "token balance",
            )?;
            let supply = stored_u128(
                caller
                    .data()
                    .host
                    .state()?
                    .get(&supply_key)
                    .map_err(state_error)?,
                "token supply",
            )?;
            let new_balance = balance
                .checked_add(amount)
                .ok_or_else(|| wasmtime::format_err!("token balance overflow"))?;
            let new_supply = supply
                .checked_add(amount)
                .ok_or_else(|| wasmtime::format_err!("token supply overflow"))?;
            caller.data_mut().host.reserve_write(
                balance_key.len() + supply_key.len(),
                TOKEN_AMOUNT_BYTES * 2,
                2,
            )?;
            caller
                .data()
                .host
                .state()?
                .put(&balance_key, &new_balance.to_le_bytes())
                .map_err(state_error)?;
            caller
                .data()
                .host
                .state()?
                .put(&supply_key, &new_supply.to_le_bytes())
                .map_err(state_error)?;
            Ok(0)
        },
    )?;
    linker.func_wrap(
        "env",
        "nuls_token_transfer",
        |mut caller: wasmtime::Caller<'_, WasmRuntimeState>,
         to_ptr: i32,
         amount_ptr: i32|
         -> wasmtime::Result<i32> {
            let to = read_address(&mut caller, to_ptr, "token recipient")?;
            let amount = read_u128(&mut caller, amount_ptr, "token amount")?;
            if amount == 0 {
                return Err(wasmtime::format_err!(
                    "token transfer amount must be positive"
                ));
            }
            charge_host_gas(&mut caller, ADDRESS_LENGTH + TOKEN_AMOUNT_BYTES)?;
            let from = caller.data().host.caller()?;
            let contract = caller
                .data()
                .host
                .contract_address
                .ok_or_else(|| wasmtime::format_err!("WASM contract address is required"))?;
            let from_key = wasm_token_balance_key(&contract, &from);
            let from_balance = stored_u128(
                caller
                    .data()
                    .host
                    .state()?
                    .get(&from_key)
                    .map_err(state_error)?,
                "sender token balance",
            )?;
            if from_balance < amount {
                return Err(wasmtime::format_err!("insufficient token balance"));
            }
            if from == to {
                return Ok(0);
            }
            let to_key = wasm_token_balance_key(&contract, &to);
            let to_balance = stored_u128(
                caller
                    .data()
                    .host
                    .state()?
                    .get(&to_key)
                    .map_err(state_error)?,
                "recipient token balance",
            )?;
            let new_to = to_balance
                .checked_add(amount)
                .ok_or_else(|| wasmtime::format_err!("recipient token balance overflow"))?;
            caller.data_mut().host.reserve_write(
                from_key.len() + to_key.len(),
                TOKEN_AMOUNT_BYTES * 2,
                2,
            )?;
            caller
                .data()
                .host
                .state()?
                .put(&from_key, &(from_balance - amount).to_le_bytes())
                .map_err(state_error)?;
            caller
                .data()
                .host
                .state()?
                .put(&to_key, &new_to.to_le_bytes())
                .map_err(state_error)?;
            Ok(0)
        },
    )?;
    linker.func_wrap(
        "env",
        "nuls_token_balance",
        |mut caller: wasmtime::Caller<'_, WasmRuntimeState>,
         owner_ptr: i32,
         out_ptr: i32|
         -> wasmtime::Result<i32> {
            let owner = read_address(&mut caller, owner_ptr, "token owner")?;
            charge_host_gas(&mut caller, ADDRESS_LENGTH + TOKEN_AMOUNT_BYTES)?;
            let contract = caller
                .data()
                .host
                .contract_address
                .ok_or_else(|| wasmtime::format_err!("WASM contract address is required"))?;
            let balance = stored_u128(
                caller
                    .data()
                    .host
                    .state()?
                    .get(&wasm_token_balance_key(&contract, &owner))
                    .map_err(state_error)?,
                "token balance",
            )?;
            write_guest_bytes(
                &mut caller,
                out_ptr,
                TOKEN_AMOUNT_BYTES as i32,
                &balance.to_le_bytes(),
                "token balance",
            )?;
            Ok(0)
        },
    )?;
    linker.func_wrap(
        "env",
        "nuls_token_total_supply",
        |mut caller: wasmtime::Caller<'_, WasmRuntimeState>,
         out_ptr: i32|
         -> wasmtime::Result<i32> {
            charge_host_gas(&mut caller, TOKEN_AMOUNT_BYTES)?;
            let contract = caller
                .data()
                .host
                .contract_address
                .ok_or_else(|| wasmtime::format_err!("WASM contract address is required"))?;
            let supply = stored_u128(
                caller
                    .data()
                    .host
                    .state()?
                    .get(&token_supply_key(&contract))
                    .map_err(state_error)?,
                "token supply",
            )?;
            write_guest_bytes(
                &mut caller,
                out_ptr,
                TOKEN_AMOUNT_BYTES as i32,
                &supply.to_le_bytes(),
                "token supply",
            )?;
            Ok(0)
        },
    )?;
    Ok(())
}

fn register_nft_hosts(linker: &mut wasmtime::Linker<WasmRuntimeState>) -> wasmtime::Result<()> {
    linker.func_wrap(
        "env",
        "nuls_nft_mint",
        |mut caller: wasmtime::Caller<'_, WasmRuntimeState>,
         token_ptr: i32,
         to_ptr: i32|
         -> wasmtime::Result<i32> {
            let token: [u8; NFT_ID_BYTES] = read_guest_bytes(
                &mut caller,
                token_ptr,
                NFT_ID_BYTES as i32,
                NFT_ID_BYTES,
                "NFT token ID",
            )?
            .try_into()
            .map_err(|_| wasmtime::format_err!("invalid NFT token ID"))?;
            let to = read_address(&mut caller, to_ptr, "NFT recipient")?;
            charge_host_gas(&mut caller, NFT_ID_BYTES + ADDRESS_LENGTH)?;
            caller.data().host.require_contract_owner()?;
            let contract = caller
                .data()
                .host
                .contract_address
                .ok_or_else(|| wasmtime::format_err!("WASM contract address is required"))?;
            let key = wasm_nft_owner_key(&contract, &token);
            if caller
                .data()
                .host
                .state()?
                .exists(&key)
                .map_err(state_error)?
            {
                return Err(wasmtime::format_err!("NFT token already exists"));
            }
            caller
                .data_mut()
                .host
                .reserve_write(key.len(), ADDRESS_LENGTH, 1)?;
            caller
                .data()
                .host
                .state()?
                .put(&key, to.as_bytes())
                .map_err(state_error)?;
            Ok(0)
        },
    )?;
    linker.func_wrap(
        "env",
        "nuls_nft_transfer",
        |mut caller: wasmtime::Caller<'_, WasmRuntimeState>,
         token_ptr: i32,
         to_ptr: i32|
         -> wasmtime::Result<i32> {
            let token: [u8; NFT_ID_BYTES] = read_guest_bytes(
                &mut caller,
                token_ptr,
                NFT_ID_BYTES as i32,
                NFT_ID_BYTES,
                "NFT token ID",
            )?
            .try_into()
            .map_err(|_| wasmtime::format_err!("invalid NFT token ID"))?;
            let to = read_address(&mut caller, to_ptr, "NFT recipient")?;
            charge_host_gas(&mut caller, NFT_ID_BYTES + ADDRESS_LENGTH)?;
            let authenticated = caller.data().host.caller()?;
            let contract = caller
                .data()
                .host
                .contract_address
                .ok_or_else(|| wasmtime::format_err!("WASM contract address is required"))?;
            let key = wasm_nft_owner_key(&contract, &token);
            let owner = caller
                .data()
                .host
                .state()?
                .get(&key)
                .map_err(state_error)?
                .ok_or_else(|| wasmtime::format_err!("NFT token does not exist"))?;
            if owner.as_slice() != authenticated.as_bytes() {
                return Err(wasmtime::format_err!(
                    "authenticated caller does not own NFT token"
                ));
            }
            caller
                .data_mut()
                .host
                .reserve_write(key.len(), ADDRESS_LENGTH, 1)?;
            caller
                .data()
                .host
                .state()?
                .put(&key, to.as_bytes())
                .map_err(state_error)?;
            Ok(0)
        },
    )?;
    linker.func_wrap(
        "env",
        "nuls_nft_owner",
        |mut caller: wasmtime::Caller<'_, WasmRuntimeState>,
         token_ptr: i32,
         out_ptr: i32|
         -> wasmtime::Result<i32> {
            let token: [u8; NFT_ID_BYTES] = read_guest_bytes(
                &mut caller,
                token_ptr,
                NFT_ID_BYTES as i32,
                NFT_ID_BYTES,
                "NFT token ID",
            )?
            .try_into()
            .map_err(|_| wasmtime::format_err!("invalid NFT token ID"))?;
            charge_host_gas(&mut caller, NFT_ID_BYTES + ADDRESS_LENGTH)?;
            let contract = caller
                .data()
                .host
                .contract_address
                .ok_or_else(|| wasmtime::format_err!("WASM contract address is required"))?;
            let owner = caller
                .data()
                .host
                .state()?
                .get(&wasm_nft_owner_key(&contract, &token))
                .map_err(state_error)?;
            match owner {
                Some(owner) => {
                    Address::try_from_slice(&owner).map_err(|error| {
                        wasmtime::format_err!("stored NFT owner is invalid: {error}")
                    })?;
                    write_guest_bytes(
                        &mut caller,
                        out_ptr,
                        ADDRESS_LENGTH as i32,
                        &owner,
                        "NFT owner",
                    )?;
                    Ok(0)
                }
                None => Ok(-1),
            }
        },
    )?;
    Ok(())
}
