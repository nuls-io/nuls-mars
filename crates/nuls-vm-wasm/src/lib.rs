use nuls_vm_core::{
    ContractError, Result, VmConfig, VmEngine, VmExecutionContext, VmExecutionResult,
    VmExecutionStatus, VmType,
};

mod host;

pub use host::{wasm_contract_state_prefix, wasm_nft_owner_key, wasm_token_balance_key};

pub const WASM_INPUT_OFFSET: usize = 1024;
pub const WASM_ABI_OUTPUT_ONLY: u16 = 1;
pub const WASM_ABI_STATEFUL_ASSETS: u16 = 2;
const WASM_MAX_MEMORY_BYTES: usize = 16 * 1024 * 1024;
const WASM_MAX_OUTPUT_BYTES: usize = 1 * 1024 * 1024;
const WASM_MAX_MEMORIES: u32 = 1;
const WASM_MAX_TABLES: u32 = 4;
const WASM_MAX_TABLE_ELEMENTS: u64 = 16 * 1024;
const WASM_PAGE_SIZE_BYTES: u64 = 64 * 1024;

#[derive(Debug)]
struct WasmRuntimeState {
    output: Vec<u8>,
    limits: wasmtime::StoreLimits,
    host: host::WasmHostState,
}

impl WasmRuntimeState {
    fn new(context: &VmExecutionContext, host_context: WasmHostContext) -> Self {
        Self {
            output: Vec::new(),
            // Enforce these bounds inside Wasmtime, before instantiation and
            // on every guest `memory.grow` / `table.grow`. A post-execution
            // size check alone lets an untrusted module transiently allocate
            // unbounded host memory.
            limits: wasmtime::StoreLimitsBuilder::new()
                .memory_size(WASM_MAX_MEMORY_BYTES)
                .table_elements(WASM_MAX_TABLE_ELEMENTS as usize)
                .instances(1)
                .tables(WASM_MAX_TABLES as usize)
                .memories(WASM_MAX_MEMORIES as usize)
                .trap_on_grow_failure(true)
                .build(),
            host: host::WasmHostState::new(context, host_context),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WasmHostContext {
    pub abi_version: u16,
    pub contract_owner: Option<nuls_vm_core::Address>,
    pub commit_state: bool,
}

impl WasmHostContext {
    pub const fn output_only() -> Self {
        Self {
            abi_version: WASM_ABI_OUTPUT_ONLY,
            contract_owner: None,
            commit_state: false,
        }
    }

    pub const fn transaction(abi_version: u16, contract_owner: nuls_vm_core::Address) -> Self {
        Self {
            abi_version,
            contract_owner: Some(contract_owner),
            commit_state: true,
        }
    }

    pub const fn simulation(abi_version: u16, contract_owner: nuls_vm_core::Address) -> Self {
        Self {
            abi_version,
            contract_owner: Some(contract_owner),
            commit_state: false,
        }
    }
}

#[derive(Clone)]
pub struct WasmVmEngine {
    config: VmConfig,
}

impl WasmVmEngine {
    pub fn new(config: VmConfig) -> Self {
        Self { config }
    }

    fn build_engine(&self) -> std::result::Result<wasmtime::Engine, ContractError> {
        let mut config = wasmtime::Config::new();
        config.consume_fuel(true);
        config.cranelift_nan_canonicalization(true);
        wasmtime::Engine::new(&config).map_err(|err| {
            ContractError::InvalidConfig(format!("failed to initialize wasm engine: {err}"))
        })
    }

    fn ensure_memory_capacity(
        &self,
        store: &mut wasmtime::Store<WasmRuntimeState>,
        memory: &wasmtime::Memory,
        required_len: usize,
    ) -> std::result::Result<(), ContractError> {
        let current = memory.data_size(&*store);
        if current > WASM_MAX_MEMORY_BYTES {
            return Err(ContractError::InvalidConfig(format!(
                "wasm linear memory exceeds the {} byte limit",
                WASM_MAX_MEMORY_BYTES
            )));
        }
        if required_len <= current {
            return Ok(());
        }
        let page_size = 64 * 1024;
        let missing = required_len - current;
        let pages = missing.div_ceil(page_size);
        if current.saturating_add(pages.saturating_mul(page_size)) > WASM_MAX_MEMORY_BYTES {
            return Err(ContractError::InvalidBytecode(format!(
                "wasm input requires more than the {} byte linear-memory limit",
                WASM_MAX_MEMORY_BYTES
            )));
        }
        memory.grow(store, pages as u64).map_err(|err| {
            ContractError::InvalidBytecode(format!(
                "failed to grow wasm memory by {pages} pages: {err}"
            ))
        })?;
        Ok(())
    }

    fn validate_module_resources(
        &self,
        module: &wasmtime::Module,
    ) -> std::result::Result<(), ContractError> {
        let resources = module.resources_required();
        if resources.num_memories > WASM_MAX_MEMORIES || resources.num_tables > WASM_MAX_TABLES {
            return Err(ContractError::InvalidBytecode(format!(
                "wasm module exceeds resource count limits (memories={}, tables={})",
                resources.num_memories, resources.num_tables
            )));
        }
        let initial_memory_bytes = resources
            .max_initial_memory_size
            .unwrap_or(0)
            .checked_mul(WASM_PAGE_SIZE_BYTES)
            .ok_or_else(|| {
                ContractError::InvalidBytecode(
                    "wasm initial memory size overflows the resource limit".to_owned(),
                )
            })?;
        if usize::try_from(initial_memory_bytes)
            .ok()
            .is_none_or(|bytes| bytes > WASM_MAX_MEMORY_BYTES)
        {
            return Err(ContractError::InvalidBytecode(format!(
                "wasm initial memory exceeds the {} byte limit",
                WASM_MAX_MEMORY_BYTES
            )));
        }
        if resources
            .max_initial_table_size
            .is_some_and(|elements| elements > WASM_MAX_TABLE_ELEMENTS)
        {
            return Err(ContractError::InvalidBytecode(format!(
                "wasm initial table exceeds the {} element limit",
                WASM_MAX_TABLE_ELEMENTS
            )));
        }
        Ok(())
    }

    pub fn validate_bytecode_for_abi(&self, bytecode: &[u8], abi_version: u16) -> Result<()> {
        if !matches!(abi_version, WASM_ABI_OUTPUT_ONLY | WASM_ABI_STATEFUL_ASSETS) {
            return Err(ContractError::InvalidConfig(format!(
                "unsupported WASM host ABI version {abi_version}"
            )));
        }
        if bytecode.len() > self.config.max_code_size {
            return Err(ContractError::InvalidBytecode(format!(
                "bytecode exceeds max_code_size {}",
                self.config.max_code_size
            )));
        }
        if !bytecode.starts_with(b"\0asm") {
            return Err(ContractError::InvalidBytecode(
                "wasm bytecode must start with the wasm magic header".to_owned(),
            ));
        }
        let engine = self.build_engine()?;
        let module = wasmtime::Module::new(&engine, bytecode)
            .map_err(|err| ContractError::InvalidBytecode(format!("invalid wasm module: {err}")))?;
        self.validate_module_resources(&module)?;
        host::validate_imports(&module, abi_version)?;
        let has_memory = module.exports().any(|export| {
            export.name() == "memory" && matches!(export.ty(), wasmtime::ExternType::Memory(_))
        });
        if !has_memory {
            return Err(ContractError::InvalidBytecode(
                "WASM module must export linear memory as `memory`".to_owned(),
            ));
        }
        let has_execute = module.exports().any(|export| {
            export.name() == "nuls_execute" && host::i32_function_signature(&export.ty(), 2, 1)
        });
        if !has_execute {
            return Err(ContractError::InvalidBytecode(
                "WASM module must export `nuls_execute(i32, i32) -> i32`".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn execute_with_host_context(
        &self,
        context: &VmExecutionContext,
        bytecode: &[u8],
        input: &[u8],
        host_context: WasmHostContext,
    ) -> Result<VmExecutionResult> {
        self.execute_inner(context, bytecode, input, host_context)
    }

    fn execute_inner(
        &self,
        context: &VmExecutionContext,
        bytecode: &[u8],
        input: &[u8],
        host_context: WasmHostContext,
    ) -> Result<VmExecutionResult> {
        self.validate_bytecode_for_abi(bytecode, host_context.abi_version)?;
        if host_context.abi_version >= WASM_ABI_STATEFUL_ASSETS {
            if context.contract_address.is_none() || context.state.is_none() {
                return Err(ContractError::InvalidConfig(
                    "WASM ABI v2 requires a contract address and scoped state accessor".to_owned(),
                ));
            }
        }
        if input.len() > WASM_MAX_MEMORY_BYTES.saturating_sub(WASM_INPUT_OFFSET) {
            return Err(ContractError::InvalidBytecode(
                "wasm input exceeds the linear-memory limit".to_owned(),
            ));
        }

        let engine = self.build_engine()?;
        let module = wasmtime::Module::new(&engine, bytecode).map_err(|err| {
            ContractError::InvalidBytecode(format!("failed to compile wasm module: {err}"))
        })?;
        let mut store = wasmtime::Store::new(&engine, WasmRuntimeState::new(context, host_context));
        store.limiter(|state| &mut state.limits);
        let gas_limit = context.gas_limit.min(self.config.max_gas);
        if gas_limit == 0 {
            return Err(ContractError::InvalidConfig(
                "wasm execution gas limit must be greater than zero".to_owned(),
            ));
        }
        store.set_fuel(gas_limit).map_err(|err| {
            ContractError::InvalidConfig(format!("failed to set wasm fuel: {err}"))
        })?;

        let mut linker = wasmtime::Linker::new(&engine);
        self.register_output_host(&mut linker)?;
        if host_context.abi_version >= WASM_ABI_STATEFUL_ASSETS {
            host::register_v2_hosts(&mut linker)?;
        }

        let instance = linker.instantiate(&mut store, &module).map_err(|err| {
            ContractError::InvalidBytecode(format!("failed to instantiate wasm module: {err}"))
        })?;
        let memory = instance.get_memory(&mut store, "memory").ok_or_else(|| {
            ContractError::InvalidBytecode(
                "wasm module must export a linear memory named `memory`".to_owned(),
            )
        })?;
        let input_end = WASM_INPUT_OFFSET
            .checked_add(input.len())
            .ok_or_else(|| ContractError::InvalidBytecode("input length overflow".to_owned()))?;
        self.ensure_memory_capacity(&mut store, &memory, input_end)?;
        memory
            .write(&mut store, WASM_INPUT_OFFSET, input)
            .map_err(|err| {
                ContractError::InvalidBytecode(format!("failed to write input: {err}"))
            })?;

        let execute = instance
            .get_typed_func::<(i32, i32), i32>(&mut store, "nuls_execute")
            .map_err(|err| {
                ContractError::InvalidBytecode(format!(
                    "wasm module must export function `nuls_execute(i32, i32) -> i32`: {err}"
                ))
            })?;
        let fuel_before = store.get_fuel().map_err(|err| {
            ContractError::InvalidConfig(format!("failed to read wasm fuel: {err}"))
        })?;
        let call_result = execute.call(&mut store, (WASM_INPUT_OFFSET as i32, input.len() as i32));
        let fuel_after = store.get_fuel().map_err(|err| {
            ContractError::InvalidConfig(format!("failed to read wasm fuel: {err}"))
        })?;
        let gas_used = fuel_before.saturating_sub(fuel_after);
        if memory.data_size(&store) > WASM_MAX_MEMORY_BYTES {
            return Err(ContractError::InvalidConfig(format!(
                "wasm guest grew linear memory beyond the {} byte limit",
                WASM_MAX_MEMORY_BYTES
            )));
        }
        let output = std::mem::take(&mut store.data_mut().output);

        let status = match call_result {
            Ok(0) => VmExecutionStatus::Success,
            Ok(1) => VmExecutionStatus::Revert(String::from_utf8_lossy(&output).into_owned()),
            Ok(2) => VmExecutionStatus::OutOfGas,
            Ok(other) => VmExecutionStatus::Revert(format!("guest returned status code {other}")),
            Err(err) => {
                if matches!(
                    err.downcast_ref::<wasmtime::Trap>(),
                    Some(wasmtime::Trap::OutOfFuel)
                ) {
                    VmExecutionStatus::OutOfGas
                } else {
                    VmExecutionStatus::Revert(err.to_string())
                }
            }
        };

        if status == VmExecutionStatus::Success && host_context.commit_state {
            store
                .data()
                .host
                .commit()
                .map_err(|err| ContractError::InvalidConfig(format!("commit WASM state: {err}")))?;
        }

        Ok(VmExecutionResult {
            status,
            gas_used,
            output,
        })
    }

    fn register_output_host(&self, linker: &mut wasmtime::Linker<WasmRuntimeState>) -> Result<()> {
        linker
            .func_wrap(
                "env",
                "nuls_store_output",
                |mut caller: wasmtime::Caller<'_, WasmRuntimeState>,
                 ptr: i32,
                 len: i32|
                 -> wasmtime::Result<()> {
                    let output = host::read_guest_bytes(
                        &mut caller,
                        ptr,
                        len,
                        WASM_MAX_OUTPUT_BYTES,
                        "output",
                    )?;
                    host::WasmHostState::meter_output(&mut caller, output.len())?;
                    caller.data_mut().output = output;
                    Ok(())
                },
            )
            .map_err(|err| {
                ContractError::InvalidConfig(format!("failed to register host function: {err}"))
            })?;
        Ok(())
    }
}

impl VmEngine for WasmVmEngine {
    fn vm_type(&self) -> VmType {
        VmType::Wasm
    }

    fn name(&self) -> &str {
        "vm-wasm"
    }

    fn validate_bytecode(&self, bytecode: &[u8]) -> Result<()> {
        self.validate_bytecode_for_abi(bytecode, WASM_ABI_OUTPUT_ONLY)
    }

    fn execute(
        &self,
        context: &VmExecutionContext,
        bytecode: &[u8],
        input: &[u8],
    ) -> Result<VmExecutionResult> {
        self.execute_inner(context, bytecode, input, WasmHostContext::output_only())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    use nuls_vm_core::{
        Address, AddressType, ChainId, CryptoSuite, StateAccessor, StateAccessorError,
        StateIterator, StateMutation, StateResult,
    };

    struct TestState {
        contract: Address,
        entries: Mutex<BTreeMap<Vec<u8>, Vec<u8>>>,
    }

    impl TestState {
        fn new(contract: Address) -> Self {
            Self {
                contract,
                entries: Mutex::new(BTreeMap::new()),
            }
        }
    }

    impl StateAccessor for TestState {
        fn contract_address(&self) -> &Address {
            &self.contract
        }

        fn get(&self, key: &[u8]) -> StateResult<Option<Vec<u8>>> {
            Ok(self.entries.lock().unwrap().get(key).cloned())
        }

        fn put(&self, key: &[u8], value: &[u8]) -> StateResult<()> {
            self.entries
                .lock()
                .unwrap()
                .insert(key.to_vec(), value.to_vec());
            Ok(())
        }

        fn delete(&self, key: &[u8]) -> StateResult<()> {
            self.entries.lock().unwrap().remove(key);
            Ok(())
        }

        fn apply_atomic(&self, mutations: &[StateMutation]) -> StateResult<()> {
            let mut entries = self.entries.lock().unwrap();
            for mutation in mutations {
                match &mutation.value {
                    Some(value) => {
                        entries.insert(mutation.key.clone(), value.clone());
                    }
                    None => {
                        entries.remove(&mutation.key);
                    }
                }
            }
            Ok(())
        }

        fn iter_contract_state(&self) -> StateResult<StateIterator> {
            Ok(Box::new(self.entries.lock().unwrap().clone().into_iter()))
        }

        fn iter_by_prefix(&self, prefix: &[u8]) -> StateResult<StateIterator> {
            let prefix = prefix.to_vec();
            Ok(Box::new(
                self.entries
                    .lock()
                    .unwrap()
                    .clone()
                    .into_iter()
                    .filter(move |(key, _)| key.starts_with(&prefix)),
            ))
        }

        fn iter_range(&self, start: &[u8], end: &[u8]) -> StateResult<StateIterator> {
            if start > end {
                return Err(StateAccessorError::InvalidRange);
            }
            let start = start.to_vec();
            let end = end.to_vec();
            Ok(Box::new(
                self.entries
                    .lock()
                    .unwrap()
                    .clone()
                    .into_iter()
                    .filter(move |(key, _)| key >= &start && key < &end),
            ))
        }
    }

    fn address(seed: u8, address_type: AddressType) -> Address {
        Address::from_public_key(
            ChainId::new(1).unwrap(),
            address_type,
            CryptoSuite::PqStandard,
            [seed; 32],
        )
    }

    fn context() -> VmExecutionContext {
        VmExecutionContext {
            chain_id: 1,
            contract_address: None,
            caller: None,
            block_hash: Default::default(),
            block_height: 1,
            timestamp: 1,
            gas_limit: 1_000_000,
            state: None,
        }
    }

    fn stateful_context(
        contract: Address,
        caller: Address,
        state: Arc<dyn StateAccessor>,
    ) -> VmExecutionContext {
        VmExecutionContext {
            chain_id: 1,
            contract_address: Some(contract),
            caller: Some(caller),
            block_hash: Default::default(),
            block_height: 10,
            timestamp: 20,
            gas_limit: 1_000_000,
            state: Some(state),
        }
    }

    fn engine() -> WasmVmEngine {
        WasmVmEngine::new(VmConfig {
            default_vm_type: VmType::Wasm,
            enable_wasm: true,
            max_gas: 1_000_000,
            ..VmConfig::default()
        })
    }

    #[test]
    fn reference_calls_cannot_reset_consumed_fuel() {
        // A bounded callee fits the budget alone; repeatedly calling it must
        // exhaust the shared budget, rather than restore fuel at call_ref.
        let bytecode = wat::parse_str(
            r#"(module
                (type $callee (func))
                (memory (export "memory") 1)
                (func $burn (type $callee) (local $n i32)
                    i32.const 100 local.set $n
                    (loop $burn_loop
                        local.get $n i32.const 1 i32.sub local.tee $n
                        br_if $burn_loop))
                (elem declare func $burn)
                (func $invoke (param $target (ref $callee))
                    local.get $target call_ref $callee)
                (func (export "nuls_execute") (param i32 i32) (result i32)
                    (local $n i32)
                    i32.const 50 local.set $n
                    (loop $call_loop
                        ref.func $burn call $invoke
                        local.get $n i32.const 1 i32.sub local.tee $n
                        br_if $call_loop)
                    i32.const 0))"#,
        )
        .unwrap();
        let mut context = context();
        context.gas_limit = 10_000;
        let result = engine().execute(&context, &bytecode, &[]).unwrap();
        assert_eq!(result.status, VmExecutionStatus::OutOfGas);
        assert!(result.gas_used > 0 && result.gas_used <= context.gas_limit);
    }

    fn token_bytecode() -> Vec<u8> {
        wat::parse_str(
            r#"(module
                (import "env" "nuls_store_output" (func $output (param i32 i32)))
                (import "env" "nuls_token_mint" (func $mint (param i32 i32) (result i32)))
                (import "env" "nuls_token_transfer" (func $transfer (param i32 i32) (result i32)))
                (import "env" "nuls_token_balance" (func $balance (param i32 i32) (result i32)))
                (memory (export "memory") 1)
                (func (export "nuls_execute") (param $ptr i32) (param $len i32) (result i32)
                    local.get $ptr
                    i32.load8_u
                    i32.const 0
                    i32.eq
                    if
                        local.get $ptr
                        i32.const 1
                        i32.add
                        local.get $ptr
                        i32.const 73
                        i32.add
                        call $mint
                        return
                    end
                    local.get $ptr
                    i32.load8_u
                    i32.const 1
                    i32.eq
                    if
                        local.get $ptr
                        i32.const 1
                        i32.add
                        local.get $ptr
                        i32.const 73
                        i32.add
                        call $transfer
                        return
                    end
                    local.get $ptr
                    i32.const 1
                    i32.add
                    i32.const 512
                    call $balance
                    drop
                    i32.const 512
                    i32.const 16
                    call $output
                    i32.const 0))"#,
        )
        .unwrap()
    }

    fn nft_bytecode() -> Vec<u8> {
        wat::parse_str(
            r#"(module
                (import "env" "nuls_nft_mint" (func $mint (param i32 i32) (result i32)))
                (import "env" "nuls_nft_transfer" (func $transfer (param i32 i32) (result i32)))
                (memory (export "memory") 1)
                (func (export "nuls_execute") (param $ptr i32) (param $len i32) (result i32)
                    local.get $ptr
                    i32.load8_u
                    i32.const 0
                    i32.eq
                    if
                        local.get $ptr
                        i32.const 1
                        i32.add
                        local.get $ptr
                        i32.const 33
                        i32.add
                        call $mint
                        return
                    end
                    local.get $ptr
                    i32.const 1
                    i32.add
                    local.get $ptr
                    i32.const 33
                    i32.add
                    call $transfer))"#,
        )
        .unwrap()
    }

    fn asset_input(operation: u8, target: Address, amount: u128) -> Vec<u8> {
        let mut input = vec![operation];
        input.extend_from_slice(target.as_bytes());
        input.extend_from_slice(&amount.to_le_bytes());
        input
    }

    fn nft_input(operation: u8, token: [u8; 32], target: Address) -> Vec<u8> {
        let mut input = vec![operation];
        input.extend_from_slice(&token);
        input.extend_from_slice(target.as_bytes());
        input
    }

    #[test]
    fn runtime_limiter_rejects_guest_memory_growth_before_it_can_allocate() {
        let bytecode = wat::parse_str(
            r#"(module
                (memory (export "memory") 1)
                (func (export "nuls_execute") (param i32 i32) (result i32)
                    i32.const 512
                    memory.grow
                    drop
                    i32.const 0))"#,
        )
        .unwrap();
        let engine = WasmVmEngine::new(VmConfig {
            default_vm_type: VmType::Wasm,
            enable_wasm: true,
            max_gas: 1_000_000,
            ..VmConfig::default()
        });

        let result = engine.execute(&context(), &bytecode, &[]).unwrap();
        assert!(matches!(result.status, VmExecutionStatus::Revert(_)));
    }

    #[test]
    fn validation_rejects_modules_with_oversized_initial_memory() {
        let bytecode = wat::parse_str(r#"(module (memory (export "memory") 257))"#).unwrap();
        let engine = WasmVmEngine::new(VmConfig {
            default_vm_type: VmType::Wasm,
            enable_wasm: true,
            ..VmConfig::default()
        });
        assert!(matches!(
            engine.validate_bytecode(&bytecode),
            Err(ContractError::InvalidBytecode(_))
        ));
    }

    #[test]
    fn abi_v1_rejects_stateful_asset_imports() {
        assert!(matches!(
            engine().validate_bytecode_for_abi(&token_bytecode(), WASM_ABI_OUTPUT_ONLY),
            Err(ContractError::InvalidBytecode(_))
        ));
        engine()
            .validate_bytecode_for_abi(&token_bytecode(), WASM_ABI_STATEFUL_ASSETS)
            .unwrap();
    }

    #[test]
    fn token_mint_and_transfer_are_authenticated_and_persistent() {
        let contract = address(40, AddressType::Contract);
        let owner = address(41, AddressType::External);
        let alice = address(42, AddressType::External);
        let bob = address(43, AddressType::External);
        let state = Arc::new(TestState::new(contract));
        let state_dyn: Arc<dyn StateAccessor> = state.clone();

        let mint = engine()
            .execute_with_host_context(
                &stateful_context(contract, owner, Arc::clone(&state_dyn)),
                &token_bytecode(),
                &asset_input(0, alice, 100),
                WasmHostContext::transaction(WASM_ABI_STATEFUL_ASSETS, owner),
            )
            .unwrap();
        assert_eq!(mint.status, VmExecutionStatus::Success);
        assert_eq!(
            state
                .get(&wasm_token_balance_key(&contract, &alice))
                .unwrap(),
            Some(100u128.to_le_bytes().to_vec())
        );

        let transfer = engine()
            .execute_with_host_context(
                &stateful_context(contract, alice, Arc::clone(&state_dyn)),
                &token_bytecode(),
                &asset_input(1, bob, 35),
                WasmHostContext::transaction(WASM_ABI_STATEFUL_ASSETS, owner),
            )
            .unwrap();
        assert_eq!(transfer.status, VmExecutionStatus::Success);
        assert_eq!(
            state
                .get(&wasm_token_balance_key(&contract, &alice))
                .unwrap(),
            Some(65u128.to_le_bytes().to_vec())
        );
        assert_eq!(
            state.get(&wasm_token_balance_key(&contract, &bob)).unwrap(),
            Some(35u128.to_le_bytes().to_vec())
        );
    }

    #[test]
    fn unauthorized_token_mint_and_trapped_write_do_not_commit() {
        let contract = address(50, AddressType::Contract);
        let owner = address(51, AddressType::External);
        let attacker = address(52, AddressType::External);
        let recipient = address(53, AddressType::External);
        let state = Arc::new(TestState::new(contract));
        let state_dyn: Arc<dyn StateAccessor> = state.clone();

        let denied = engine()
            .execute_with_host_context(
                &stateful_context(contract, attacker, Arc::clone(&state_dyn)),
                &token_bytecode(),
                &asset_input(0, recipient, 10),
                WasmHostContext::transaction(WASM_ABI_STATEFUL_ASSETS, owner),
            )
            .unwrap();
        assert!(matches!(denied.status, VmExecutionStatus::Revert(_)));
        assert_eq!(
            state
                .get(&wasm_token_balance_key(&contract, &recipient))
                .unwrap(),
            None
        );

        let trapping = wat::parse_str(
            r#"(module
                (import "env" "nuls_token_mint" (func $mint (param i32 i32) (result i32)))
                (memory (export "memory") 1)
                (func (export "nuls_execute") (param $ptr i32) (param i32) (result i32)
                    local.get $ptr
                    i32.const 1
                    i32.add
                    local.get $ptr
                    i32.const 73
                    i32.add
                    call $mint
                    drop
                    unreachable))"#,
        )
        .unwrap();
        let trapped = engine()
            .execute_with_host_context(
                &stateful_context(contract, owner, Arc::clone(&state_dyn)),
                &trapping,
                &asset_input(0, recipient, 10),
                WasmHostContext::transaction(WASM_ABI_STATEFUL_ASSETS, owner),
            )
            .unwrap();
        assert!(matches!(trapped.status, VmExecutionStatus::Revert(_)));
        assert_eq!(
            state
                .get(&wasm_token_balance_key(&contract, &recipient))
                .unwrap(),
            None
        );
    }

    #[test]
    fn nft_mint_and_transfer_enforce_owner() {
        let contract = address(60, AddressType::Contract);
        let owner = address(61, AddressType::External);
        let alice = address(62, AddressType::External);
        let bob = address(63, AddressType::External);
        let token = [7u8; 32];
        let state = Arc::new(TestState::new(contract));
        let state_dyn: Arc<dyn StateAccessor> = state.clone();

        let mint = engine()
            .execute_with_host_context(
                &stateful_context(contract, owner, Arc::clone(&state_dyn)),
                &nft_bytecode(),
                &nft_input(0, token, alice),
                WasmHostContext::transaction(WASM_ABI_STATEFUL_ASSETS, owner),
            )
            .unwrap();
        assert_eq!(mint.status, VmExecutionStatus::Success);

        let transfer = engine()
            .execute_with_host_context(
                &stateful_context(contract, alice, Arc::clone(&state_dyn)),
                &nft_bytecode(),
                &nft_input(1, token, bob),
                WasmHostContext::transaction(WASM_ABI_STATEFUL_ASSETS, owner),
            )
            .unwrap();
        assert_eq!(transfer.status, VmExecutionStatus::Success);
        assert_eq!(
            state.get(&wasm_nft_owner_key(&contract, &token)).unwrap(),
            Some(bob.as_bytes().to_vec())
        );
    }

    #[test]
    fn generic_state_is_visible_within_simulation_but_never_committed() {
        let contract = address(70, AddressType::Contract);
        let owner = address(71, AddressType::External);
        let state = Arc::new(TestState::new(contract));
        let state_dyn: Arc<dyn StateAccessor> = state.clone();
        let bytecode = wat::parse_str(
            r#"(module
                (import "env" "nuls_store_output" (func $output (param i32 i32)))
                (import "env" "nuls_state_put" (func $put (param i32 i32 i32 i32) (result i32)))
                (import "env" "nuls_state_get" (func $get (param i32 i32 i32 i32) (result i32)))
                (memory (export "memory") 1)
                (data (i32.const 0) "key")
                (data (i32.const 16) "value")
                (func (export "nuls_execute") (param i32) (param i32) (result i32)
                    i32.const 0
                    i32.const 3
                    i32.const 16
                    i32.const 5
                    call $put
                    drop
                    i32.const 0
                    i32.const 3
                    i32.const 32
                    i32.const 16
                    call $get
                    i32.const 5
                    i32.ne
                    if
                      i32.const 1
                      return
                    end
                    i32.const 32
                    i32.const 5
                    call $output
                    i32.const 0))"#,
        )
        .unwrap();

        let simulated = engine()
            .execute_with_host_context(
                &stateful_context(contract, owner, Arc::clone(&state_dyn)),
                &bytecode,
                &[],
                WasmHostContext::simulation(WASM_ABI_STATEFUL_ASSETS, owner),
            )
            .unwrap();
        assert_eq!(simulated.status, VmExecutionStatus::Success);
        assert_eq!(simulated.output, b"value");
        assert_eq!(
            state
                .iter_by_prefix(&wasm_contract_state_prefix(&contract))
                .unwrap()
                .count(),
            0
        );

        let committed = engine()
            .execute_with_host_context(
                &stateful_context(contract, owner, Arc::clone(&state_dyn)),
                &bytecode,
                &[],
                WasmHostContext::transaction(WASM_ABI_STATEFUL_ASSETS, owner),
            )
            .unwrap();
        assert_eq!(committed.status, VmExecutionStatus::Success);
        assert_eq!(
            state
                .iter_by_prefix(&wasm_contract_state_prefix(&contract))
                .unwrap()
                .count(),
            1
        );
    }

    #[test]
    fn shipped_token_and_nft_wat_fixtures_compile_for_abi_v2() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        for (relative, input, expected_metadata) in [
            (
                "deploy/testnet/contracts/wasm/MarsTestToken.wat",
                vec![4u8; 89],
                br#"{"name":"Mars WASM Test Token","symbol":"MWT","decimals":8,"standard":"NRC20-WASM-v2"}"#.as_slice(),
            ),
            (
                "deploy/testnet/contracts/wasm/MarsTestNft.wat",
                vec![3u8; 105],
                br#"{"name":"Mars WASM Test NFT","symbol":"MWNFT","standard":"NRC721-WASM-v2","token_uri":"ipfs://mars-wasm-test-nft-v2"}"#.as_slice(),
            ),
        ] {
            let source = std::fs::read_to_string(root.join(relative)).unwrap();
            let bytecode = wat::parse_str(&source).unwrap();
            engine()
                .validate_bytecode_for_abi(&bytecode, WASM_ABI_STATEFUL_ASSETS)
                .unwrap();
            let contract = address(80, AddressType::Contract);
            let owner = address(81, AddressType::External);
            let state: Arc<dyn StateAccessor> = Arc::new(TestState::new(contract));
            let result = engine()
                .execute_with_host_context(
                    &stateful_context(contract, owner, state),
                    &bytecode,
                    &input,
                    WasmHostContext::simulation(WASM_ABI_STATEFUL_ASSETS, owner),
                )
                .unwrap();
            assert_eq!(result.status, VmExecutionStatus::Success);
            assert_eq!(result.output, expected_metadata);
        }
    }
}
