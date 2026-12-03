//! Move VM execution adapter for NULS Mars.
//!
//! The upstream Move runtime is pinned to an immutable Move-on-Aptos commit.
//! Global-resource writes are produced exclusively by an executed Move session
//! and committed through the node's atomic state-accessor boundary.

use std::{
    collections::{BTreeMap, BTreeSet},
    str::FromStr,
    sync::{Arc, Mutex},
};

use bytes::Bytes;
use move_binary_format::{
    access::ModuleAccess,
    deserializer::DeserializerConfig,
    errors::{PartialVMError, PartialVMResult, VMError, VMResult},
    file_format::{Bytecode, Visibility},
    CompiledModule,
};
use move_core_types::{
    account_address::AccountAddress,
    effects::Op,
    identifier::Identifier,
    language_storage::{ModuleId, StructTag, TypeTag},
    metadata::Metadata,
    value::{MoveTypeLayout, MoveValue},
    vm_status::StatusCode,
};
use move_vm_runtime::{
    module_traversal::{TraversalContext, TraversalStorage},
    move_vm::MoveVM,
    AsUnsyncModuleStorage, ModuleStorage, RuntimeEnvironment,
};
use move_vm_types::{
    code::ModuleBytesStorage,
    loaded_data::runtime_types::Type,
    resolver::{ModuleResolver, ResourceResolver},
};
use nuls_core::{Address, NulsHash};
use nuls_vm_core::{
    BufferedStateAccessor, ContractError, Result, StateAccessor, StateAccessorError, VmConfig,
    VmEngine, VmExecutionContext, VmExecutionResult, VmExecutionStatus, VmType,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
pub const MOVE_RUNTIME_REPO: &str = "https://github.com/move-language/move-on-aptos.git";
pub const MOVE_RUNTIME_BRANCH: &str = "main";
pub const MOVE_RUNTIME_REV: &str = "66a9fe4dfb8b4326f743337129fd32669abbcf68";
pub const MOVE_RUNTIME_TOOLCHAIN: &str = "1.96";
pub const MOVE_RUNTIME_EDITION: &str = "2021";
pub const MOVE_RUNTIME_WORKSPACE: &str = "language";
pub const MOVE_RUNTIME_PACKAGE_PATH: &str = "language/move-vm/runtime";
pub const MOVE_RUNTIME_TYPE_PATH: &str = "move_vm_runtime::move_vm::MoveVM";

pub const MOVE_RUNTIME_GIT_DEPENDENCY_SNIPPET: &str = r#"move-vm-runtime = { git = "https://github.com/move-language/move-on-aptos.git", rev = "66a9fe4dfb8b4326f743337129fd32669abbcf68", package = "move-vm-runtime", default-features = false }
move-core-types = { git = "https://github.com/move-language/move-on-aptos.git", rev = "66a9fe4dfb8b4326f743337129fd32669abbcf68", package = "move-core-types", default-features = false }
move-binary-format = { git = "https://github.com/move-language/move-on-aptos.git", rev = "66a9fe4dfb8b4326f743337129fd32669abbcf68", package = "move-binary-format", default-features = false }
move-vm-types = { git = "https://github.com/move-language/move-on-aptos.git", rev = "66a9fe4dfb8b4326f743337129fd32669abbcf68", package = "move-vm-types", default-features = false }"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MoveRuntimeSelection {
    pub repo: &'static str,
    pub branch: &'static str,
    pub rev: &'static str,
    pub toolchain: &'static str,
    pub edition: &'static str,
    pub workspace: &'static str,
    pub package_path: &'static str,
    pub vm_type_path: &'static str,
}

#[cfg(test)]
mod authenticated_global_state_tests {
    use super::*;
    use move_compiler::{
        compiled_unit::AnnotatedCompiledUnit,
        shared::{known_attributes::KnownAttribute, Flags, NumericalAddress},
        Compiler as MoveCompiler,
    };
    use nuls_core::{AddressType, ChainId, CryptoSuite};
    use nuls_vm_core::{StateAccessorError, StateIterator, StateMutation, StateResult};
    use std::{collections::BTreeMap, fs::File, io::Write};
    use tempfile::tempdir;

    struct TestState {
        address: Address,
        entries: Mutex<BTreeMap<Vec<u8>, Vec<u8>>>,
        fail_atomic: bool,
    }

    impl TestState {
        fn new(fail_atomic: bool) -> Self {
            Self {
                address: Address::from_public_key(
                    ChainId::new(1).unwrap(),
                    AddressType::External,
                    CryptoSuite::PqStandard,
                    [90; 32],
                ),
                entries: Mutex::new(BTreeMap::new()),
                fail_atomic,
            }
        }

        fn snapshot(&self) -> BTreeMap<Vec<u8>, Vec<u8>> {
            self.entries.lock().unwrap().clone()
        }
    }

    impl StateAccessor for TestState {
        fn contract_address(&self) -> &Address {
            &self.address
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
            if self.fail_atomic {
                return Err(nuls_vm_core::StateAccessorError::Storage(
                    "injected atomic failure".to_owned(),
                ));
            }
            let mut guard = self.entries.lock().unwrap();
            let mut staged = guard.clone();
            for mutation in mutations {
                match &mutation.value {
                    Some(value) => {
                        staged.insert(mutation.key.clone(), value.clone());
                    }
                    None => {
                        staged.remove(&mutation.key);
                    }
                }
            }
            *guard = staged;
            Ok(())
        }

        fn iter_contract_state(&self) -> StateResult<StateIterator> {
            Ok(Box::new(self.snapshot().into_iter()))
        }

        fn iter_by_prefix(&self, prefix: &[u8]) -> StateResult<StateIterator> {
            let prefix = prefix.to_vec();
            Ok(Box::new(
                self.snapshot()
                    .into_iter()
                    .filter(move |(key, _)| key.starts_with(&prefix)),
            ))
        }

        fn iter_range(&self, start: &[u8], end: &[u8]) -> StateResult<StateIterator> {
            let start = start.to_vec();
            let end = end.to_vec();
            Ok(Box::new(
                self.snapshot()
                    .into_iter()
                    .filter(move |(key, _)| key >= &start && key < &end),
            ))
        }
    }

    struct ReadOnlyTestState {
        inner: Arc<TestState>,
    }

    impl StateAccessor for ReadOnlyTestState {
        fn contract_address(&self) -> &Address {
            self.inner.contract_address()
        }

        fn is_read_only(&self) -> bool {
            true
        }

        fn get(&self, key: &[u8]) -> StateResult<Option<Vec<u8>>> {
            self.inner.get(key)
        }

        fn put(&self, _key: &[u8], _value: &[u8]) -> StateResult<()> {
            Err(StateAccessorError::ReadOnly)
        }

        fn delete(&self, _key: &[u8]) -> StateResult<()> {
            Err(StateAccessorError::ReadOnly)
        }

        fn iter_contract_state(&self) -> StateResult<StateIterator> {
            self.inner.iter_contract_state()
        }

        fn iter_by_prefix(&self, prefix: &[u8]) -> StateResult<StateIterator> {
            self.inner.iter_by_prefix(prefix)
        }

        fn iter_range(&self, start: &[u8], end: &[u8]) -> StateResult<StateIterator> {
            self.inner.iter_range(start, end)
        }
    }

    fn compile_modules(source: &str) -> Vec<CompiledModule> {
        let directory = tempdir().unwrap();
        let path = directory.path().join("contract.move");
        let mut file = File::create(&path).unwrap();
        writeln!(file, "{source}").unwrap();
        let (_, units) = MoveCompiler::from_files(
            vec![path.to_string_lossy().into_owned()],
            vec![],
            BTreeMap::<String, NumericalAddress>::new(),
            Flags::empty().set_skip_attribute_checks(false),
            KnownAttribute::get_all_attribute_names(),
        )
        .build_and_report()
        .unwrap();
        units
            .into_iter()
            .map(|unit| match unit {
                AnnotatedCompiledUnit::Module(module) => module.named_module.module,
                AnnotatedCompiledUnit::Script(_) => panic!("expected a module"),
            })
            .collect()
    }

    fn encode_module(module: &CompiledModule) -> Vec<u8> {
        let mut bytes = Vec::new();
        module.serialize(&mut bytes).unwrap();
        bytes
    }

    fn engine() -> MoveVmEngine {
        MoveVmEngine::new(VmConfig {
            default_vm_type: VmType::Move,
            enable_move: true,
            enable_wasm: false,
            ..VmConfig::default()
        })
        .unwrap()
    }

    fn context(state: Option<Arc<dyn StateAccessor>>) -> VmExecutionContext {
        VmExecutionContext {
            chain_id: 1,
            contract_address: None,
            caller: Some(Address::from_public_key(
                ChainId::new(1).unwrap(),
                AddressType::External,
                CryptoSuite::PqStandard,
                [7; 32],
            )),
            block_hash: NulsHash::digest(b"move-global-state"),
            block_height: 7,
            timestamp: 7,
            gas_limit: 100_000,
            state,
        }
    }

    fn call(function_name: &str, args: Vec<Vec<u8>>) -> Vec<u8> {
        MoveVmCall {
            module_name: "Counter".to_owned(),
            function_name: function_name.to_owned(),
            module_address: None,
            type_args: vec![],
            args,
        }
        .to_bytes()
        .unwrap()
    }

    fn counter_modules() -> Vec<CompiledModule> {
        compile_modules(
            r#"
            module 0x42::Counter {
                struct Counter has key { value: u64 }

                public entry fun publish(account: &signer, value: u64) {
                    move_to(account, Counter { value });
                }

                public entry fun increment_static(delta: u64) acquires Counter {
                    let counter = borrow_global_mut<Counter>(@0x42);
                    counter.value = counter.value + delta;
                }

                public entry fun delete_static() acquires Counter {
                    let Counter { value: _ } = move_from<Counter>(@0x42);
                }
            }
        "#,
        )
    }

    fn module_address_42() -> AccountAddress {
        AccountAddress::from_hex_literal("0x42").unwrap()
    }

    #[test]
    fn stateful_global_bytecode_is_accepted_by_the_protocol_verifier() {
        let module = counter_modules().pop().unwrap();
        assert!(engine().validate_bytecode(&encode_module(&module)).is_ok());
    }

    #[test]
    fn entry_execution_derives_resource_publish_from_the_authenticated_signer() {
        let module = counter_modules().pop().unwrap();
        let state = Arc::new(TestState::new(false));
        let execution_context = context(Some(state.clone()));
        let result = engine()
            .execute(
                &execution_context,
                &encode_module(&module),
                &call("publish", vec![bcs::to_bytes(&9u64).unwrap()]),
            )
            .unwrap();
        assert_eq!(result.status, VmExecutionStatus::Success);
        let caller = MoveVmEngine::move_caller_address(&execution_context).unwrap();
        let tag = StructTag {
            address: module_address_42(),
            module: Identifier::new("Counter").unwrap(),
            name: Identifier::new("Counter").unwrap(),
            type_args: vec![],
        };
        let key = MoveStorageKeyCodec::resource_key(&caller, &tag).unwrap();
        assert_eq!(
            state.get(&key).unwrap(),
            Some(bcs::to_bytes(&9u64).unwrap())
        );
    }

    #[test]
    fn stateful_move_simulation_reads_global_resources_without_committing() {
        let modules = compile_modules(
            r#"
            module 0x42::Counter {
                struct Counter has key { value: u64 }

                public entry fun read_value(owner: address): u64 acquires Counter {
                    borrow_global<Counter>(owner).value
                }
            }
            "#,
        );
        let bytecode = encode_module(&modules[0]);
        let chain_id = ChainId::new(1).unwrap();
        let contract_address = Address::from_public_key(
            chain_id,
            AddressType::External,
            CryptoSuite::PqStandard,
            [91; 32],
        );
        let canonical = Arc::new(TestState::new(false));
        let execution_context = context(None);
        let caller = MoveVmEngine::move_caller_address(&execution_context).unwrap();
        let tag = StructTag {
            address: module_address_42(),
            module: Identifier::new("Counter").unwrap(),
            name: Identifier::new("Counter").unwrap(),
            type_args: vec![],
        };
        let key = MoveStorageKeyCodec::resource_key(&caller, &tag).unwrap();
        canonical
            .put(&key, &bcs::to_bytes(&17u64).unwrap())
            .unwrap();
        let readonly: Arc<dyn StateAccessor> = Arc::new(ReadOnlyTestState {
            inner: Arc::clone(&canonical),
        });
        let overlay = Arc::new(BufferedStateAccessor::new_simulation(readonly));
        let mut simulation_context = context(Some(overlay));
        simulation_context.contract_address = Some(contract_address);
        let call = MoveVmCall {
            module_name: "Counter".to_owned(),
            function_name: "read_value".to_owned(),
            module_address: None,
            type_args: vec![],
            args: vec![bcs::to_bytes(&caller).unwrap()],
        };
        let result = engine()
            .execute(&simulation_context, &bytecode, &call.to_bytes().unwrap())
            .unwrap();
        assert_eq!(result.status, VmExecutionStatus::Success);
        let output = MoveVmExecutionOutput::from_bytes(&result.output).unwrap();
        assert_eq!(
            bcs::from_bytes::<u64>(&output.return_values[0]).unwrap(),
            17
        );
        assert_eq!(
            canonical.get(&key).unwrap(),
            Some(bcs::to_bytes(&17u64).unwrap())
        );
    }

    #[test]
    fn zero_gas_global_execution_cannot_create_a_resource() {
        let module = counter_modules().pop().unwrap();
        let state = Arc::new(TestState::new(false));
        let mut execution_context = context(Some(state.clone()));
        execution_context.gas_limit = 0;

        let result = engine()
            .execute(
                &execution_context,
                &encode_module(&module),
                &call("publish", vec![bcs::to_bytes(&9u64).unwrap()]),
            )
            .unwrap();

        assert_eq!(result.status, VmExecutionStatus::OutOfGas);
        assert!(state.snapshot().is_empty());
    }

    #[test]
    fn executed_move_changeset_updates_then_deletes_global_state_atomically() {
        let module = counter_modules().pop().unwrap();
        let state = Arc::new(TestState::new(false));
        let tag = StructTag {
            address: module_address_42(),
            module: Identifier::new("Counter").unwrap(),
            name: Identifier::new("Counter").unwrap(),
            type_args: vec![],
        };
        let key = MoveStorageKeyCodec::resource_key(&module_address_42(), &tag).unwrap();
        state.put(&key, &bcs::to_bytes(&5u64).unwrap()).unwrap();
        let execution_context = context(Some(state.clone()));
        let updated = engine()
            .execute(
                &execution_context,
                &encode_module(&module),
                &call("increment_static", vec![bcs::to_bytes(&4u64).unwrap()]),
            )
            .unwrap();
        assert_eq!(updated.status, VmExecutionStatus::Success);
        assert_eq!(
            state.get(&key).unwrap(),
            Some(bcs::to_bytes(&9u64).unwrap())
        );
        let deleted = engine()
            .execute(
                &execution_context,
                &encode_module(&module),
                &call("delete_static", vec![]),
            )
            .unwrap();
        assert_eq!(deleted.status, VmExecutionStatus::Success);
        assert_eq!(state.get(&key).unwrap(), None);
    }

    #[test]
    fn caller_supplied_effect_envelopes_cannot_be_treated_as_a_move_call() {
        let module = counter_modules().pop().unwrap();
        let state = Arc::new(TestState::new(false));
        let key = MoveStorageKeyCodec::resource_key(
            &module_address_42(),
            &StructTag {
                address: module_address_42(),
                module: Identifier::new("Counter").unwrap(),
                name: Identifier::new("Counter").unwrap(),
                type_args: vec![],
            },
        )
        .unwrap();
        let legacy = MoveStatefulExecutionInput {
            operations: vec![MoveStatefulOperation::PublishResource {
                key: MoveResourceKey {
                    account: module_address_42(),
                    struct_tag: MoveStorageKeyCodec::decode_resource_key(&key)
                        .unwrap()
                        .struct_tag,
                },
                data: b"attacker-controlled".to_vec(),
            }],
            commit: true,
        }
        .to_bytes()
        .unwrap();
        assert!(engine()
            .execute(
                &context(Some(state.clone())),
                &encode_module(&module),
                &legacy
            )
            .is_err());
        assert_eq!(state.get(&key).unwrap(), None);
    }

    #[test]
    fn failed_atomic_commit_never_partially_persists_move_resources() {
        let module = counter_modules().pop().unwrap();
        let state = Arc::new(TestState::new(true));
        let execution_context = context(Some(state.clone()));
        assert!(engine()
            .execute(
                &execution_context,
                &encode_module(&module),
                &call("publish", vec![bcs::to_bytes(&9u64).unwrap()]),
            )
            .is_err());
        assert!(state.snapshot().is_empty());
    }

    #[test]
    fn global_resource_execution_fails_closed_without_state() {
        let module = counter_modules().pop().unwrap();
        let error = engine()
            .execute(
                &context(None),
                &encode_module(&module),
                &call("publish", vec![bcs::to_bytes(&9u64).unwrap()]),
            )
            .unwrap_err();
        assert!(matches!(error, ContractError::InvalidConfig(_)));
    }
}

pub fn selected_move_runtime() -> MoveRuntimeSelection {
    MoveRuntimeSelection {
        repo: MOVE_RUNTIME_REPO,
        branch: MOVE_RUNTIME_BRANCH,
        rev: MOVE_RUNTIME_REV,
        toolchain: MOVE_RUNTIME_TOOLCHAIN,
        edition: MOVE_RUNTIME_EDITION,
        workspace: MOVE_RUNTIME_WORKSPACE,
        package_path: MOVE_RUNTIME_PACKAGE_PATH,
        vm_type_path: MOVE_RUNTIME_TYPE_PATH,
    }
}

pub fn selected_move_runtime_git_dependency_snippet() -> &'static str {
    MOVE_RUNTIME_GIT_DEPENDENCY_SNIPPET
}

pub mod runtime_pin_probe {
    use super::{selected_move_runtime, MoveRuntimeSelection};

    pub fn dependency_selection() -> MoveRuntimeSelection {
        selected_move_runtime()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MoveGlobalStorageUse {
    pub module: String,
    pub function: String,
    pub reasons: Vec<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MoveRuntimeCompatibilityReport {
    pub global_storage_uses: Vec<MoveGlobalStorageUse>,
}

impl MoveRuntimeCompatibilityReport {
    pub fn requires_stateful_execution_surface(&self) -> bool {
        !self.global_storage_uses.is_empty()
    }

    pub fn unsupported_surface_message(&self, surface_name: &str) -> Option<String> {
        if !self.requires_stateful_execution_surface() {
            return None;
        }

        let unsupported = self
            .global_storage_uses
            .iter()
            .map(|usage| {
                format!(
                    "{}::{} [{}]",
                    usage.module,
                    usage.function,
                    usage.reasons.join(", ")
                )
            })
            .collect::<Vec<_>>()
            .join("; ");
        Some(format!(
            "move bytecode requires a stateful global-storage execution surface, but {surface_name} currently exposes only package/module resolution. Unsupported functions: {unsupported}"
        ))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MoveExecutionSurfaceKind {
    StatelessPackageOnly,
    StatefulGlobalStorage,
}

impl MoveExecutionSurfaceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::StatelessPackageOnly => "stateless-package-only",
            Self::StatefulGlobalStorage => "stateful-global-storage",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MoveExecutionPlan {
    pub surface_kind: MoveExecutionSurfaceKind,
    pub compatibility: MoveRuntimeCompatibilityReport,
}

impl MoveExecutionPlan {
    pub fn for_modules(modules: &[CompiledModule]) -> Self {
        let compatibility = analyze_runtime_compatibility(modules);
        let surface_kind = if compatibility.requires_stateful_execution_surface() {
            MoveExecutionSurfaceKind::StatefulGlobalStorage
        } else {
            MoveExecutionSurfaceKind::StatelessPackageOnly
        };
        Self {
            surface_kind,
            compatibility,
        }
    }

    pub fn requires_stateful_surface(&self) -> bool {
        self.surface_kind == MoveExecutionSurfaceKind::StatefulGlobalStorage
    }
}

pub fn analyze_runtime_compatibility(modules: &[CompiledModule]) -> MoveRuntimeCompatibilityReport {
    let global_storage_uses = modules
        .iter()
        .flat_map(|module| {
            module.function_defs().iter().filter_map(|function_def| {
                let mut reasons = Vec::new();
                if !function_def.acquires_global_resources.is_empty() {
                    reasons.push("acquires_global_resources");
                }
                if let Some(code) = &function_def.code {
                    for bytecode in &code.code {
                        let Some(reason) = global_storage_opcode_name(bytecode) else {
                            continue;
                        };
                        if !reasons.contains(&reason) {
                            reasons.push(reason);
                        }
                    }
                }
                if reasons.is_empty() {
                    return None;
                }

                let function_handle = module.function_handle_at(function_def.function);
                Some(MoveGlobalStorageUse {
                    module: module.self_id().to_string(),
                    function: module
                        .identifier_at(function_handle.name)
                        .as_str()
                        .to_owned(),
                    reasons,
                })
            })
        })
        .collect();

    MoveRuntimeCompatibilityReport {
        global_storage_uses,
    }
}

fn global_storage_opcode_name(bytecode: &Bytecode) -> Option<&'static str> {
    match bytecode {
        Bytecode::Exists(_) => Some("Exists"),
        Bytecode::ExistsGeneric(_) => Some("ExistsGeneric"),
        Bytecode::MoveFrom(_) => Some("MoveFrom"),
        Bytecode::MoveFromGeneric(_) => Some("MoveFromGeneric"),
        Bytecode::MoveTo(_) => Some("MoveTo"),
        Bytecode::MoveToGeneric(_) => Some("MoveToGeneric"),
        Bytecode::MutBorrowGlobal(_) => Some("MutBorrowGlobal"),
        Bytecode::MutBorrowGlobalGeneric(_) => Some("MutBorrowGlobalGeneric"),
        Bytecode::ImmBorrowGlobal(_) => Some("ImmBorrowGlobal"),
        Bytecode::ImmBorrowGlobalGeneric(_) => Some("ImmBorrowGlobalGeneric"),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveVmPackage {
    pub modules: Vec<Vec<u8>>,
}

impl MoveVmPackage {
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        bcs::to_bytes(self).map_err(|err| {
            ContractError::InvalidBytecode(format!("move package bcs encode failed: {err}"))
        })
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        bcs::from_bytes(bytes).map_err(|err| {
            ContractError::InvalidBytecode(format!("move package bcs decode failed: {err}"))
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveVmCall {
    pub module_name: String,
    pub function_name: String,
    pub module_address: Option<[u8; AccountAddress::LENGTH]>,
    pub type_args: Vec<String>,
    pub args: Vec<Vec<u8>>,
}

impl MoveVmCall {
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        bcs::to_bytes(self).map_err(|err| {
            ContractError::InvalidBytecode(format!("move call bcs encode failed: {err}"))
        })
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        bcs::from_bytes(bytes).map_err(|err| {
            ContractError::InvalidBytecode(format!("move call bcs decode failed: {err}"))
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveVmExecutionOutput {
    pub return_type_tags: Vec<String>,
    pub return_values: Vec<Vec<u8>>,
}

impl MoveVmExecutionOutput {
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        bcs::to_bytes(self).map_err(|err| {
            ContractError::InvalidBytecode(format!("move output bcs encode failed: {err}"))
        })
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        bcs::from_bytes(bytes).map_err(|err| {
            ContractError::InvalidBytecode(format!("move output bcs decode failed: {err}"))
        })
    }

    pub fn from_stateless_execution_result(
        result: &VmExecutionResult,
    ) -> Result<MoveStatefulExecutionOutput> {
        let results = if result.status == VmExecutionStatus::Success && !result.output.is_empty() {
            let decoded = Self::from_bytes(&result.output)?;
            decoded
                .return_values
                .into_iter()
                .map(MoveStatefulExecutionValue::Bytes)
                .collect()
        } else {
            Vec::new()
        };
        Ok(MoveStatefulExecutionOutput {
            results,
            change_set: MoveSessionChangeSet::default(),
            committed: false,
        })
    }
}

const MOVE_RESOURCE_KEY_PREFIX: &[u8] = b"move:res:v1:";
const MOVE_MODULE_KEY_PREFIX: &[u8] = b"move:mod:v1:";
const MOVE_NULS_TO_MOVE_KEY_PREFIX: &[u8] = b"move:addr:n2m:v1:";
const MOVE_MOVE_TO_NULS_KEY_PREFIX: &[u8] = b"move:addr:m2n:v1:";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveResourceKey {
    pub account: AccountAddress,
    pub struct_tag: StructTag,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveModuleKey {
    pub module_id: ModuleId,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MoveAddressBinding {
    pub nuls_address: Address,
    pub move_address: AccountAddress,
}

#[derive(Serialize, Deserialize)]
struct MoveAddressBindingSerde {
    nuls_address: Vec<u8>,
    move_address: AccountAddress,
}

impl Serialize for MoveAddressBinding {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        MoveAddressBindingSerde {
            nuls_address: self.nuls_address.as_bytes().to_vec(),
            move_address: self.move_address,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for MoveAddressBinding {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = MoveAddressBindingSerde::deserialize(deserializer)?;
        let nuls_address =
            Address::try_from_slice(&wire.nuls_address).map_err(serde::de::Error::custom)?;
        Ok(Self {
            nuls_address,
            move_address: wire.move_address,
        })
    }
}

pub struct MoveStorageKeyCodec;

impl MoveStorageKeyCodec {
    pub fn resource_prefix(account: &AccountAddress) -> Vec<u8> {
        let mut key = Vec::with_capacity(MOVE_RESOURCE_KEY_PREFIX.len() + AccountAddress::LENGTH);
        key.extend_from_slice(MOVE_RESOURCE_KEY_PREFIX);
        key.extend_from_slice(account.as_ref());
        key
    }

    pub fn resource_key(account: &AccountAddress, struct_tag: &StructTag) -> Result<Vec<u8>> {
        let struct_tag_bytes = bcs::to_bytes(struct_tag).map_err(|err| {
            ContractError::InvalidConfig(format!(
                "failed to encode move struct tag for storage key: {err}"
            ))
        })?;
        let mut key = Self::resource_prefix(account);
        key.extend_from_slice(&struct_tag_bytes);
        Ok(key)
    }

    pub fn decode_resource_key(key: &[u8]) -> Result<MoveResourceKey> {
        if !key.starts_with(MOVE_RESOURCE_KEY_PREFIX) {
            return Err(ContractError::InvalidConfig(
                "resource key does not use move resource prefix".to_owned(),
            ));
        }
        let payload = &key[MOVE_RESOURCE_KEY_PREFIX.len()..];
        if payload.len() < AccountAddress::LENGTH {
            return Err(ContractError::InvalidConfig(
                "resource key payload is shorter than account address".to_owned(),
            ));
        }
        let (account_bytes, struct_tag_bytes) = payload.split_at(AccountAddress::LENGTH);
        let struct_tag = bcs::from_bytes(struct_tag_bytes).map_err(|err| {
            ContractError::InvalidConfig(format!(
                "failed to decode move struct tag from resource key: {err}"
            ))
        })?;
        Ok(MoveResourceKey {
            account: AccountAddress::new(
                account_bytes
                    .try_into()
                    .expect("account address split must preserve exact width"),
            ),
            struct_tag,
        })
    }

    pub fn module_key(module_id: &ModuleId) -> Result<Vec<u8>> {
        let module_name = module_id.name().as_str().as_bytes();
        let mut key = Vec::with_capacity(
            MOVE_MODULE_KEY_PREFIX.len() + AccountAddress::LENGTH + 4 + module_name.len(),
        );
        key.extend_from_slice(MOVE_MODULE_KEY_PREFIX);
        key.extend_from_slice(module_id.address().as_ref());
        key.extend_from_slice(&(module_name.len() as u32).to_be_bytes());
        key.extend_from_slice(module_name);
        Ok(key)
    }

    pub fn decode_module_key(key: &[u8]) -> Result<MoveModuleKey> {
        if !key.starts_with(MOVE_MODULE_KEY_PREFIX) {
            return Err(ContractError::InvalidConfig(
                "module key does not use move module prefix".to_owned(),
            ));
        }
        let payload = &key[MOVE_MODULE_KEY_PREFIX.len()..];
        if payload.len() < AccountAddress::LENGTH + 4 {
            return Err(ContractError::InvalidConfig(
                "module key payload is too short".to_owned(),
            ));
        }
        let (account_bytes, rest) = payload.split_at(AccountAddress::LENGTH);
        let (name_len_bytes, name_bytes) = rest.split_at(4);
        let name_len = u32::from_be_bytes(
            name_len_bytes
                .try_into()
                .expect("module name length is encoded with four bytes"),
        ) as usize;
        if name_bytes.len() != name_len {
            return Err(ContractError::InvalidConfig(format!(
                "module key name length mismatch: expected {name_len}, got {}",
                name_bytes.len()
            )));
        }
        let name = std::str::from_utf8(name_bytes).map_err(|err| {
            ContractError::InvalidConfig(format!(
                "module key contains invalid utf8 module name: {err}"
            ))
        })?;
        let module_id = ModuleId::new(
            AccountAddress::new(
                account_bytes
                    .try_into()
                    .expect("account address split must preserve exact width"),
            ),
            Identifier::new(name).map_err(|err| {
                ContractError::InvalidConfig(format!(
                    "module key contains invalid module identifier: {err}"
                ))
            })?,
        );
        Ok(MoveModuleKey { module_id })
    }

    pub fn nuls_to_move_address_key(address: &Address) -> Vec<u8> {
        let mut key =
            Vec::with_capacity(MOVE_NULS_TO_MOVE_KEY_PREFIX.len() + address.as_bytes().len());
        key.extend_from_slice(MOVE_NULS_TO_MOVE_KEY_PREFIX);
        key.extend_from_slice(address.as_bytes());
        key
    }

    pub fn move_to_nuls_address_key(address: &AccountAddress) -> Vec<u8> {
        let mut key =
            Vec::with_capacity(MOVE_MOVE_TO_NULS_KEY_PREFIX.len() + AccountAddress::LENGTH);
        key.extend_from_slice(MOVE_MOVE_TO_NULS_KEY_PREFIX);
        key.extend_from_slice(address.as_ref());
        key
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MoveResourceChangeKind {
    Publish,
    Update,
    Delete,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveResourceChange {
    pub kind: MoveResourceChangeKind,
    pub key: MoveResourceKey,
    pub storage_key: Vec<u8>,
    pub data: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MoveSessionEffect {
    Resource(MoveResourceChange),
    ModuleWrite {
        key: MoveModuleKey,
        storage_key: Vec<u8>,
        bytecode: Vec<u8>,
    },
    AddressBindingWrite {
        binding: MoveAddressBinding,
        nuls_to_move_storage_key: Vec<u8>,
        move_to_nuls_storage_key: Vec<u8>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MoveSessionChangeSet {
    pub effects: Vec<MoveSessionEffect>,
}

impl MoveSessionChangeSet {
    pub fn is_empty(&self) -> bool {
        self.effects.is_empty()
    }

    pub fn len(&self) -> usize {
        self.effects.len()
    }

    pub fn to_runtime_effects(&self) -> Result<Vec<MoveRuntimeEffect>> {
        self.effects
            .iter()
            .map(MoveSessionEffect::to_runtime_effect)
            .collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MoveStatefulBackendKind {
    Protocol,
    RuntimeBacked,
}

impl MoveStatefulBackendKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Protocol => "protocol",
            Self::RuntimeBacked => "runtime-backed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MoveStatefulOperation {
    LoadResource {
        key: MoveResourceKey,
    },
    ResourceExists {
        key: MoveResourceKey,
    },
    PublishResource {
        key: MoveResourceKey,
        data: Vec<u8>,
    },
    UpdateResource {
        key: MoveResourceKey,
        data: Vec<u8>,
    },
    DeleteResource {
        key: MoveResourceKey,
    },
    LoadModule {
        key: MoveModuleKey,
    },
    WriteModule {
        key: MoveModuleKey,
        bytecode: Vec<u8>,
    },
    WriteAddressBinding {
        binding: MoveAddressBinding,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MoveStatefulExecutionValue {
    None,
    Bytes(Vec<u8>),
    Bool(bool),
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MoveStatefulExecutionInput {
    pub operations: Vec<MoveStatefulOperation>,
    pub commit: bool,
}

impl MoveStatefulExecutionInput {
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        bcs::to_bytes(self).map_err(|err| {
            ContractError::InvalidBytecode(format!(
                "move stateful execution input bcs encode failed: {err}"
            ))
        })
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        bcs::from_bytes(bytes).map_err(|err| {
            ContractError::InvalidBytecode(format!(
                "move stateful execution input bcs decode failed: {err}"
            ))
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MoveRuntimeEffect {
    PublishResource {
        key: MoveResourceKey,
        data: Vec<u8>,
    },
    UpdateResource {
        key: MoveResourceKey,
        data: Vec<u8>,
    },
    DeleteResource {
        key: MoveResourceKey,
    },
    WriteModule {
        key: MoveModuleKey,
        bytecode: Vec<u8>,
    },
    WriteAddressBinding {
        binding: MoveAddressBinding,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MoveRuntimeEffectsExecutionInput {
    pub results: Vec<MoveStatefulExecutionValue>,
    pub effects: Vec<MoveRuntimeEffect>,
    pub commit: bool,
}

impl MoveRuntimeEffectsExecutionInput {
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        bcs::to_bytes(self).map_err(|err| {
            ContractError::InvalidBytecode(format!(
                "move runtime effects input bcs encode failed: {err}"
            ))
        })
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        bcs::from_bytes(bytes).map_err(|err| {
            ContractError::InvalidBytecode(format!(
                "move runtime effects input bcs decode failed: {err}"
            ))
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MoveRuntimeBridgeFormat {
    CapturedEffectsV1,
    MoveTraceExternalV1,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveRuntimeBridgeEnvelope {
    pub format: MoveRuntimeBridgeFormat,
    pub payload: Vec<u8>,
}

impl MoveRuntimeBridgeEnvelope {
    pub fn captured_effects_v1(input: &MoveRuntimeEffectsExecutionInput) -> Result<Self> {
        Ok(Self {
            format: MoveRuntimeBridgeFormat::CapturedEffectsV1,
            payload: bcs::to_bytes(input).map_err(|err| {
                ContractError::InvalidBytecode(format!(
                    "move runtime bridge envelope bcs encode failed: {err}"
                ))
            })?,
        })
    }

    pub fn move_trace_external_v1(trace_bytes: Vec<u8>) -> Self {
        Self {
            format: MoveRuntimeBridgeFormat::MoveTraceExternalV1,
            payload: trace_bytes,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MoveRuntimeBackedExecutionInput {
    pub results: Vec<MoveStatefulExecutionValue>,
    pub effects: Vec<MoveRuntimeEffect>,
    pub commit: bool,
}

impl From<MoveRuntimeEffectsExecutionInput> for MoveRuntimeBackedExecutionInput {
    fn from(value: MoveRuntimeEffectsExecutionInput) -> Self {
        Self {
            results: value.results,
            effects: value.effects,
            commit: value.commit,
        }
    }
}

impl MoveRuntimeBackedExecutionInput {
    pub fn from_stateful_output(output: &MoveStatefulExecutionOutput) -> Result<Self> {
        Ok(Self {
            results: output.results.clone(),
            effects: output.change_set.to_runtime_effects()?,
            commit: output.committed,
        })
    }
}

impl MoveSessionEffect {
    pub fn to_runtime_effect(&self) -> Result<MoveRuntimeEffect> {
        match self {
            MoveSessionEffect::Resource(change) => match change.kind {
                MoveResourceChangeKind::Publish => Ok(MoveRuntimeEffect::PublishResource {
                    key: change.key.clone(),
                    data: change.data.clone().ok_or_else(|| {
                        ContractError::InvalidConfig(
                            "publish resource change is missing payload bytes".to_owned(),
                        )
                    })?,
                }),
                MoveResourceChangeKind::Update => Ok(MoveRuntimeEffect::UpdateResource {
                    key: change.key.clone(),
                    data: change.data.clone().ok_or_else(|| {
                        ContractError::InvalidConfig(
                            "update resource change is missing payload bytes".to_owned(),
                        )
                    })?,
                }),
                MoveResourceChangeKind::Delete => Ok(MoveRuntimeEffect::DeleteResource {
                    key: change.key.clone(),
                }),
            },
            MoveSessionEffect::ModuleWrite { key, bytecode, .. } => {
                Ok(MoveRuntimeEffect::WriteModule {
                    key: key.clone(),
                    bytecode: bytecode.clone(),
                })
            }
            MoveSessionEffect::AddressBindingWrite { binding, .. } => {
                Ok(MoveRuntimeEffect::WriteAddressBinding {
                    binding: binding.clone(),
                })
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MoveStatefulSurfaceInput {
    Protocol(MoveStatefulExecutionInput),
    RuntimeBridge(MoveRuntimeBridgeEnvelope),
    #[allow(deprecated)]
    RuntimeEffects(MoveRuntimeEffectsExecutionInput),
}

impl MoveStatefulSurfaceInput {
    pub fn backend_kind(&self) -> MoveStatefulBackendKind {
        match self {
            Self::Protocol(_) => MoveStatefulBackendKind::Protocol,
            Self::RuntimeBridge(_) | Self::RuntimeEffects(_) => {
                MoveStatefulBackendKind::RuntimeBacked
            }
        }
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        bcs::to_bytes(self).map_err(|err| {
            ContractError::InvalidBytecode(format!(
                "move stateful surface input bcs encode failed: {err}"
            ))
        })
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if let Ok(envelope) = bcs::from_bytes(bytes) {
            return Ok(envelope);
        }
        MoveStatefulExecutionInput::from_bytes(bytes).map(Self::Protocol)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MoveStatefulExecutionOutput {
    pub results: Vec<MoveStatefulExecutionValue>,
    pub change_set: MoveSessionChangeSet,
    pub committed: bool,
}

impl MoveStatefulExecutionOutput {
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        bcs::to_bytes(self).map_err(|err| {
            ContractError::InvalidBytecode(format!(
                "move stateful execution output bcs encode failed: {err}"
            ))
        })
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        bcs::from_bytes(bytes).map_err(|err| {
            ContractError::InvalidBytecode(format!(
                "move stateful execution output bcs decode failed: {err}"
            ))
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MoveStatefulSavepoint {
    buffered_mutation_count: usize,
    effect_count: usize,
}

#[derive(Clone)]
pub struct MoveStatefulSessionAdapter {
    base_state: Arc<dyn StateAccessor>,
    buffered_state: Arc<BufferedStateAccessor>,
    effects: Arc<Mutex<Vec<MoveSessionEffect>>>,
}

impl MoveStatefulSessionAdapter {
    pub fn from_execution_context(context: &VmExecutionContext) -> Result<Self> {
        let base_state = context.state.clone().ok_or_else(|| {
            ContractError::InvalidConfig(
                "move stateful execution requires context.state to be present".to_owned(),
            )
        })?;
        let buffered_state = Arc::new(BufferedStateAccessor::new(base_state.clone()));
        Ok(Self {
            base_state,
            buffered_state,
            effects: Arc::new(Mutex::new(Vec::new())),
        })
    }

    pub fn contract_state(&self) -> Arc<dyn StateAccessor> {
        self.base_state.clone()
    }

    pub fn buffered_state(&self) -> Arc<BufferedStateAccessor> {
        self.buffered_state.clone()
    }

    pub fn savepoint(&self) -> Result<MoveStatefulSavepoint> {
        Ok(MoveStatefulSavepoint {
            buffered_mutation_count: self
                .buffered_state
                .savepoint()
                .map_err(Self::map_state_error)?,
            effect_count: self
                .effects
                .lock()
                .map(|effects| effects.len())
                .map_err(|_| {
                    ContractError::InvalidConfig(
                        "move stateful session effects lock poisoned".to_owned(),
                    )
                })?,
        })
    }

    pub fn rollback_to(&self, savepoint: MoveStatefulSavepoint) -> Result<()> {
        self.buffered_state
            .rollback_to(savepoint.buffered_mutation_count)
            .map_err(Self::map_state_error)?;
        self.effects
            .lock()
            .map(|mut effects| effects.truncate(savepoint.effect_count))
            .map_err(|_| {
                ContractError::InvalidConfig(
                    "move stateful session effects lock poisoned".to_owned(),
                )
            })
    }

    pub fn rollback(&self) -> Result<()> {
        self.buffered_state
            .rollback()
            .map_err(Self::map_state_error)?;
        self.effects
            .lock()
            .map(|mut effects| effects.clear())
            .map_err(|_| {
                ContractError::InvalidConfig(
                    "move stateful session effects lock poisoned".to_owned(),
                )
            })
    }

    pub fn commit(&self) -> Result<MoveSessionChangeSet> {
        let change_set = self.pending_change_set()?;
        self.buffered_state
            .commit()
            .map_err(Self::map_state_error)?;
        self.effects
            .lock()
            .map(|mut effects| effects.clear())
            .map_err(|_| {
                ContractError::InvalidConfig(
                    "move stateful session effects lock poisoned".to_owned(),
                )
            })?;
        Ok(change_set)
    }

    pub fn pending_mutation_count(&self) -> Result<usize> {
        self.buffered_state
            .pending_mutation_count()
            .map_err(Self::map_state_error)
    }

    pub fn pending_change_set(&self) -> Result<MoveSessionChangeSet> {
        self.effects
            .lock()
            .map(|effects| MoveSessionChangeSet {
                effects: effects.clone(),
            })
            .map_err(|_| {
                ContractError::InvalidConfig(
                    "move stateful session effects lock poisoned".to_owned(),
                )
            })
    }

    pub fn load_resource(
        &self,
        account: &AccountAddress,
        struct_tag: &StructTag,
    ) -> Result<Option<Vec<u8>>> {
        let storage_key = MoveStorageKeyCodec::resource_key(account, struct_tag)?;
        self.buffered_state
            .get(&storage_key)
            .map_err(Self::map_state_error)
    }

    pub fn resource_exists(
        &self,
        account: &AccountAddress,
        struct_tag: &StructTag,
    ) -> Result<bool> {
        Ok(self.load_resource(account, struct_tag)?.is_some())
    }

    pub fn publish_resource(
        &self,
        account: &AccountAddress,
        struct_tag: &StructTag,
        data: &[u8],
    ) -> Result<()> {
        if self.resource_exists(account, struct_tag)? {
            return Err(ContractError::InvalidConfig(format!(
                "move resource already exists for {}::{}::{}",
                struct_tag.address, struct_tag.module, struct_tag.name
            )));
        }
        let storage_key = MoveStorageKeyCodec::resource_key(account, struct_tag)?;
        self.buffered_state
            .put(&storage_key, data)
            .map_err(Self::map_state_error)?;
        self.record_effect(MoveSessionEffect::Resource(MoveResourceChange {
            kind: MoveResourceChangeKind::Publish,
            key: MoveResourceKey {
                account: *account,
                struct_tag: struct_tag.clone(),
            },
            storage_key,
            data: Some(data.to_vec()),
        }))
    }

    pub fn update_resource(
        &self,
        account: &AccountAddress,
        struct_tag: &StructTag,
        data: &[u8],
    ) -> Result<()> {
        let storage_key = MoveStorageKeyCodec::resource_key(account, struct_tag)?;
        self.buffered_state
            .put(&storage_key, data)
            .map_err(Self::map_state_error)?;
        self.record_effect(MoveSessionEffect::Resource(MoveResourceChange {
            kind: MoveResourceChangeKind::Update,
            key: MoveResourceKey {
                account: *account,
                struct_tag: struct_tag.clone(),
            },
            storage_key,
            data: Some(data.to_vec()),
        }))
    }

    pub fn delete_resource(&self, account: &AccountAddress, struct_tag: &StructTag) -> Result<()> {
        if !self.resource_exists(account, struct_tag)? {
            return Err(ContractError::InvalidConfig(format!(
                "move resource does not exist for {}::{}::{}",
                struct_tag.address, struct_tag.module, struct_tag.name
            )));
        }
        let storage_key = MoveStorageKeyCodec::resource_key(account, struct_tag)?;
        self.buffered_state
            .delete(&storage_key)
            .map_err(Self::map_state_error)?;
        self.record_effect(MoveSessionEffect::Resource(MoveResourceChange {
            kind: MoveResourceChangeKind::Delete,
            key: MoveResourceKey {
                account: *account,
                struct_tag: struct_tag.clone(),
            },
            storage_key,
            data: None,
        }))
    }

    pub fn load_module(&self, module_id: &ModuleId) -> Result<Option<Vec<u8>>> {
        let storage_key = MoveStorageKeyCodec::module_key(module_id)?;
        self.buffered_state
            .get(&storage_key)
            .map_err(Self::map_state_error)
    }

    pub fn write_module(&self, module_id: &ModuleId, bytecode: &[u8]) -> Result<()> {
        let storage_key = MoveStorageKeyCodec::module_key(module_id)?;
        self.buffered_state
            .put(&storage_key, bytecode)
            .map_err(Self::map_state_error)?;
        self.record_effect(MoveSessionEffect::ModuleWrite {
            key: MoveModuleKey {
                module_id: module_id.clone(),
            },
            storage_key,
            bytecode: bytecode.to_vec(),
        })
    }

    pub fn write_address_binding(
        &self,
        nuls_address: &Address,
        move_address: &AccountAddress,
    ) -> Result<()> {
        let nuls_to_move_storage_key = MoveStorageKeyCodec::nuls_to_move_address_key(nuls_address);
        let move_to_nuls_storage_key = MoveStorageKeyCodec::move_to_nuls_address_key(move_address);
        self.buffered_state
            .put(&nuls_to_move_storage_key, move_address.as_ref())
            .map_err(Self::map_state_error)?;
        self.buffered_state
            .put(&move_to_nuls_storage_key, nuls_address.as_bytes())
            .map_err(Self::map_state_error)?;
        self.record_effect(MoveSessionEffect::AddressBindingWrite {
            binding: MoveAddressBinding {
                nuls_address: *nuls_address,
                move_address: *move_address,
            },
            nuls_to_move_storage_key,
            move_to_nuls_storage_key,
        })
    }

    fn map_state_error(err: StateAccessorError) -> ContractError {
        ContractError::InvalidConfig(format!("move stateful session failed: {err}"))
    }

    fn record_effect(&self, effect: MoveSessionEffect) -> Result<()> {
        self.effects
            .lock()
            .map(|mut effects| effects.push(effect))
            .map_err(|_| {
                ContractError::InvalidConfig(
                    "move stateful session effects lock poisoned".to_owned(),
                )
            })
    }
}

struct MovePackageStorage {
    modules: BTreeMap<ModuleId, Bytes>,
    allowed_modules: BTreeSet<ModuleId>,
    state: Option<Arc<dyn StateAccessor>>,
}

impl MovePackageStorage {
    fn new(modules: &[CompiledModule], state: Option<Arc<dyn StateAccessor>>) -> Result<Self> {
        let mut module_bytes = BTreeMap::new();
        let mut allowed_modules = BTreeSet::new();
        for module in modules {
            let module_id = module.self_id();
            let mut bytes = Vec::new();
            module.serialize(&mut bytes).map_err(|err| {
                ContractError::InvalidBytecode(format!(
                    "failed to serialize verified Move module: {err}"
                ))
            })?;
            if module_bytes
                .insert(module_id.clone(), Bytes::from(bytes))
                .is_some()
            {
                return Err(ContractError::InvalidBytecode(format!(
                    "Move package contains duplicate module {module_id}"
                )));
            }
            allowed_modules.insert(module_id);
        }
        Ok(Self {
            modules: module_bytes,
            allowed_modules,
            state,
        })
    }

    fn storage_error(message: impl Into<String>) -> move_binary_format::errors::PartialVMError {
        PartialVMError::new(StatusCode::STORAGE_ERROR).with_message(message.into())
    }

    fn state(&self) -> PartialVMResult<&Arc<dyn StateAccessor>> {
        self.state.as_ref().ok_or_else(|| {
            Self::storage_error("Move global-resource execution requires a state accessor")
        })
    }

    fn ensure_resource_owner(&self, struct_tag: &StructTag) -> PartialVMResult<()> {
        let module_id = ModuleId::new(struct_tag.address, struct_tag.module.clone());
        if self.allowed_modules.contains(&module_id) {
            Ok(())
        } else {
            Err(Self::storage_error(format!(
                "Move resource type {struct_tag} is not owned by the deployed contract package"
            )))
        }
    }
}

impl ModuleBytesStorage for MovePackageStorage {
    fn fetch_module_bytes(
        &self,
        address: &AccountAddress,
        module_name: &move_core_types::identifier::IdentStr,
    ) -> VMResult<Option<Bytes>> {
        Ok(self
            .modules
            .get(&ModuleId::new(*address, module_name.to_owned()))
            .cloned())
    }
}

impl ModuleResolver for MovePackageStorage {
    fn get_module_metadata(&self, _module_id: &ModuleId) -> Vec<Metadata> {
        Vec::new()
    }

    fn get_module(&self, module_id: &ModuleId) -> PartialVMResult<Option<Bytes>> {
        Ok(self.modules.get(module_id).cloned())
    }
}

impl ResourceResolver for MovePackageStorage {
    fn get_resource_bytes_with_metadata_and_layout(
        &self,
        address: &AccountAddress,
        struct_tag: &StructTag,
        _metadata: &[Metadata],
        _layout: Option<&MoveTypeLayout>,
    ) -> PartialVMResult<(Option<Bytes>, usize)> {
        self.ensure_resource_owner(struct_tag)?;
        let key = MoveStorageKeyCodec::resource_key(address, struct_tag)
            .map_err(|err| Self::storage_error(err.to_string()))?;
        let value = self
            .state()?
            .get(&key)
            .map_err(|err| Self::storage_error(err.to_string()))?;
        let size = value.as_ref().map_or(0, Vec::len);
        Ok((value.map(Bytes::from), size))
    }
}

/// A deterministic, bounded gas meter for the generic Move runtime. Every VM
/// metering callback consumes at least one NULS gas unit; external data loads
/// and native charges consume their supplied quantity as well. This closes the
/// unmetered execution path while keeping the chain-level gas unit stable.
struct NulsMoveGasMeter {
    remaining: u64,
}

impl NulsMoveGasMeter {
    fn new(limit: u64) -> Self {
        Self { remaining: limit }
    }

    fn charge(&mut self, units: u64) -> PartialVMResult<()> {
        let units = units.max(1);
        if self.remaining < units {
            self.remaining = 0;
            return Err(PartialVMError::new(StatusCode::OUT_OF_GAS));
        }
        self.remaining -= units;
        Ok(())
    }

    fn charge_bytes(
        &mut self,
        bytes: move_core_types::gas_algebra::NumBytes,
    ) -> PartialVMResult<()> {
        self.charge(u64::from(bytes).saturating_add(1))
    }
}

impl move_vm_types::gas::GasMeter for NulsMoveGasMeter {
    fn balance_internal(&self) -> move_core_types::gas_algebra::InternalGas {
        self.remaining.into()
    }

    fn charge_simple_instr(
        &mut self,
        _: move_vm_types::gas::SimpleInstruction,
    ) -> PartialVMResult<()> {
        self.charge(1)
    }
    fn charge_br_true(
        &mut self,
        _: Option<move_binary_format::file_format::CodeOffset>,
    ) -> PartialVMResult<()> {
        self.charge(1)
    }
    fn charge_br_false(
        &mut self,
        _: Option<move_binary_format::file_format::CodeOffset>,
    ) -> PartialVMResult<()> {
        self.charge(1)
    }
    fn charge_branch(
        &mut self,
        _: move_binary_format::file_format::CodeOffset,
    ) -> PartialVMResult<()> {
        self.charge(1)
    }
    fn charge_pop(&mut self, _: impl move_vm_types::views::ValueView) -> PartialVMResult<()> {
        self.charge(1)
    }
    fn charge_call(
        &mut self,
        _: &ModuleId,
        _: &str,
        args: impl ExactSizeIterator<Item = impl move_vm_types::views::ValueView> + Clone,
        _: move_core_types::gas_algebra::NumArgs,
    ) -> PartialVMResult<()> {
        self.charge(args.len() as u64 + 1)
    }
    fn charge_call_generic(
        &mut self,
        _: &ModuleId,
        _: &str,
        type_args: impl ExactSizeIterator<Item = impl move_vm_types::views::TypeView> + Clone,
        args: impl ExactSizeIterator<Item = impl move_vm_types::views::ValueView> + Clone,
        _: move_core_types::gas_algebra::NumArgs,
    ) -> PartialVMResult<()> {
        self.charge(type_args.len() as u64 + args.len() as u64 + 1)
    }
    fn charge_ld_const(
        &mut self,
        size: move_core_types::gas_algebra::NumBytes,
    ) -> PartialVMResult<()> {
        self.charge_bytes(size)
    }
    fn charge_ld_const_after_deserialization(
        &mut self,
        _: impl move_vm_types::views::ValueView,
    ) -> PartialVMResult<()> {
        self.charge(1)
    }
    fn charge_copy_loc(&mut self, _: impl move_vm_types::views::ValueView) -> PartialVMResult<()> {
        self.charge(1)
    }
    fn charge_move_loc(&mut self, _: impl move_vm_types::views::ValueView) -> PartialVMResult<()> {
        self.charge(1)
    }
    fn charge_store_loc(&mut self, _: impl move_vm_types::views::ValueView) -> PartialVMResult<()> {
        self.charge(1)
    }
    fn charge_pack(
        &mut self,
        _: bool,
        args: impl ExactSizeIterator<Item = impl move_vm_types::views::ValueView> + Clone,
    ) -> PartialVMResult<()> {
        self.charge(args.len() as u64 + 1)
    }
    fn charge_unpack(
        &mut self,
        _: bool,
        args: impl ExactSizeIterator<Item = impl move_vm_types::views::ValueView> + Clone,
    ) -> PartialVMResult<()> {
        self.charge(args.len() as u64 + 1)
    }
    fn charge_read_ref(&mut self, _: impl move_vm_types::views::ValueView) -> PartialVMResult<()> {
        self.charge(1)
    }
    fn charge_write_ref(
        &mut self,
        _: impl move_vm_types::views::ValueView,
        _: impl move_vm_types::views::ValueView,
    ) -> PartialVMResult<()> {
        self.charge(1)
    }
    fn charge_eq(
        &mut self,
        _: impl move_vm_types::views::ValueView,
        _: impl move_vm_types::views::ValueView,
    ) -> PartialVMResult<()> {
        self.charge(1)
    }
    fn charge_neq(
        &mut self,
        _: impl move_vm_types::views::ValueView,
        _: impl move_vm_types::views::ValueView,
    ) -> PartialVMResult<()> {
        self.charge(1)
    }
    fn charge_borrow_global(
        &mut self,
        _: bool,
        _: bool,
        _: impl move_vm_types::views::TypeView,
        _: bool,
    ) -> PartialVMResult<()> {
        self.charge(1)
    }
    fn charge_exists(
        &mut self,
        _: bool,
        _: impl move_vm_types::views::TypeView,
        _: bool,
    ) -> PartialVMResult<()> {
        self.charge(1)
    }
    fn charge_move_from(
        &mut self,
        _: bool,
        _: impl move_vm_types::views::TypeView,
        _: Option<impl move_vm_types::views::ValueView>,
    ) -> PartialVMResult<()> {
        self.charge(1)
    }
    fn charge_move_to(
        &mut self,
        _: bool,
        _: impl move_vm_types::views::TypeView,
        _: impl move_vm_types::views::ValueView,
        _: bool,
    ) -> PartialVMResult<()> {
        self.charge(1)
    }
    fn charge_vec_pack<'a>(
        &mut self,
        _: impl move_vm_types::views::TypeView + 'a,
        args: impl ExactSizeIterator<Item = impl move_vm_types::views::ValueView> + Clone,
    ) -> PartialVMResult<()> {
        self.charge(args.len() as u64 + 1)
    }
    fn charge_vec_len(&mut self, _: impl move_vm_types::views::TypeView) -> PartialVMResult<()> {
        self.charge(1)
    }
    fn charge_vec_borrow(
        &mut self,
        _: bool,
        _: impl move_vm_types::views::TypeView,
        _: bool,
    ) -> PartialVMResult<()> {
        self.charge(1)
    }
    fn charge_vec_push_back(
        &mut self,
        _: impl move_vm_types::views::TypeView,
        _: impl move_vm_types::views::ValueView,
    ) -> PartialVMResult<()> {
        self.charge(1)
    }
    fn charge_vec_pop_back(
        &mut self,
        _: impl move_vm_types::views::TypeView,
        _: Option<impl move_vm_types::views::ValueView>,
    ) -> PartialVMResult<()> {
        self.charge(1)
    }
    fn charge_vec_unpack(
        &mut self,
        _: impl move_vm_types::views::TypeView,
        elements: move_core_types::gas_algebra::NumArgs,
        _: impl ExactSizeIterator<Item = impl move_vm_types::views::ValueView> + Clone,
    ) -> PartialVMResult<()> {
        self.charge(u64::from(elements).saturating_add(1))
    }
    fn charge_vec_swap(&mut self, _: impl move_vm_types::views::TypeView) -> PartialVMResult<()> {
        self.charge(1)
    }
    fn charge_load_resource(
        &mut self,
        _: AccountAddress,
        _: impl move_vm_types::views::TypeView,
        _: Option<impl move_vm_types::views::ValueView>,
        bytes: move_core_types::gas_algebra::NumBytes,
    ) -> PartialVMResult<()> {
        self.charge_bytes(bytes)
    }
    fn charge_native_function(
        &mut self,
        amount: move_core_types::gas_algebra::InternalGas,
        _: Option<impl ExactSizeIterator<Item = impl move_vm_types::views::ValueView> + Clone>,
    ) -> PartialVMResult<()> {
        self.charge(u64::from(amount))
    }
    fn charge_native_function_before_execution(
        &mut self,
        type_args: impl ExactSizeIterator<Item = impl move_vm_types::views::TypeView> + Clone,
        args: impl ExactSizeIterator<Item = impl move_vm_types::views::ValueView> + Clone,
    ) -> PartialVMResult<()> {
        self.charge(type_args.len() as u64 + args.len() as u64 + 1)
    }
    fn charge_drop_frame(
        &mut self,
        locals: impl Iterator<Item = impl move_vm_types::views::ValueView> + Clone,
    ) -> PartialVMResult<()> {
        self.charge(locals.count() as u64 + 1)
    }
    fn charge_create_ty(
        &mut self,
        nodes: move_core_types::gas_algebra::NumTypeNodes,
    ) -> PartialVMResult<()> {
        self.charge(u64::from(nodes).saturating_add(1))
    }
    fn charge_dependency(
        &mut self,
        _: bool,
        _: &AccountAddress,
        _: &move_core_types::identifier::IdentStr,
        size: move_core_types::gas_algebra::NumBytes,
    ) -> PartialVMResult<()> {
        self.charge_bytes(size)
    }
}

#[derive(Clone, Default)]
struct AuthenticatedMoveSurfaceAdapter;

impl AuthenticatedMoveSurfaceAdapter {
    fn validate_bytecode(&self, modules: &[CompiledModule]) -> Result<()> {
        let storage = MovePackageStorage::new(modules, None)?;
        let environment = Self::runtime_environment();
        let module_storage = storage.as_unsync_module_storage(environment);
        for module in modules {
            module_storage
                .fetch_existing_verified_module(module.self_id().address(), module.self_id().name())
                .map_err(MoveVmEngine::map_vm_error)?;
        }
        Ok(())
    }

    fn execute(
        &self,
        context: &VmExecutionContext,
        modules: &[CompiledModule],
        input: &[u8],
    ) -> Result<VmExecutionResult> {
        let call = MoveVmCall::from_bytes(input)?;
        let module_id = MoveVmEngine::module_id_for_call(modules, &call)?;
        let function_name = Identifier::new(call.function_name.clone()).map_err(|err| {
            ContractError::InvalidBytecode(format!(
                "invalid Move function name {}: {err}",
                call.function_name
            ))
        })?;
        Self::require_public_entry(modules, &module_id, &function_name)?;

        let stateful = MoveExecutionPlan::for_modules(modules).requires_stateful_surface();
        if stateful && context.state.is_none() {
            return Err(ContractError::InvalidConfig(
                "Move global-resource execution requires a state accessor".to_owned(),
            ));
        }
        let storage = MovePackageStorage::new(modules, context.state.clone())?;
        let environment = Self::runtime_environment();
        let vm = MoveVM::new_with_runtime_environment(&environment);
        let module_storage = storage.as_unsync_module_storage(environment);
        let mut session = vm.new_session(&storage);
        let type_args = Self::parse_type_args(&call)?;
        let function = session
            .load_function(
                &module_storage,
                &module_id,
                function_name.as_ident_str(),
                &type_args,
            )
            .map_err(MoveVmEngine::map_vm_error)?;
        let args = Self::authenticated_arguments(&function.param_tys(), &call.args, context)?;
        let mut gas_meter = NulsMoveGasMeter::new(context.gas_limit);
        let traversal_storage = TraversalStorage::new();
        let execution = session.execute_function_bypass_visibility(
            &module_id,
            function_name.as_ident_str(),
            type_args,
            args,
            &mut gas_meter,
            &mut TraversalContext::new(&traversal_storage),
            &module_storage,
        );
        let gas_used = context.gas_limit.saturating_sub(gas_meter.remaining);
        let return_values = match execution {
            Ok(values) => values,
            Err(err) => {
                return Ok(VmExecutionResult {
                    status: MoveVmEngine::status_for_vm_error(&err),
                    gas_used,
                    output: Vec::new(),
                });
            }
        };
        let change_set = session
            .finish(&module_storage)
            .map_err(MoveVmEngine::map_vm_error)?;
        if stateful {
            Self::commit_resource_changes(
                change_set,
                &storage,
                context.state.as_ref().expect("checked above"),
            )?;
        } else if !change_set.accounts().is_empty() {
            return Err(ContractError::InvalidBytecode(
                "stateless Move call produced persistent state changes".to_owned(),
            ));
        }
        let output = MoveVmExecutionOutput {
            return_type_tags: return_values
                .return_values
                .iter()
                .map(|(_, layout)| format!("{layout:?}"))
                .collect(),
            return_values: return_values
                .return_values
                .into_iter()
                .map(|(value, _)| value)
                .collect(),
        };
        Ok(VmExecutionResult::success(output.to_bytes()?, gas_used))
    }

    fn runtime_environment() -> RuntimeEnvironment {
        RuntimeEnvironment::new(Vec::<(
            AccountAddress,
            Identifier,
            Identifier,
            move_vm_runtime::native_functions::NativeFunction,
        )>::new())
    }

    fn parse_type_args(call: &MoveVmCall) -> Result<Vec<TypeTag>> {
        call.type_args
            .iter()
            .map(|arg| {
                TypeTag::from_str(arg).map_err(|err| {
                    ContractError::InvalidBytecode(format!(
                        "failed to parse Move type argument {arg}: {err}"
                    ))
                })
            })
            .collect()
    }

    fn require_public_entry(
        modules: &[CompiledModule],
        module_id: &ModuleId,
        function_name: &Identifier,
    ) -> Result<()> {
        let module = modules
            .iter()
            .find(|module| module.self_id() == *module_id)
            .ok_or_else(|| {
                ContractError::InvalidBytecode(format!(
                    "target Move module {module_id} was not found"
                ))
            })?;
        let definition = module
            .function_defs()
            .iter()
            .find(|definition| {
                let handle = module.function_handle_at(definition.function);
                module.identifier_at(handle.name) == function_name.as_ident_str()
            })
            .ok_or_else(|| {
                ContractError::InvalidBytecode(format!(
                    "target Move function {module_id}::{function_name} was not found"
                ))
            })?;
        if definition.visibility != Visibility::Public || !definition.is_entry {
            return Err(ContractError::InvalidBytecode(format!(
                "Move call target {module_id}::{function_name} must be a public entry function"
            )));
        }
        Ok(())
    }

    fn authenticated_arguments(
        parameters: &[Type],
        supplied: &[Vec<u8>],
        context: &VmExecutionContext,
    ) -> Result<Vec<Vec<u8>>> {
        let caller = MoveVmEngine::move_caller_address(context)?;
        let signer = MoveValue::Signer(caller)
            .simple_serialize()
            .ok_or_else(|| {
                ContractError::InvalidConfig(
                    "failed to encode authenticated Move signer".to_owned(),
                )
            })?;
        let mut supplied = supplied.iter();
        let mut args = Vec::with_capacity(parameters.len());
        for parameter in parameters {
            if Self::is_signer_parameter(parameter) {
                args.push(signer.clone());
            } else {
                let value = supplied.next().ok_or_else(|| {
                    ContractError::InvalidBytecode(
                        "missing Move entry-function argument".to_owned(),
                    )
                })?;
                args.push(value.clone());
            }
        }
        if supplied.next().is_some() {
            return Err(ContractError::InvalidBytecode(
                "too many Move entry-function arguments were supplied".to_owned(),
            ));
        }
        Ok(args)
    }

    fn is_signer_parameter(parameter: &Type) -> bool {
        match parameter {
            Type::Signer => true,
            Type::Reference(inner) | Type::MutableReference(inner) => {
                matches!(inner.as_ref(), Type::Signer)
            }
            _ => false,
        }
    }

    fn commit_resource_changes(
        change_set: move_core_types::effects::ChangeSet,
        storage: &MovePackageStorage,
        state: &Arc<dyn StateAccessor>,
    ) -> Result<()> {
        let mut mutations = Vec::new();
        for (account, account_changes) in change_set.into_inner() {
            if !account_changes.modules().is_empty() {
                return Err(ContractError::InvalidBytecode(
                    "Move entry functions may not publish or replace modules".to_owned(),
                ));
            }
            for (struct_tag, operation) in account_changes.into_resources() {
                storage.ensure_resource_owner(&struct_tag).map_err(|err| {
                    ContractError::InvalidBytecode(format!(
                        "Move change-set owner validation failed: {err}"
                    ))
                })?;
                let key = MoveStorageKeyCodec::resource_key(&account, &struct_tag)?;
                let value = match operation {
                    Op::New(bytes) | Op::Modify(bytes) => Some(bytes.to_vec()),
                    Op::Delete => None,
                };
                mutations.push(nuls_vm_core::StateMutation { key, value });
            }
        }
        state.apply_atomic(&mutations).map_err(|err| {
            ContractError::InvalidConfig(format!("atomic Move state commit failed: {err}"))
        })
    }
}

#[derive(Clone)]
pub struct MoveVmEngine {
    config: VmConfig,
    authenticated_surface: AuthenticatedMoveSurfaceAdapter,
}

impl MoveVmEngine {
    pub fn new(config: VmConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            config,
            authenticated_surface: AuthenticatedMoveSurfaceAdapter,
        })
    }

    fn decode_modules(&self, bytecode: &[u8]) -> Result<Vec<CompiledModule>> {
        if bytecode.len() > self.config.max_code_size {
            return Err(ContractError::InvalidBytecode(format!(
                "bytecode exceeds max_code_size {}",
                self.config.max_code_size
            )));
        }

        let config = DeserializerConfig::default();
        if let Ok(module) = CompiledModule::deserialize_with_config(bytecode, &config) {
            return Ok(vec![module]);
        }

        let package = MoveVmPackage::from_bytes(bytecode)?;
        if package.modules.is_empty() {
            return Err(ContractError::InvalidBytecode(
                "move package must contain at least one module".to_owned(),
            ));
        }

        package
            .modules
            .iter()
            .map(|module| {
                CompiledModule::deserialize_with_config(module, &config).map_err(|err| {
                    ContractError::InvalidBytecode(format!(
                        "failed to deserialize move module from package: {err}"
                    ))
                })
            })
            .collect()
    }

    pub fn execution_plan_for_bytecode(&self, bytecode: &[u8]) -> Result<MoveExecutionPlan> {
        let modules = self.decode_modules(bytecode)?;
        Ok(MoveExecutionPlan::for_modules(&modules))
    }

    fn module_id_for_call(modules: &[CompiledModule], call: &MoveVmCall) -> Result<ModuleId> {
        let explicit_address = call.module_address.map(AccountAddress::new);
        let mut matches = modules.iter().filter(|module| {
            module.self_id().name().as_str() == call.module_name
                && explicit_address
                    .as_ref()
                    .is_none_or(|address| module.self_id().address() == address)
        });

        let Some(target) = matches.next() else {
            return Err(ContractError::InvalidBytecode(format!(
                "target move module {} was not found in provided package",
                call.module_name
            )));
        };
        if matches.next().is_some() {
            return Err(ContractError::InvalidBytecode(format!(
                "multiple move modules matched {}",
                call.module_name
            )));
        }
        Ok(target.self_id())
    }

    fn move_caller_address(context: &VmExecutionContext) -> Result<AccountAddress> {
        let caller = context.caller.as_ref().ok_or_else(|| {
            ContractError::InvalidConfig(
                "Move execution requires a NULS caller address in the execution context".to_owned(),
            )
        })?;
        // Move AccountAddress is fixed at 32 bytes while NULS v3 addresses
        // carry a 64-byte SHA3-512 public-key commitment. Keep the mapping
        // explicit, domain-separated, and deterministic. This is a Move-side
        // identity, not a replacement for the full NULS address, and is
        // enabled only as part of the experimental Move VM profile.
        let mut preimage = b"nuls-mars:move-account:v1:".to_vec();
        preimage.extend_from_slice(&context.chain_id.to_be_bytes());
        preimage.extend_from_slice(caller.as_bytes());
        let digest = NulsHash::digest(&preimage);
        let mut mapped = [0u8; AccountAddress::LENGTH];
        mapped.copy_from_slice(&digest.as_bytes()[..AccountAddress::LENGTH]);
        Ok(AccountAddress::new(mapped))
    }

    fn map_vm_error(err: VMError) -> ContractError {
        ContractError::InvalidBytecode(format!("move vm error: {err}"))
    }

    fn status_for_vm_error(err: &VMError) -> VmExecutionStatus {
        match err.major_status() {
            StatusCode::OUT_OF_GAS => VmExecutionStatus::OutOfGas,
            StatusCode::ABORTED => {
                let abort_code = err.sub_status().unwrap_or_default();
                if let Some(message) = err.message() {
                    VmExecutionStatus::Revert(format!("move abort {abort_code}: {message}"))
                } else {
                    VmExecutionStatus::Revert(format!("move abort {abort_code}"))
                }
            }
            _ => VmExecutionStatus::Revert(format!("move execution failed: {err}")),
        }
    }
}

impl VmEngine for MoveVmEngine {
    fn vm_type(&self) -> VmType {
        VmType::Move
    }

    fn name(&self) -> &str {
        "vm-move-on-aptos-main"
    }

    fn validate_bytecode(&self, bytecode: &[u8]) -> Result<()> {
        let modules = self.decode_modules(bytecode)?;
        self.authenticated_surface.validate_bytecode(&modules)
    }

    fn execute(
        &self,
        context: &VmExecutionContext,
        bytecode: &[u8],
        input: &[u8],
    ) -> Result<VmExecutionResult> {
        let modules = self.decode_modules(bytecode)?;
        self.authenticated_surface.execute(context, &modules, input)
    }
}

#[cfg(any())]
mod legacy_sui_runtime_tests {
    use super::*;
    use move_binary_format::file_format::{
        basic_test_module, SignatureIndex, StructDefInstantiation, StructDefinitionIndex,
    };
    use move_binary_format::file_format_common::VERSION_MAX;
    use move_binary_format::internals::ModuleIndex;
    use move_compiler::{
        compiled_unit::AnnotatedCompiledUnit,
        diagnostics::filter::unused_for_test_filter_scope,
        editions::{Edition, Flavor},
        shared::{NumericalAddress, PackageConfig},
        Compiler as MoveCompiler,
    };
    use move_trace_format::{
        format::{
            DataLoad, Effect as TestTraceEffect, Location as TestTraceLocation,
            MoveTraceBuilder as TestMoveTraceBuilder, Read as TestTraceRead,
            RefType as TestTraceRefType, TraceEvent as TestTraceEvent,
            TraceValue as TestTraceValue, Write as TestTraceWrite,
        },
        value::{SerializableMoveValue, SimplifiedMoveStruct},
    };
    use nuls_core::{Address, AddressType, ChainId, CryptoSuite, NulsHash};
    use nuls_vm_core::{StateAccessor, StateIterator, StateMutation, StateResult};
    use std::collections::BTreeMap;
    use std::fs::File;
    use std::io::Write;
    use std::sync::Mutex;
    use tempfile::tempdir;

    struct TestStateAccessor {
        contract_address: Address,
        entries: Mutex<BTreeMap<Vec<u8>, Vec<u8>>>,
    }

    impl TestStateAccessor {
        fn new(contract_address: Address) -> Self {
            Self {
                contract_address,
                entries: Mutex::new(BTreeMap::new()),
            }
        }

        fn snapshot(&self) -> BTreeMap<Vec<u8>, Vec<u8>> {
            self.entries.lock().unwrap().clone()
        }
    }

    impl StateAccessor for TestStateAccessor {
        fn contract_address(&self) -> &Address {
            &self.contract_address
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
            // Stage every change before replacing the in-memory state so this
            // test accessor exercises the production all-or-nothing contract.
            let mut entries = self.entries.lock().unwrap();
            let mut staged = entries.clone();
            for mutation in mutations {
                match &mutation.value {
                    Some(value) => {
                        staged.insert(mutation.key.clone(), value.clone());
                    }
                    None => {
                        staged.remove(&mutation.key);
                    }
                }
            }
            *entries = staged;
            Ok(())
        }

        fn iter_contract_state(&self) -> StateResult<StateIterator> {
            Ok(Box::new(self.snapshot().into_iter()))
        }

        fn iter_by_prefix(&self, key_prefix: &[u8]) -> StateResult<StateIterator> {
            let prefix = key_prefix.to_vec();
            Ok(Box::new(
                self.snapshot()
                    .into_iter()
                    .filter(move |(key, _)| key.starts_with(&prefix)),
            ))
        }

        fn iter_range(&self, start_key: &[u8], end_key: &[u8]) -> StateResult<StateIterator> {
            let start = start_key.to_vec();
            let end = end_key.to_vec();
            Ok(Box::new(self.snapshot().into_iter().filter(
                move |(key, _)| {
                    key.as_slice() >= start.as_slice() && key.as_slice() < end.as_slice()
                },
            )))
        }
    }

    fn address(seed: u8) -> Address {
        Address::from_public_key(
            ChainId::new(1).unwrap(),
            AddressType::External,
            CryptoSuite::PqStandard,
            [seed; 32],
        )
    }

    fn move_account(seed: u8) -> AccountAddress {
        AccountAddress::new([seed; AccountAddress::LENGTH])
    }

    fn counter_struct_tag() -> StructTag {
        StructTag {
            address: move_account(42),
            module: Identifier::new("CounterModule").unwrap(),
            name: Identifier::new("Counter").unwrap(),
            type_params: vec![],
        }
    }

    fn compile_modules_with_config(
        source: &str,
        flavor: Flavor,
        edition: Edition,
    ) -> Vec<CompiledModule> {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("modules.move");
        let mut file = File::create(&file_path).unwrap();
        writeln!(file, "{source}").unwrap();

        let (_, units) = MoveCompiler::from_files(
            None,
            vec![file_path.to_string_lossy().to_string()],
            vec![],
            [("std", NumericalAddress::parse_str("0x1").unwrap())]
                .into_iter()
                .collect(),
        )
        .set_default_config(PackageConfig {
            is_dependency: false,
            warning_filter: unused_for_test_filter_scope(),
            flavor,
            edition,
        })
        .build_and_report()
        .unwrap();

        dir.close().unwrap();

        units
            .into_iter()
            .map(|unit: AnnotatedCompiledUnit| unit.named_module.module)
            .collect()
    }

    fn compile_modules(source: &str) -> Vec<CompiledModule> {
        compile_modules_with_config(source, Flavor::Sui, Edition::E2024_ALPHA)
    }

    fn serialize_modules(modules: &[CompiledModule]) -> Vec<Vec<u8>> {
        modules
            .iter()
            .map(|module| {
                let mut bytes = Vec::new();
                module
                    .serialize_with_version(VERSION_MAX, &mut bytes)
                    .unwrap();
                bytes
            })
            .collect()
    }

    fn move_context(caller: u8, gas_limit: u64) -> VmExecutionContext {
        VmExecutionContext {
            chain_id: 1,
            contract_address: Some(address(90)),
            caller: Some(address(caller)),
            block_hash: NulsHash::digest(b"move-block"),
            block_height: 42,
            timestamp: 1_700_000_111,
            gas_limit,
            state: None,
        }
    }

    fn deprecated_global_storage_bytecode() -> Vec<u8> {
        let mut module = basic_test_module();
        module
            .struct_def_instantiations
            .push(StructDefInstantiation {
                def: StructDefinitionIndex(0),
                type_parameters: SignatureIndex(0),
            });
        module.function_defs[0].code.as_mut().unwrap().code =
            vec![Bytecode::MoveToDeprecated(StructDefinitionIndex::new(0))];

        let mut bytes = Vec::new();
        module
            .serialize_with_version(VERSION_MAX, &mut bytes)
            .unwrap();
        bytes
    }

    fn module_with_injected_global_storage_ops() -> CompiledModule {
        let mut module = compile_modules(
            r#"
            module 0x42::Counter {
                public struct Counter has copy, drop {
                    value: u64
                }

                public entry fun publish() {}

                public fun read(addr: address): u64 {
                    let _ = addr;
                    0
                }
            }
            "#,
        )
        .pop()
        .unwrap();

        let (publish_idx, _) = module.find_function_def_by_name("publish").unwrap();
        let publish = &mut module.function_defs[publish_idx.into_index()];
        publish
            .code
            .as_mut()
            .unwrap()
            .code
            .insert(0, Bytecode::MoveToDeprecated(StructDefinitionIndex::new(0)));

        let (read_idx, _) = module.find_function_def_by_name("read").unwrap();
        let read = &mut module.function_defs[read_idx.into_index()];
        read.acquires_global_resources
            .push(StructDefinitionIndex::new(0));
        read.code.as_mut().unwrap().code.insert(
            0,
            Bytecode::ImmBorrowGlobalDeprecated(StructDefinitionIndex::new(0)),
        );

        module
    }

    #[test]
    fn selected_runtime_is_official_sui_git_pin() {
        let selection = selected_move_runtime();

        assert_eq!(selection.repo, "https://github.com/MystenLabs/sui.git");
        assert_eq!(selection.branch, "main");
        assert_eq!(selection.rev, "5406f210c81bd5c7a3078be0c3d4507c0d674973");
        assert_eq!(selection.toolchain, "1.92");
        assert_eq!(selection.edition, "2024");
        assert_eq!(selection.workspace, "external-crates/move");
        assert_eq!(
            selection.package_path,
            "external-crates/move/crates/move-vm-runtime"
        );
        assert_eq!(
            selection.vm_type_path,
            "move_vm_runtime::execution::vm::MoveVM"
        );
    }

    #[test]
    fn dependency_snippet_uses_exact_revisions() {
        let snippet = selected_move_runtime_git_dependency_snippet();

        assert!(snippet.contains("move-vm-runtime"));
        assert!(snippet.contains("move-core-types"));
        assert!(snippet.contains("move-binary-format"));
        assert!(snippet.contains("move-bytecode-verifier"));
        assert!(snippet.contains("default-features = false"));
        assert!(snippet.contains("rev = \"5406f210c81bd5c7a3078be0c3d4507c0d674973\""));
    }

    #[test]
    fn move_vm_executes_real_entry_function_and_returns_bcs_output() {
        let modules = compile_modules(
            r#"
            module 0x42::Math {
                public entry fun add_one(value: u64): u64 {
                    value + 1
                }
            }
            "#,
        );
        let bytecode = serialize_modules(&modules).pop().unwrap();
        let call = MoveVmCall {
            module_name: "Math".to_owned(),
            function_name: "add_one".to_owned(),
            module_address: None,
            type_args: Vec::new(),
            args: vec![bcs::to_bytes(&7u64).unwrap()],
        };
        let engine = MoveVmEngine::new(VmConfig {
            default_vm_type: VmType::Move,
            enable_wasm: false,
            enable_move: true,
            ..VmConfig::default()
        })
        .unwrap();

        assert!(engine.validate_bytecode(&bytecode).is_ok());

        let result = engine
            .execute(
                &move_context(11, 10_000),
                &bytecode,
                &call.to_bytes().unwrap(),
            )
            .unwrap();
        assert_eq!(result.status, VmExecutionStatus::Success);
        assert!(result.gas_used > 0);

        let output = MoveVmExecutionOutput::from_bytes(&result.output).unwrap();
        assert_eq!(output.return_type_tags, vec!["u64".to_owned()]);
        assert_eq!(output.return_values.len(), 1);
        assert_eq!(bcs::from_bytes::<u64>(&output.return_values[0]).unwrap(), 8);
    }

    #[test]
    fn move_vm_injects_signer_arguments_from_execution_context() {
        let modules = compile_modules(
            r#"
            module 0x42::SignerFlow {
                public entry fun passthrough(sender: signer, value: u64): u64 {
                    let _ = sender;
                    value
                }
            }
            "#,
        );
        let bytecode = serialize_modules(&modules).pop().unwrap();
        let call = MoveVmCall {
            module_name: "SignerFlow".to_owned(),
            function_name: "passthrough".to_owned(),
            module_address: None,
            type_args: Vec::new(),
            args: vec![bcs::to_bytes(&9u64).unwrap()],
        };
        let engine = MoveVmEngine::new(VmConfig {
            default_vm_type: VmType::Move,
            enable_wasm: false,
            enable_move: true,
            ..VmConfig::default()
        })
        .unwrap();

        let result = engine
            .execute(
                &move_context(22, 10_000),
                &bytecode,
                &call.to_bytes().unwrap(),
            )
            .unwrap();
        assert_eq!(result.status, VmExecutionStatus::Success);

        let output = MoveVmExecutionOutput::from_bytes(&result.output).unwrap();
        assert_eq!(bcs::from_bytes::<u64>(&output.return_values[0]).unwrap(), 9);
    }

    #[test]
    fn move_vm_maps_nuls_callers_to_domain_separated_move_addresses() {
        let first = MoveVmEngine::move_caller_address(&move_context(23, 10_000)).unwrap();
        let same = MoveVmEngine::move_caller_address(&move_context(23, 10_000)).unwrap();
        let other = MoveVmEngine::move_caller_address(&move_context(24, 10_000)).unwrap();
        assert_eq!(first, same);
        assert_ne!(first, other);
        assert_ne!(first, AccountAddress::new([0; AccountAddress::LENGTH]));
    }

    #[test]
    fn move_vm_executes_real_multi_module_package_bundle() {
        let modules = compile_modules(
            r#"
            module 0x42::Helper {
                public fun double(value: u64): u64 {
                    value * 2
                }
            }

            module 0x42::Entry {
                use 0x42::Helper;

                public entry fun run(value: u64): u64 {
                    Helper::double(value)
                }
            }
            "#,
        );
        let package = MoveVmPackage {
            modules: serialize_modules(&modules),
        };
        let call = MoveVmCall {
            module_name: "Entry".to_owned(),
            function_name: "run".to_owned(),
            module_address: None,
            type_args: Vec::new(),
            args: vec![bcs::to_bytes(&12u64).unwrap()],
        };
        let engine = MoveVmEngine::new(VmConfig {
            default_vm_type: VmType::Move,
            enable_wasm: false,
            enable_move: true,
            ..VmConfig::default()
        })
        .unwrap();

        let result = engine
            .execute(
                &move_context(33, 20_000),
                &package.to_bytes().unwrap(),
                &call.to_bytes().unwrap(),
            )
            .unwrap();
        assert_eq!(result.status, VmExecutionStatus::Success);

        let output = MoveVmExecutionOutput::from_bytes(&result.output).unwrap();
        assert_eq!(
            bcs::from_bytes::<u64>(&output.return_values[0]).unwrap(),
            24
        );
    }

    #[test]
    fn runtime_compatibility_report_flags_global_storage_functions() {
        let modules = vec![module_with_injected_global_storage_ops()];
        let report = analyze_runtime_compatibility(&modules);
        assert!(report.requires_stateful_execution_surface());

        let publish = report
            .global_storage_uses
            .iter()
            .find(|usage| usage.function == "publish")
            .unwrap();
        assert!(publish.reasons.contains(&"MoveTo"));

        let read = report
            .global_storage_uses
            .iter()
            .find(|usage| usage.function == "read")
            .unwrap();
        assert!(read.reasons.contains(&"ImmBorrowGlobal"));
        assert!(read.reasons.contains(&"acquires_global_resources"));
    }

    #[test]
    fn move_vm_rejects_global_storage_bytecode_until_effects_are_bytecode_derived() {
        let bytecode = deprecated_global_storage_bytecode();
        let engine = MoveVmEngine::new(VmConfig {
            default_vm_type: VmType::Move,
            enable_wasm: false,
            enable_move: true,
            ..VmConfig::default()
        })
        .unwrap();

        assert_eq!(
            engine.validate_bytecode(&bytecode).unwrap_err(),
            ContractError::NotImplemented(
                "Move stateful global-storage execution is removed pending authenticated bytecode-derived effects"
            )
        );
    }

    #[test]
    fn move_execution_plan_routes_global_storage_bytecode_to_stateful_surface() {
        let engine = MoveVmEngine::new(VmConfig {
            default_vm_type: VmType::Move,
            enable_wasm: false,
            enable_move: true,
            ..VmConfig::default()
        })
        .unwrap();

        let plan = engine
            .execution_plan_for_bytecode(&deprecated_global_storage_bytecode())
            .unwrap();
        assert_eq!(
            plan.surface_kind,
            MoveExecutionSurfaceKind::StatefulGlobalStorage
        );
        assert!(plan.requires_stateful_surface());
    }

    #[test]
    fn move_stateful_session_adapter_buffers_and_commits_mutations() {
        let state: Arc<dyn StateAccessor> = Arc::new(TestStateAccessor::new(address(77)));
        let mut context = move_context(55, 1_000);
        context.state = Some(state.clone());

        let session = MoveStatefulSessionAdapter::from_execution_context(&context).unwrap();
        assert_eq!(
            session.contract_state().contract_address(),
            state.contract_address()
        );

        let account = move_account(7);
        let struct_tag = counter_struct_tag();

        session
            .publish_resource(&account, &struct_tag, b"one")
            .unwrap();
        assert_eq!(session.pending_mutation_count().unwrap(), 1);
        let resource_key = MoveStorageKeyCodec::resource_key(&account, &struct_tag).unwrap();
        assert_eq!(state.get(&resource_key).unwrap(), None);
        assert_eq!(
            session.load_resource(&account, &struct_tag).unwrap(),
            Some(b"one".to_vec())
        );
        let pending_change_set = session.pending_change_set().unwrap();
        assert_eq!(pending_change_set.len(), 1);

        let savepoint = session.savepoint().unwrap();
        session
            .update_resource(&account, &struct_tag, b"two")
            .unwrap();
        session.rollback_to(savepoint).unwrap();
        assert_eq!(session.pending_mutation_count().unwrap(), 1);
        assert_eq!(
            session.load_resource(&account, &struct_tag).unwrap(),
            Some(b"one".to_vec())
        );

        let committed = session.commit().unwrap();
        assert_eq!(committed.len(), 1);
        assert_eq!(state.get(&resource_key).unwrap(), Some(b"one".to_vec()));
    }

    #[test]
    fn move_storage_key_codec_round_trips_resource_and_module_keys() {
        let account = move_account(9);
        let struct_tag = counter_struct_tag();
        let resource_key = MoveStorageKeyCodec::resource_key(&account, &struct_tag).unwrap();
        let decoded_resource = MoveStorageKeyCodec::decode_resource_key(&resource_key).unwrap();
        assert_eq!(decoded_resource.account, account);
        assert_eq!(decoded_resource.struct_tag, struct_tag);

        let module_id = ModuleId::new(move_account(10), Identifier::new("CounterModule").unwrap());
        let module_key = MoveStorageKeyCodec::module_key(&module_id).unwrap();
        let decoded_module = MoveStorageKeyCodec::decode_module_key(&module_key).unwrap();
        assert_eq!(decoded_module.module_id, module_id);
    }

    #[test]
    fn move_stateful_surface_input_decodes_legacy_protocol_payload() {
        let legacy = MoveStatefulExecutionInput {
            operations: vec![MoveStatefulOperation::ResourceExists {
                key: MoveResourceKey {
                    account: move_account(11),
                    struct_tag: counter_struct_tag(),
                },
            }],
            commit: false,
        };

        let decoded = MoveStatefulSurfaceInput::from_bytes(&legacy.to_bytes().unwrap()).unwrap();
        assert_eq!(decoded, MoveStatefulSurfaceInput::Protocol(legacy.clone()));
        assert_eq!(decoded.backend_kind(), MoveStatefulBackendKind::Protocol);
    }

    #[test]
    fn move_stateful_surface_input_decodes_runtime_bridge_envelope() {
        let runtime_input = MoveRuntimeEffectsExecutionInput {
            results: vec![MoveStatefulExecutionValue::Bool(true)],
            effects: vec![],
            commit: false,
        };
        let envelope = MoveRuntimeBridgeEnvelope::captured_effects_v1(&runtime_input).unwrap();
        let encoded = MoveStatefulSurfaceInput::RuntimeBridge(envelope.clone())
            .to_bytes()
            .unwrap();

        let decoded = MoveStatefulSurfaceInput::from_bytes(&encoded).unwrap();
        assert_eq!(decoded, MoveStatefulSurfaceInput::RuntimeBridge(envelope));
        assert_eq!(
            decoded.backend_kind(),
            MoveStatefulBackendKind::RuntimeBacked
        );
    }

    #[test]
    fn move_trace_runtime_bridge_decodes_external_events() {
        let mut emitter = NulsMoveTraceBridgeEmitter::new();
        emitter
            .emit_result(MoveStatefulExecutionValue::Bool(true))
            .unwrap();
        emitter
            .emit_effect(MoveRuntimeEffect::PublishResource {
                key: MoveResourceKey {
                    account: move_account(26),
                    struct_tag: counter_struct_tag(),
                },
                data: b"trace".to_vec(),
            })
            .unwrap();
        emitter.emit_commit(true).unwrap();

        let envelope = emitter.into_envelope();
        let bridge = MoveTraceRuntimeBridge;
        let decoded = bridge.decode(&envelope.payload).unwrap();
        assert_eq!(
            decoded.results,
            vec![MoveStatefulExecutionValue::Bool(true)]
        );
        assert_eq!(decoded.effects.len(), 1);
        assert!(decoded.commit);
    }

    #[test]
    fn move_trace_capture_tracer_projects_global_slot_effects() {
        let struct_tag = counter_struct_tag();
        let value = SerializableMoveValue::Struct(SimplifiedMoveStruct {
            type_: struct_tag.clone(),
            fields: vec![(
                Identifier::new("value").unwrap(),
                SerializableMoveValue::U64(9),
            )],
        });
        let mut builder =
            TestMoveTraceBuilder::new_with_tracer(Box::new(NulsMoveTraceCaptureTracer::new()));
        builder.push_event(TestTraceEvent::Effect(Box::new(TestTraceEffect::DataLoad(
            DataLoad {
                ref_type: TestTraceRefType::Mut,
                location: TestTraceLocation::Global(7),
                snapshot: value.clone(),
            },
        ))));
        builder.push_event(TestTraceEvent::Effect(Box::new(TestTraceEffect::Read(
            TestTraceRead {
                location: TestTraceLocation::Global(7),
                root_value_read: TestTraceValue::RuntimeValue {
                    value: value.clone(),
                },
                moved: true,
            },
        ))));
        builder.push_event(TestTraceEvent::Effect(Box::new(TestTraceEffect::Write(
            TestTraceWrite {
                location: TestTraceLocation::Global(7),
                root_value_after_write: TestTraceValue::RuntimeValue { value },
            },
        ))));

        let reader = MoveTraceReader::new(Cursor::new(
            builder.into_trace().into_compressed_json_bytes(),
        ))
        .unwrap();
        let mut projected = Vec::new();
        for event in reader {
            let event = event.unwrap();
            if let TestTraceEvent::External(value) = event {
                if let Ok(decoded) =
                    serde_json::from_value::<NulsMoveTraceProjectedEffectEnvelope>(*value)
                {
                    if decoded.source == NULS_MOVE_TRACE_PROJECTED_EFFECT_SOURCE {
                        projected.push(decoded.effect);
                    }
                }
            }
        }

        assert_eq!(projected.len(), 3);
        assert!(matches!(
            &projected[0],
            MoveTraceProjectedEffect::DataLoad {
                global_id: 7,
                ref_type: MoveTraceProjectedRefType::Mut,
                struct_tag: projected_tag,
                ..
            } if projected_tag == &struct_tag
        ));
        assert!(matches!(
            &projected[1],
            MoveTraceProjectedEffect::MoveFrom {
                global_id: 7,
                struct_tag: projected_tag,
                ..
            } if projected_tag == &struct_tag
        ));
        assert!(matches!(
            &projected[2],
            MoveTraceProjectedEffect::Write {
                global_id: 7,
                struct_tag: projected_tag,
                ..
            } if projected_tag == &struct_tag
        ));
    }

    #[test]
    fn move_trace_bridge_emitter_extracts_runtime_input_from_stateful_output() {
        let output = MoveStatefulExecutionOutput {
            results: vec![MoveStatefulExecutionValue::Bool(true)],
            change_set: MoveSessionChangeSet {
                effects: vec![MoveSessionEffect::Resource(MoveResourceChange {
                    kind: MoveResourceChangeKind::Publish,
                    key: MoveResourceKey {
                        account: move_account(28),
                        struct_tag: counter_struct_tag(),
                    },
                    storage_key: MoveStorageKeyCodec::resource_key(
                        &move_account(28),
                        &counter_struct_tag(),
                    )
                    .unwrap(),
                    data: Some(b"emit".to_vec()),
                })],
            },
            committed: true,
        };

        let mut emitter = NulsMoveTraceBridgeEmitter::new();
        emitter.emit_stateful_output(&output).unwrap();
        let envelope = emitter.into_envelope();
        let bridge = MoveTraceRuntimeBridge;
        let decoded = bridge.decode(&envelope.payload).unwrap();
        assert_eq!(decoded.results, output.results);
        assert_eq!(decoded.effects.len(), 1);
        assert!(decoded.commit);
    }

    #[test]
    fn move_vm_execute_with_trace_capture_emits_external_trace_events() {
        let modules = compile_modules(
            r#"
            module 0x42::Math {
                public entry fun add_one(value: u64): u64 {
                    value + 1
                }
            }
            "#,
        );
        let bytecode = serialize_modules(&modules).pop().unwrap();
        let call = MoveVmCall {
            module_name: "Math".to_owned(),
            function_name: "add_one".to_owned(),
            module_address: None,
            type_args: Vec::new(),
            args: vec![bcs::to_bytes(&7u64).unwrap()],
        };
        let engine = MoveVmEngine::new(VmConfig {
            default_vm_type: VmType::Move,
            enable_wasm: false,
            enable_move: true,
            ..VmConfig::default()
        })
        .unwrap();

        let captured = engine
            .execute_with_trace_capture(
                &move_context(63, 10_000),
                &bytecode,
                &call.to_bytes().unwrap(),
            )
            .unwrap();
        assert_eq!(captured.execution_result.status, VmExecutionStatus::Success);

        let reader = MoveTraceReader::new(Cursor::new(captured.trace_bytes)).unwrap();
        let mut saw_bridge_result = false;
        for event in reader {
            let event = event.unwrap();
            if let TraceEvent::External(value) = event {
                if let Ok(decoded) = serde_json::from_value::<NulsMoveTraceBridgeEnvelope>(*value) {
                    assert_eq!(decoded.source, NULS_MOVE_TRACE_BRIDGE_SOURCE);
                    if let NulsMoveTraceBridgeEvent::Result { value } = decoded.event {
                        assert_eq!(
                            value,
                            MoveStatefulExecutionValue::Bytes(bcs::to_bytes(&8u64).unwrap())
                        );
                        saw_bridge_result = true;
                        break;
                    }
                }
            }
        }
        assert!(saw_bridge_result);
    }

    #[test]
    fn move_vm_execute_with_trace_capture_builds_runtime_bridge_envelope() {
        let modules = compile_modules(
            r#"
            module 0x42::Math {
                public entry fun add_one(value: u64): u64 {
                    value + 1
                }
            }
            "#,
        );
        let bytecode = serialize_modules(&modules).pop().unwrap();
        let call = MoveVmCall {
            module_name: "Math".to_owned(),
            function_name: "add_one".to_owned(),
            module_address: None,
            type_args: Vec::new(),
            args: vec![bcs::to_bytes(&10u64).unwrap()],
        };
        let engine = MoveVmEngine::new(VmConfig {
            default_vm_type: VmType::Move,
            enable_wasm: false,
            enable_move: true,
            ..VmConfig::default()
        })
        .unwrap();

        let captured = engine
            .execute_with_trace_capture(
                &move_context(65, 10_000),
                &bytecode,
                &call.to_bytes().unwrap(),
            )
            .unwrap();
        let envelope = captured.runtime_bridge_envelope();
        let bridge = MoveTraceRuntimeBridge;
        let decoded = bridge.decode(&envelope.payload).unwrap();
        assert_eq!(
            decoded.results,
            vec![MoveStatefulExecutionValue::Bytes(
                bcs::to_bytes(&11u64).unwrap()
            )]
        );
        assert!(!decoded.commit);
    }

    #[test]
    fn move_stateful_session_adapter_tracks_module_and_address_binding_effects() {
        let state: Arc<dyn StateAccessor> = Arc::new(TestStateAccessor::new(address(79)));
        let mut context = move_context(58, 1_000);
        context.state = Some(state);

        let session = MoveStatefulSessionAdapter::from_execution_context(&context).unwrap();
        let module_id = ModuleId::new(move_account(12), Identifier::new("CounterModule").unwrap());
        session.write_module(&module_id, b"module-bytes").unwrap();
        session
            .write_address_binding(&address(80), &move_account(13))
            .unwrap();

        let change_set = session.pending_change_set().unwrap();
        assert_eq!(change_set.len(), 2);
        assert!(matches!(
            &change_set.effects[0],
            MoveSessionEffect::ModuleWrite { .. }
        ));
        assert!(matches!(
            &change_set.effects[1],
            MoveSessionEffect::AddressBindingWrite { .. }
        ));
    }

    #[test]
    fn move_vm_rejects_protocol_state_mutations_supplied_by_the_caller() {
        let engine = MoveVmEngine::new(VmConfig {
            default_vm_type: VmType::Move,
            enable_wasm: false,
            enable_move: true,
            ..VmConfig::default()
        })
        .unwrap();
        let state: Arc<dyn StateAccessor> = Arc::new(TestStateAccessor::new(address(78)));
        let mut context = move_context(56, 1_000);
        context.state = Some(state.clone());
        let key = MoveResourceKey {
            account: move_account(21),
            struct_tag: counter_struct_tag(),
        };
        let request = MoveStatefulExecutionInput {
            operations: vec![
                MoveStatefulOperation::PublishResource {
                    key: key.clone(),
                    data: b"seed".to_vec(),
                },
                MoveStatefulOperation::LoadResource { key: key.clone() },
            ],
            commit: true,
        };

        let error = engine
            .execute(
                &context,
                &deprecated_global_storage_bytecode(),
                &request.to_bytes().unwrap(),
            )
            .unwrap_err();
        assert!(matches!(error, ContractError::NotImplemented(_)));
        let storage_key = MoveStorageKeyCodec::resource_key(&key.account, &key.struct_tag).unwrap();
        assert_eq!(state.get(&storage_key).unwrap(), None);
    }

    #[test]
    fn move_vm_rejects_stateful_dry_run_input_too() {
        let engine = MoveVmEngine::new(VmConfig {
            default_vm_type: VmType::Move,
            enable_wasm: false,
            enable_move: true,
            ..VmConfig::default()
        })
        .unwrap();
        let state: Arc<dyn StateAccessor> = Arc::new(TestStateAccessor::new(address(81)));
        let mut context = move_context(59, 1_000);
        context.state = Some(state.clone());
        let key = MoveResourceKey {
            account: move_account(22),
            struct_tag: counter_struct_tag(),
        };
        let request = MoveStatefulExecutionInput {
            operations: vec![MoveStatefulOperation::PublishResource {
                key: key.clone(),
                data: b"draft".to_vec(),
            }],
            commit: false,
        };

        let error = engine
            .execute(
                &context,
                &deprecated_global_storage_bytecode(),
                &request.to_bytes().unwrap(),
            )
            .unwrap_err();
        assert!(matches!(error, ContractError::NotImplemented(_)));
        let storage_key = MoveStorageKeyCodec::resource_key(&key.account, &key.struct_tag).unwrap();
        assert_eq!(state.get(&storage_key).unwrap(), None);
    }

    #[test]
    fn move_vm_rejects_runtime_effects_supplied_in_the_wire_payload() {
        let engine = MoveVmEngine::new(VmConfig {
            default_vm_type: VmType::Move,
            enable_wasm: false,
            enable_move: true,
            ..VmConfig::default()
        })
        .unwrap();
        let state: Arc<dyn StateAccessor> = Arc::new(TestStateAccessor::new(address(82)));
        let mut context = move_context(60, 1_000);
        context.state = Some(state.clone());
        let key = MoveResourceKey {
            account: move_account(24),
            struct_tag: counter_struct_tag(),
        };
        let runtime_input = MoveRuntimeEffectsExecutionInput {
            results: vec![MoveStatefulExecutionValue::Bool(true)],
            effects: vec![MoveRuntimeEffect::PublishResource {
                key: key.clone(),
                data: b"runtime".to_vec(),
            }],
            commit: true,
        };
        let input = MoveStatefulSurfaceInput::RuntimeBridge(
            MoveRuntimeBridgeEnvelope::captured_effects_v1(&runtime_input).unwrap(),
        )
        .to_bytes()
        .unwrap();

        let error = engine
            .execute(&context, &deprecated_global_storage_bytecode(), &input)
            .unwrap_err();
        assert!(matches!(error, ContractError::NotImplemented(_)));
        let storage_key = MoveStorageKeyCodec::resource_key(&key.account, &key.struct_tag).unwrap();
        assert_eq!(state.get(&storage_key).unwrap(), None);
    }

    #[test]
    fn move_vm_rejects_trace_bridge_effects_supplied_by_the_caller() {
        let engine = MoveVmEngine::new(VmConfig {
            default_vm_type: VmType::Move,
            enable_wasm: false,
            enable_move: true,
            ..VmConfig::default()
        })
        .unwrap();
        let state: Arc<dyn StateAccessor> = Arc::new(TestStateAccessor::new(address(84)));
        let mut context = move_context(62, 1_000);
        context.state = Some(state.clone());
        let key = MoveResourceKey {
            account: move_account(27),
            struct_tag: counter_struct_tag(),
        };

        let mut emitter = NulsMoveTraceBridgeEmitter::new();
        emitter
            .emit_result(MoveStatefulExecutionValue::Bool(false))
            .unwrap();
        emitter
            .emit_effect(MoveRuntimeEffect::PublishResource {
                key: key.clone(),
                data: b"trace-bridge".to_vec(),
            })
            .unwrap();
        emitter.emit_commit(true).unwrap();
        let input = MoveStatefulSurfaceInput::RuntimeBridge(emitter.into_envelope())
            .to_bytes()
            .unwrap();

        let error = engine
            .execute(&context, &deprecated_global_storage_bytecode(), &input)
            .unwrap_err();
        assert!(matches!(error, ContractError::NotImplemented(_)));
        let storage_key = MoveStorageKeyCodec::resource_key(&key.account, &key.struct_tag).unwrap();
        assert_eq!(state.get(&storage_key).unwrap(), None);
    }

    #[test]
    fn move_vm_rejects_legacy_runtime_effects_input() {
        let engine = MoveVmEngine::new(VmConfig {
            default_vm_type: VmType::Move,
            enable_wasm: false,
            enable_move: true,
            ..VmConfig::default()
        })
        .unwrap();
        let state: Arc<dyn StateAccessor> = Arc::new(TestStateAccessor::new(address(83)));
        let mut context = move_context(61, 1_000);
        context.state = Some(state.clone());
        let key = MoveResourceKey {
            account: move_account(25),
            struct_tag: counter_struct_tag(),
        };
        let input = MoveStatefulSurfaceInput::RuntimeEffects(MoveRuntimeEffectsExecutionInput {
            results: vec![],
            effects: vec![MoveRuntimeEffect::PublishResource {
                key: key.clone(),
                data: b"legacy".to_vec(),
            }],
            commit: true,
        })
        .to_bytes()
        .unwrap();

        let error = engine
            .execute(&context, &deprecated_global_storage_bytecode(), &input)
            .unwrap_err();
        assert!(matches!(error, ContractError::NotImplemented(_)));
        let storage_key = MoveStorageKeyCodec::resource_key(&key.account, &key.struct_tag).unwrap();
        assert_eq!(state.get(&storage_key).unwrap(), None);
    }

    #[test]
    fn move_vm_execute_with_trace_capture_rejects_stateful_surface_for_now() {
        let engine = MoveVmEngine::new(VmConfig {
            default_vm_type: VmType::Move,
            enable_wasm: false,
            enable_move: true,
            ..VmConfig::default()
        })
        .unwrap();

        let err = engine
            .execute_with_trace_capture(
                &move_context(64, 1_000),
                &deprecated_global_storage_bytecode(),
                b"",
            )
            .unwrap_err();
        assert_eq!(
            err,
            ContractError::NotImplemented(
                "move runtime trace capture for stateful global-storage execution"
            )
        );
    }

    #[test]
    fn move_vm_rejects_stateful_surface_before_accepting_a_state_accessor() {
        let engine = MoveVmEngine::new(VmConfig {
            default_vm_type: VmType::Move,
            enable_wasm: false,
            enable_move: true,
            ..VmConfig::default()
        })
        .unwrap();
        let request = MoveStatefulExecutionInput {
            operations: vec![MoveStatefulOperation::ResourceExists {
                key: MoveResourceKey {
                    account: move_account(23),
                    struct_tag: counter_struct_tag(),
                },
            }],
            commit: false,
        };

        let validation_error = engine
            .validate_bytecode(&deprecated_global_storage_bytecode())
            .unwrap_err();
        assert!(matches!(validation_error, ContractError::NotImplemented(_)));

        let err = engine
            .execute(
                &move_context(57, 1_000),
                &deprecated_global_storage_bytecode(),
                &request.to_bytes().unwrap(),
            )
            .unwrap_err();
        assert!(matches!(err, ContractError::NotImplemented(_)));
    }
}
