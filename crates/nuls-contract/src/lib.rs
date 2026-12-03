//! Pluggable virtual machine assembly layer for NULS-Mars.
//!
//! This crate keeps contract execution behind a stable VM registry so the
//! node can start with a WASM-first surface and later plug in EVM, SVM, Move,
//! or custom engines without changing the module lifecycle boundary.

use std::sync::Arc;

use nuls_module::{Module, ModuleContext, ModuleError, ModuleId};
pub use nuls_vm_core::{
    BufferedStateAccessor, ContractError, Result, StateAccessor, StateAccessorError, StateIterator,
    StateMutation, StateResult, StorageBackedStateAccessor, VmConfig, VmEngine, VmExecutionContext,
    VmExecutionResult, VmExecutionStatus, VmRegistry, VmType, CONTRACT_STATE_CF,
};
pub use nuls_vm_evm::{
    delete_contract_account, install_contract_bytecode, EvmAccountChange, EvmBlockEnvironment,
    EvmExternalAccount, EvmExternalAccountProvider, EvmStateLayout, EvmVmEngine,
};
pub use nuls_vm_move::{
    MoveStorageKeyCodec, MoveVmCall, MoveVmEngine, MoveVmExecutionOutput, MoveVmPackage,
};
pub use nuls_vm_svm::{
    decode_nft_state, decode_token_state, encode_nft_state, encode_token_state,
    nft_approve_instruction, nft_burn_instruction, nft_initialize_instruction,
    nft_metadata_instruction, nft_migrate_single_supply_instruction, nft_mint_instruction,
    nft_program_bytecode, nft_set_operator_instruction, nft_transfer_instruction,
    nft_update_collection_instruction, token_initialize_instruction, token_program_bytecode,
    token_transfer_instruction, SvmExecutionRequest, SvmNftMetadataView, SvmNftState, SvmNftToken,
    SvmPubkey, SvmTokenState, SvmVmEngine, SVM_NFT_INSTRUCTION_MAGIC, SVM_NFT_STATE_MAGIC,
    SVM_TOKEN_INSTRUCTION_MAGIC, SVM_TOKEN_STATE_MAGIC,
};
pub use nuls_vm_wasm::{
    wasm_contract_state_prefix, wasm_nft_owner_key, wasm_token_balance_key, WasmHostContext,
    WasmVmEngine, WASM_ABI_OUTPUT_ONLY, WASM_ABI_STATEFUL_ASSETS,
};

fn build_builtin_vm_registry(config: &VmConfig) -> Result<VmRegistry> {
    config.validate()?;
    let mut registry = VmRegistry::new(config.default_vm_type.clone());
    if config.enable_wasm {
        registry.register_engine(Arc::new(WasmVmEngine::new(config.clone())))?;
    }
    if config.enable_evm {
        registry.register_engine(Arc::new(EvmVmEngine::new(config.clone())))?;
    }
    if config.enable_svm {
        registry.register_engine(Arc::new(SvmVmEngine::new(config.clone())))?;
    }
    if config.enable_move {
        registry.register_engine(Arc::new(MoveVmEngine::new(config.clone())?))?;
    }
    Ok(registry)
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ContractConfig {
    pub vm: VmConfig,
}

impl ContractConfig {
    pub fn validate(&self) -> Result<()> {
        self.vm.validate()
    }
}

#[derive(Debug, Clone)]
pub struct ContractModule {
    config: ContractConfig,
    registry: VmRegistry,
    initialized: bool,
    started: bool,
}

impl ContractModule {
    pub fn new(config: ContractConfig) -> Result<Self> {
        config.validate()?;
        let registry = build_builtin_vm_registry(&config.vm)?;
        Ok(Self {
            config,
            registry,
            initialized: false,
            started: false,
        })
    }

    pub fn registry(&self) -> &VmRegistry {
        &self.registry
    }

    pub fn is_initialized(&self) -> bool {
        self.initialized
    }

    pub fn is_started(&self) -> bool {
        self.started
    }
}

impl Default for ContractModule {
    fn default() -> Self {
        Self::new(ContractConfig::default()).expect("default contract config must validate")
    }
}

impl Module for ContractModule {
    fn id(&self) -> ModuleId {
        ModuleId::Contract
    }

    fn name(&self) -> &str {
        "contract"
    }

    fn dependencies(&self) -> Vec<ModuleId> {
        vec![
            ModuleId::Storage,
            ModuleId::Ledger,
            ModuleId::Transaction,
            ModuleId::Block,
        ]
    }

    fn init(&mut self, _ctx: &ModuleContext) -> nuls_module::Result<()> {
        self.config
            .validate()
            .map_err(|err| ModuleError::Lifecycle {
                module: ModuleId::Contract,
                phase: "init",
                message: err.to_string(),
            })?;
        self.initialized = true;
        Ok(())
    }

    fn start(&mut self, ctx: &ModuleContext) -> nuls_module::Result<()> {
        ctx.services()
            .register(self.registry.clone())
            .map_err(|err| ModuleError::Lifecycle {
                module: ModuleId::Contract,
                phase: "start",
                message: err.to_string(),
            })?;
        self.started = true;
        Ok(())
    }

    fn stop(&mut self) -> nuls_module::Result<()> {
        self.started = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use nuls_core::{Address, AddressType, ChainId, CryptoSuite, NulsHash};
    use nuls_module::ModuleContext;
    use solana_sbpf::{assembler, program::BuiltinProgram as SvmBuiltinProgram};

    use super::*;
    use nuls_vm_svm::{SvmContextObject, SVM_TEXT_MAGIC};

    fn address(seed: u8) -> Address {
        Address::from_public_key(
            ChainId::new(1).unwrap(),
            AddressType::External,
            CryptoSuite::PqStandard,
            [seed; 32],
        )
    }

    fn echo_wasm_bytecode() -> Vec<u8> {
        wat::parse_str(
            r#"(module
                (import "env" "nuls_store_output" (func $store (param i32 i32)))
                (memory (export "memory") 1)
                (func (export "nuls_execute") (param i32 i32) (result i32)
                    local.get 0
                    local.get 1
                    call $store
                    i32.const 0)
            )"#,
        )
        .expect("test wasm should compile")
    }

    fn echo_evm_bytecode() -> Vec<u8> {
        vec![0x36, 0x60, 0x00, 0x60, 0x00, 0x37, 0x36, 0x60, 0x00, 0xf3]
    }

    fn svm_text_bytecode(assembly_source: &str) -> Vec<u8> {
        let executable = assembler::assemble::<SvmContextObject>(
            assembly_source,
            Arc::new(SvmBuiltinProgram::new_mock()),
        )
        .expect("test svm assembly should compile");
        let (_program_vm_addr, text_bytes) = executable.get_text_bytes();
        let mut bytecode = SVM_TEXT_MAGIC.to_vec();
        bytecode.extend_from_slice(text_bytes);
        bytecode
    }

    #[test]
    fn wasm_vm_executes_real_guest_code_and_returns_output() {
        let config = VmConfig::default();
        let wasm = WasmVmEngine::new(config.clone());

        let ctx = VmExecutionContext {
            chain_id: 1,
            contract_address: Some(address(1)),
            caller: Some(address(2)),
            block_hash: NulsHash::digest(b"block"),
            block_height: 1,
            timestamp: 1,
            gas_limit: 100,
            state: None,
        };

        let bytecode = echo_wasm_bytecode();
        assert!(matches!(wasm.validate_bytecode(&bytecode), Ok(())));

        let input = b"hello wasm runtime";
        let result = wasm
            .execute(&ctx, &bytecode, input)
            .expect("wasm execution should succeed");
        assert_eq!(result.status, VmExecutionStatus::Success);
        assert_eq!(result.output, input);
        assert!(result.gas_used > 0);

        let registry = build_builtin_vm_registry(&config).unwrap();
        assert_eq!(registry.default_vm_type(), &VmType::Wasm);
        assert_eq!(registry.supported_vm_types(), vec![VmType::Wasm]);
        let wasm_from_registry = registry.create_default().unwrap();
        assert_eq!(wasm_from_registry.vm_type(), VmType::Wasm);
        assert_eq!(wasm_from_registry.name(), "vm-wasm");

        assert!(matches!(
            wasm.validate_bytecode(b"not-wasm"),
            Err(ContractError::InvalidBytecode(_))
        ));
    }

    #[test]
    fn evm_vm_executes_real_bytecode_and_returns_calldata() {
        let config = VmConfig {
            default_vm_type: VmType::Evm,
            enable_wasm: false,
            enable_evm: true,
            ..VmConfig::default()
        };
        config.validate().unwrap();

        let evm = EvmVmEngine::new(config.clone());
        let ctx = VmExecutionContext {
            chain_id: 1,
            contract_address: Some(address(3)),
            caller: Some(address(4)),
            block_hash: NulsHash::digest(b"evm-block"),
            block_height: 10,
            timestamp: 1_700_000_000,
            gas_limit: 300_000,
            state: None,
        };
        let bytecode = echo_evm_bytecode();
        let input = b"hello evm runtime";

        assert!(matches!(evm.validate_bytecode(&bytecode), Ok(())));
        let result = evm
            .execute(&ctx, &bytecode, input)
            .expect("evm execution should succeed");
        assert_eq!(result.status, VmExecutionStatus::Success);
        assert_eq!(result.output, input);
        assert!(result.gas_used > 0);
    }

    #[test]
    fn svm_vm_executes_real_sbpf_text_program() {
        let config = VmConfig {
            default_vm_type: VmType::Svm,
            enable_wasm: false,
            enable_svm: true,
            ..VmConfig::default()
        };
        config.validate().unwrap();

        let svm = SvmVmEngine::new(config.clone());
        let ctx = VmExecutionContext {
            chain_id: 1,
            contract_address: Some(address(5)),
            caller: Some(address(6)),
            block_hash: NulsHash::digest(b"svm-block"),
            block_height: 11,
            timestamp: 1_700_000_100,
            gas_limit: 300_000,
            state: None,
        };
        let bytecode = svm_text_bytecode(
            r#"
            mov64 r0, 0
            exit
            "#,
        );
        let input = b"hello svm runtime";

        assert!(matches!(svm.validate_bytecode(&bytecode), Ok(())));
        let result = svm
            .execute(&ctx, &bytecode, input)
            .expect("svm execution should succeed");
        assert_eq!(result.status, VmExecutionStatus::Success);
        assert_eq!(result.output, input);
        assert!(result.gas_used > 0);

        let registry = build_builtin_vm_registry(&config).unwrap();
        let svm_from_registry = registry.create_default().unwrap();
        assert_eq!(svm_from_registry.vm_type(), VmType::Svm);
        assert_eq!(svm_from_registry.name(), "vm-svm");
    }

    #[test]
    fn contract_module_registers_vm_registry_service() {
        let services = nuls_module::ServiceRegistry::new();
        let ctx = ModuleContext::new(services.clone());
        let mut module = ContractModule::default();

        module.init(&ctx).unwrap();
        module.start(&ctx).unwrap();

        assert!(module.is_initialized());
        assert!(module.is_started());
        assert!(services.contains::<VmRegistry>().unwrap());
        assert_eq!(module.registry().default_vm_type(), &VmType::Wasm);
    }

    #[test]
    fn contract_module_registers_all_four_builtin_vms_together() {
        let config = ContractConfig {
            vm: VmConfig {
                default_vm_type: VmType::Evm,
                enable_wasm: true,
                enable_evm: true,
                enable_svm: true,
                enable_move: true,
                ..VmConfig::default()
            },
        };
        let module = ContractModule::new(config).unwrap();

        assert_eq!(
            module.registry().supported_vm_types(),
            vec![VmType::Wasm, VmType::Evm, VmType::Svm, VmType::Move]
        );
        for vm_type in [VmType::Evm, VmType::Svm, VmType::Move, VmType::Wasm] {
            assert_eq!(
                module.registry().create(&vm_type).unwrap().vm_type(),
                vm_type
            );
        }
    }

    #[test]
    fn registry_uses_real_move_vm_engine_when_enabled() {
        let config = VmConfig {
            default_vm_type: VmType::Move,
            enable_wasm: false,
            enable_move: true,
            ..VmConfig::default()
        };
        config.validate().unwrap();

        let registry = build_builtin_vm_registry(&config).unwrap();
        let move_engine = registry.create_default().unwrap();

        assert_eq!(move_engine.vm_type(), VmType::Move);
        assert_eq!(move_engine.name(), "vm-move-on-aptos-main");
    }
}
