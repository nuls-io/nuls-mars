use std::collections::HashMap;
use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

use nuls_core::NulsHash;
pub use nuls_core::{Address, AddressType, ChainId, CryptoSuite, ADDRESS_LENGTH};
use thiserror::Error;

mod state;

pub use state::{
    BufferedStateAccessor, StateAccessor, StateAccessorError, StateIterator, StateMutation,
    StateResult, StorageBackedStateAccessor, CONTRACT_STATE_CF,
};

pub type Result<T> = std::result::Result<T, ContractError>;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ContractError {
    #[error("unknown VM type: {0}")]
    UnknownVmType(String),
    #[error("VM type already registered: {0}")]
    DuplicateVmType(VmType),
    #[error("invalid VM configuration: {0}")]
    InvalidConfig(String),
    #[error("invalid contract bytecode: {0}")]
    InvalidBytecode(String),
    #[error("VM execution is not implemented yet: {0}")]
    NotImplemented(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum VmType {
    Wasm,
    Evm,
    Svm,
    Move,
    Custom(String),
}

impl fmt::Display for VmType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Wasm => write!(f, "wasm"),
            Self::Evm => write!(f, "evm"),
            Self::Svm => write!(f, "svm"),
            Self::Move => write!(f, "move"),
            Self::Custom(name) => write!(f, "custom:{name}"),
        }
    }
}

impl FromStr for VmType {
    type Err = ContractError;

    fn from_str(value: &str) -> Result<Self> {
        let normalized = value.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "wasm" => Ok(Self::Wasm),
            "evm" => Ok(Self::Evm),
            "svm" => Ok(Self::Svm),
            "move" => Ok(Self::Move),
            other if other.starts_with("custom:") => {
                let name = other.trim_start_matches("custom:");
                if name.is_empty() {
                    Err(ContractError::UnknownVmType(value.to_owned()))
                } else {
                    Ok(Self::Custom(name.to_owned()))
                }
            }
            _ => Err(ContractError::UnknownVmType(value.to_owned())),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmConfig {
    pub default_vm_type: VmType,
    pub enable_wasm: bool,
    pub enable_evm: bool,
    pub enable_svm: bool,
    pub enable_move: bool,
    pub max_code_size: usize,
    pub max_gas: u64,
}

impl VmConfig {
    pub fn validate(&self) -> Result<()> {
        if self.max_code_size == 0 {
            return Err(ContractError::InvalidConfig(
                "max_code_size must be greater than zero".to_owned(),
            ));
        }
        if self.max_gas == 0 {
            return Err(ContractError::InvalidConfig(
                "max_gas must be greater than zero".to_owned(),
            ));
        }
        match &self.default_vm_type {
            VmType::Wasm if !self.enable_wasm => Err(ContractError::InvalidConfig(
                "default VM type wasm must be enabled".to_owned(),
            )),
            VmType::Evm if !self.enable_evm => Err(ContractError::InvalidConfig(
                "default VM type evm must be enabled".to_owned(),
            )),
            VmType::Svm if !self.enable_svm => Err(ContractError::InvalidConfig(
                "default VM type svm must be enabled".to_owned(),
            )),
            VmType::Move if !self.enable_move => Err(ContractError::InvalidConfig(
                "default VM type move must be enabled".to_owned(),
            )),
            VmType::Custom(name) => Err(ContractError::InvalidConfig(format!(
                "custom default VM type {name} is not registered"
            ))),
            _ => Ok(()),
        }
    }
}

impl Default for VmConfig {
    fn default() -> Self {
        Self {
            default_vm_type: VmType::Wasm,
            enable_wasm: true,
            enable_evm: false,
            enable_svm: false,
            enable_move: false,
            max_code_size: 1 << 20,
            max_gas: 100_000_000,
        }
    }
}

#[derive(Clone)]
pub struct VmExecutionContext {
    pub chain_id: u16,
    pub contract_address: Option<Address>,
    pub caller: Option<Address>,
    pub block_hash: NulsHash,
    pub block_height: u64,
    pub timestamp: u64,
    pub gas_limit: u64,
    pub state: Option<Arc<dyn StateAccessor>>,
}

impl fmt::Debug for VmExecutionContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VmExecutionContext")
            .field("chain_id", &self.chain_id)
            .field("contract_address", &self.contract_address)
            .field("caller", &self.caller)
            .field("block_hash", &self.block_hash)
            .field("block_height", &self.block_height)
            .field("timestamp", &self.timestamp)
            .field("gas_limit", &self.gas_limit)
            .field("has_state", &self.state.is_some())
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VmExecutionStatus {
    Success,
    Revert(String),
    OutOfGas,
    InvalidBytecode,
    NotImplemented(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmExecutionResult {
    pub status: VmExecutionStatus,
    pub gas_used: u64,
    pub output: Vec<u8>,
}

impl VmExecutionResult {
    pub fn success(output: Vec<u8>, gas_used: u64) -> Self {
        Self {
            status: VmExecutionStatus::Success,
            gas_used,
            output,
        }
    }

    pub fn not_implemented(name: &'static str) -> Self {
        Self {
            status: VmExecutionStatus::NotImplemented(name),
            gas_used: 0,
            output: Vec::new(),
        }
    }
}

pub trait VmEngine: Send + Sync {
    fn vm_type(&self) -> VmType;
    fn name(&self) -> &str;

    fn validate_bytecode(&self, bytecode: &[u8]) -> Result<()> {
        if bytecode.is_empty() {
            return Err(ContractError::InvalidBytecode(
                "bytecode must not be empty".to_owned(),
            ));
        }
        Ok(())
    }

    fn execute(
        &self,
        context: &VmExecutionContext,
        bytecode: &[u8],
        input: &[u8],
    ) -> Result<VmExecutionResult>;
}

#[derive(Clone)]
pub struct VmRegistry {
    engines: HashMap<VmType, Arc<dyn VmEngine>>,
    default_vm_type: VmType,
}

impl fmt::Debug for VmRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VmRegistry")
            .field("supported_vm_types", &self.supported_vm_types())
            .field("default_vm_type", &self.default_vm_type)
            .finish()
    }
}

impl VmRegistry {
    pub fn new(default_vm_type: VmType) -> Self {
        Self {
            engines: HashMap::new(),
            default_vm_type,
        }
    }

    pub fn register_engine(&mut self, engine: Arc<dyn VmEngine>) -> Result<()> {
        let vm_type = engine.vm_type();
        if self.engines.contains_key(&vm_type) {
            return Err(ContractError::DuplicateVmType(vm_type));
        }
        self.engines.insert(vm_type, engine);
        Ok(())
    }

    pub fn create(&self, vm_type: &VmType) -> Result<Arc<dyn VmEngine>> {
        self.engines
            .get(vm_type)
            .cloned()
            .ok_or_else(|| ContractError::UnknownVmType(vm_type.to_string()))
    }

    pub fn create_default(&self) -> Result<Arc<dyn VmEngine>> {
        self.create(&self.default_vm_type)
    }

    pub fn supported_vm_types(&self) -> Vec<VmType> {
        let mut types = self.engines.keys().cloned().collect::<Vec<_>>();
        types.sort();
        types
    }

    pub fn default_vm_type(&self) -> &VmType {
        &self.default_vm_type
    }
}
