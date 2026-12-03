use std::collections::HashMap;
use std::sync::Arc;

use nuls_core::{Address, AddressType, ChainId, CryptoSuite, NulsHash};
use nuls_vm_core::{
    ContractError, Result, StateAccessor, VmConfig, VmEngine, VmExecutionContext,
    VmExecutionResult, VmExecutionStatus, VmType,
};
use revm::{
    bytecode::Bytecode as EvmBytecode,
    database_interface::DBErrorMarker,
    primitives::{
        hardfork::SpecId, Address as EvmAddress, Bytes as EvmBytes, TxKind, B256 as EvmB256,
        U256 as EvmU256,
    },
    state::{Account as EvmAccount, EvmState},
    Context as EvmContext, ExecuteEvm, MainBuilder, MainContext,
};
use thiserror::Error;

const EVM_ACCOUNT_PREFIX: &[u8] = b"evm:account:";
const EVM_STORAGE_PREFIX: &[u8] = b"evm:storage:";
const NONCE_SUFFIX: &[u8] = b":nonce";
const BALANCE_SUFFIX: &[u8] = b":balance";
const CODE_SUFFIX: &[u8] = b":code";
const CODE_HASH_SUFFIX: &[u8] = b":codehash";

pub struct EvmStateLayout;

fn evm_b256_from_nuls_hash(hash: &NulsHash) -> EvmB256 {
    // NULS block IDs are 512-bit. The EVM opcode has a fixed 256-bit return
    // width, so its consensus mapping is the leading 256 bits of the
    // canonical NULS block commitment (never a locally re-hashed substitute).
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&hash.as_bytes()[..32]);
    EvmB256::from(bytes)
}

/// Consensus-provided EVM block inputs.  `BLOCKHASH` is sourced exclusively
/// from canonical NULS blocks and `PREVRANDAO` is a domain-separated,
/// deterministic commitment to the same parent context.  It is not a
/// node-local random value and callers must not synthesize a zero fallback.
/// It is deliberately not advertised as an unbiasable randomness beacon;
/// contracts requiring that property remain disabled until the protocol has
/// a verifiable beacon source.
#[derive(Debug, Clone)]
pub struct EvmBlockEnvironment {
    block_hashes: HashMap<u64, EvmB256>,
    prevrandao: EvmB256,
}

impl EvmBlockEnvironment {
    pub fn from_execution_context(context: &VmExecutionContext) -> Result<Self> {
        let parent = context
            .block_height
            .checked_sub(1)
            .map(|height| (height, context.block_hash));
        Self::from_canonical_block_hashes(context, parent)
    }

    pub fn from_canonical_block_hashes(
        context: &VmExecutionContext,
        canonical_hashes: impl IntoIterator<Item = (u64, NulsHash)>,
    ) -> Result<Self> {
        let mut block_hashes = HashMap::new();
        for (height, hash) in canonical_hashes {
            if height >= context.block_height || context.block_height.saturating_sub(height) > 256 {
                return Err(ContractError::InvalidConfig(
                    "EVM block-hash context contains a non-recent or future height".to_owned(),
                ));
            }
            block_hashes.insert(height, evm_b256_from_nuls_hash(&hash));
        }
        // NULS height zero is a pre-chain sentinel, not a canonical EVM
        // block. The first executable NULS block consequently has no parent
        // `BLOCKHASH` entry, and EVM defines that lookup as zero. Every later
        // block must include its canonical parent explicitly.
        if context.block_height > 1 {
            let expected_parent = evm_b256_from_nuls_hash(&context.block_hash);
            if block_hashes.get(&context.block_height.saturating_sub(1)) != Some(&expected_parent) {
                return Err(ContractError::InvalidConfig(
                    "EVM block-hash context is missing the canonical parent block".to_owned(),
                ));
            }
        }
        let mut prevrandao_material = Vec::with_capacity(32 + 2 + 8 + NulsHash::LENGTH);
        prevrandao_material.extend_from_slice(b"NULS-MARS:EVM-PREVRANDAO:v1");
        prevrandao_material.extend_from_slice(&context.chain_id.to_be_bytes());
        prevrandao_material.extend_from_slice(&context.block_height.to_be_bytes());
        prevrandao_material.extend_from_slice(context.block_hash.as_bytes());
        let prevrandao = evm_b256_from_nuls_hash(&NulsHash::digest(&prevrandao_material));
        if prevrandao == EvmB256::ZERO {
            return Err(ContractError::InvalidConfig(
                "deterministic EVM prevrandao resolved to zero".to_owned(),
            ));
        }
        Ok(Self {
            block_hashes,
            prevrandao,
        })
    }

    fn block_hash(&self, number: u64) -> EvmB256 {
        self.block_hashes
            .get(&number)
            .copied()
            // Zero is the EVM-defined result for a height outside the
            // canonical recent-history window, not a synthetic block input.
            .unwrap_or(EvmB256::ZERO)
    }

    fn prevrandao(&self) -> EvmB256 {
        self.prevrandao
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvmLogEntry {
    pub address: [u8; 20],
    pub topics: Vec<[u8; 32]>,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvmAccountChange {
    pub address: [u8; 20],
    pub balance: u128,
    pub nonce: u64,
    pub selfdestructed: bool,
    pub created: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvmExternalAccount {
    pub balance: u128,
    pub nonce: u64,
}

/// Loads canonical EOA data without making the EVM world state own it.
pub trait EvmExternalAccountProvider {
    fn account(&self, address: [u8; 20]) -> Result<Option<EvmExternalAccount>>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvmExecutionDetails {
    pub execution: VmExecutionResult,
    pub created_address: Option<[u8; 20]>,
    pub logs: Vec<EvmLogEntry>,
    pub account_changes: Vec<EvmAccountChange>,
}

impl EvmStateLayout {
    pub fn account_prefix(address: &Address) -> Vec<u8> {
        StateBackedEvmDb::account_prefix(EvmVmEngine::to_evm_address(address))
    }

    pub fn storage_prefix(address: &Address) -> Vec<u8> {
        StateBackedEvmDb::storage_prefix(EvmVmEngine::to_evm_address(address))
    }

    pub fn nonce_key(address: &Address) -> Vec<u8> {
        StateBackedEvmDb::nonce_key(EvmVmEngine::to_evm_address(address))
    }

    pub fn balance_key(address: &Address) -> Vec<u8> {
        StateBackedEvmDb::balance_key(EvmVmEngine::to_evm_address(address))
    }

    pub fn code_key(address: &Address) -> Vec<u8> {
        StateBackedEvmDb::code_key(EvmVmEngine::to_evm_address(address))
    }

    pub fn code_hash_key(address: &Address) -> Vec<u8> {
        StateBackedEvmDb::code_hash_key(EvmVmEngine::to_evm_address(address))
    }

    pub fn storage_key(address: &Address, slot: [u8; 32]) -> Vec<u8> {
        StateBackedEvmDb::storage_key(
            EvmVmEngine::to_evm_address(address),
            EvmU256::from_be_bytes(slot),
        )
    }
}

pub fn install_contract_bytecode(
    state: &dyn StateAccessor,
    contract_address: &Address,
    bytecode: &[u8],
) -> Result<()> {
    let validated = EvmVmEngine::new(VmConfig {
        default_vm_type: VmType::Evm,
        enable_wasm: false,
        enable_evm: true,
        ..VmConfig::default()
    })
    .to_evm_bytecode(bytecode)?;
    let address = EvmVmEngine::to_evm_address(contract_address);
    state
        .put(&EvmStateLayout::code_key(contract_address), bytecode)
        .map_err(EvmStateCommitter::map_state_error)?;
    state
        .put(
            &EvmStateLayout::code_hash_key(contract_address),
            validated.hash_slow().as_slice(),
        )
        .map_err(EvmStateCommitter::map_state_error)?;
    state
        .put(
            &EvmStateLayout::nonce_key(contract_address),
            &0u64.to_be_bytes(),
        )
        .map_err(EvmStateCommitter::map_state_error)?;
    if state
        .get(&EvmStateLayout::balance_key(contract_address))
        .map_err(EvmStateCommitter::map_state_error)?
        .is_none()
    {
        state
            .put(
                &StateBackedEvmDb::balance_key(address),
                &EvmU256::ZERO.to_be_bytes::<32>(),
            )
            .map_err(EvmStateCommitter::map_state_error)?;
    }
    Ok(())
}

pub fn delete_contract_account(
    state: &dyn StateAccessor,
    contract_address: &Address,
) -> Result<()> {
    EvmStateCommitter::delete_account(state, EvmVmEngine::to_evm_address(contract_address))
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("evm database error: {0}")]
struct EvmDbError(String);

impl DBErrorMarker for EvmDbError {}

#[derive(Clone)]
struct EvmContractDb {
    contract_address: EvmAddress,
    contract_code: EvmBytecode,
    caller_address: EvmAddress,
    caller_account: revm::state::AccountInfo,
    block_environment: EvmBlockEnvironment,
}

impl EvmContractDb {
    fn new(
        contract_address: EvmAddress,
        contract_code: EvmBytecode,
        caller_address: EvmAddress,
        caller_balance: EvmU256,
        block_environment: EvmBlockEnvironment,
    ) -> Self {
        let caller_account = revm::state::AccountInfo::from_balance(caller_balance);
        Self {
            contract_address,
            contract_code,
            caller_address,
            caller_account,
            block_environment,
        }
    }

    fn contract_account(&self) -> revm::state::AccountInfo {
        revm::state::AccountInfo::from_bytecode(self.contract_code.clone())
    }
}

impl revm::Database for EvmContractDb {
    type Error = EvmDbError;

    fn basic(
        &mut self,
        address: EvmAddress,
    ) -> std::result::Result<Option<revm::state::AccountInfo>, Self::Error> {
        if address == self.contract_address {
            Ok(Some(self.contract_account()))
        } else if address == self.caller_address {
            Ok(Some(self.caller_account.clone()))
        } else {
            Ok(None)
        }
    }

    fn code_by_hash(
        &mut self,
        code_hash: EvmB256,
    ) -> std::result::Result<EvmBytecode, Self::Error> {
        let contract_account = self.contract_account();
        if code_hash == contract_account.code_hash {
            Ok(self.contract_code.clone())
        } else {
            Err(EvmDbError(format!(
                "unknown code hash: 0x{}",
                hex::encode(code_hash)
            )))
        }
    }

    fn storage(
        &mut self,
        _address: EvmAddress,
        _index: EvmU256,
    ) -> std::result::Result<EvmU256, Self::Error> {
        Ok(EvmU256::ZERO)
    }

    fn block_hash(&mut self, number: u64) -> std::result::Result<EvmB256, Self::Error> {
        Ok(self.block_environment.block_hash(number))
    }
}

struct StateBackedEvmDb<'a> {
    state: Arc<dyn StateAccessor>,
    execution_target: Option<(EvmAddress, EvmBytecode)>,
    reserved_contract_address: Option<EvmAddress>,
    caller_address: EvmAddress,
    caller_account: revm::state::AccountInfo,
    code_cache: HashMap<EvmB256, EvmBytecode>,
    external_account_provider: Option<&'a dyn EvmExternalAccountProvider>,
    block_environment: EvmBlockEnvironment,
}

impl<'a> StateBackedEvmDb<'a> {
    fn new_call(
        state: Arc<dyn StateAccessor>,
        contract_address: EvmAddress,
        contract_code: EvmBytecode,
        caller_address: EvmAddress,
        caller_balance: EvmU256,
        caller_nonce: u64,
        external_account_provider: Option<&'a dyn EvmExternalAccountProvider>,
        block_environment: EvmBlockEnvironment,
    ) -> Self {
        let contract_code_hash = contract_code.hash_slow();
        let mut code_cache = HashMap::new();
        code_cache.insert(contract_code_hash, contract_code.clone());
        let mut caller_account = revm::state::AccountInfo::from_balance(caller_balance);
        caller_account.nonce = caller_nonce;
        Self {
            state,
            execution_target: Some((contract_address, contract_code)),
            reserved_contract_address: None,
            caller_address,
            caller_account,
            code_cache,
            external_account_provider,
            block_environment,
        }
    }

    fn new_create(
        state: Arc<dyn StateAccessor>,
        caller_address: EvmAddress,
        caller_balance: EvmU256,
        caller_nonce: u64,
        reserved_contract_address: EvmAddress,
        external_account_provider: Option<&'a dyn EvmExternalAccountProvider>,
        block_environment: EvmBlockEnvironment,
    ) -> Self {
        let mut caller_account = revm::state::AccountInfo::from_balance(caller_balance);
        caller_account.nonce = caller_nonce;
        Self {
            state,
            execution_target: None,
            reserved_contract_address: Some(reserved_contract_address),
            caller_address,
            caller_account,
            code_cache: HashMap::new(),
            external_account_provider,
            block_environment,
        }
    }

    fn load_account_info(
        &mut self,
        address: EvmAddress,
    ) -> std::result::Result<Option<revm::state::AccountInfo>, EvmDbError> {
        let code = self.read_code(address)?;
        if code.is_none() && self.reserved_contract_address != Some(address) {
            if let Some(provider) = self.external_account_provider {
                if let Some(account) = provider
                    .account(address.into_array())
                    .map_err(|err| EvmDbError(err.to_string()))?
                {
                    return Ok(Some(revm::state::AccountInfo {
                        balance: EvmU256::from(account.balance),
                        nonce: account.nonce,
                        code_hash: revm::primitives::KECCAK_EMPTY,
                        account_id: None,
                        code: None,
                    }));
                }
            }
        }
        let nonce = self.read_nonce(address)?;
        let balance = self.read_balance(address)?;
        let code_hash = match self.read_code_hash(address)? {
            Some(code_hash) => code_hash,
            None => code
                .as_ref()
                .map(EvmBytecode::hash_slow)
                .unwrap_or(revm::primitives::KECCAK_EMPTY),
        };

        if let Some(code) = code.clone() {
            self.code_cache.insert(code_hash, code);
        }

        if nonce == 0 && balance.is_zero() && code_hash == revm::primitives::KECCAK_EMPTY {
            Ok(None)
        } else {
            Ok(Some(revm::state::AccountInfo {
                balance,
                nonce,
                code_hash,
                account_id: None,
                code: None,
            }))
        }
    }

    fn account_prefix(address: EvmAddress) -> Vec<u8> {
        let mut key = Vec::with_capacity(EVM_ACCOUNT_PREFIX.len() + address.as_slice().len());
        key.extend_from_slice(EVM_ACCOUNT_PREFIX);
        key.extend_from_slice(address.as_slice());
        key
    }

    fn storage_prefix(address: EvmAddress) -> Vec<u8> {
        let mut key = Vec::with_capacity(EVM_STORAGE_PREFIX.len() + address.as_slice().len() + 1);
        key.extend_from_slice(EVM_STORAGE_PREFIX);
        key.extend_from_slice(address.as_slice());
        key.push(b':');
        key
    }

    fn nonce_key(address: EvmAddress) -> Vec<u8> {
        let mut key = Self::account_prefix(address);
        key.extend_from_slice(NONCE_SUFFIX);
        key
    }

    fn balance_key(address: EvmAddress) -> Vec<u8> {
        let mut key = Self::account_prefix(address);
        key.extend_from_slice(BALANCE_SUFFIX);
        key
    }

    fn code_key(address: EvmAddress) -> Vec<u8> {
        let mut key = Self::account_prefix(address);
        key.extend_from_slice(CODE_SUFFIX);
        key
    }

    fn code_hash_key(address: EvmAddress) -> Vec<u8> {
        let mut key = Self::account_prefix(address);
        key.extend_from_slice(CODE_HASH_SUFFIX);
        key
    }

    fn storage_key(address: EvmAddress, slot: EvmU256) -> Vec<u8> {
        let mut key = Self::storage_prefix(address);
        key.extend_from_slice(&slot.to_be_bytes::<32>());
        key
    }

    fn read_nonce(&self, address: EvmAddress) -> std::result::Result<u64, EvmDbError> {
        match self
            .state
            .get(&Self::nonce_key(address))
            .map_err(Self::map_state_error)?
        {
            Some(bytes) => {
                let bytes: [u8; 8] = bytes
                    .try_into()
                    .map_err(|_| EvmDbError("stored EVM nonce must be 8 bytes".to_owned()))?;
                Ok(u64::from_le_bytes(bytes))
            }
            None => Ok(0),
        }
    }

    fn read_balance(&self, address: EvmAddress) -> std::result::Result<EvmU256, EvmDbError> {
        match self
            .state
            .get(&Self::balance_key(address))
            .map_err(Self::map_state_error)?
        {
            Some(bytes) => {
                let bytes: [u8; 32] = bytes
                    .try_into()
                    .map_err(|_| EvmDbError("stored EVM balance must be 32 bytes".to_owned()))?;
                Ok(EvmU256::from_be_bytes(bytes))
            }
            None => Ok(EvmU256::ZERO),
        }
    }

    fn read_code_hash(
        &self,
        address: EvmAddress,
    ) -> std::result::Result<Option<EvmB256>, EvmDbError> {
        self.state
            .get(&Self::code_hash_key(address))
            .map_err(Self::map_state_error)?
            .map(|bytes| {
                let bytes: [u8; 32] = bytes
                    .try_into()
                    .map_err(|_| EvmDbError("stored EVM code hash must be 32 bytes".to_owned()))?;
                Ok(EvmB256::from(bytes))
            })
            .transpose()
    }

    fn read_code(
        &self,
        address: EvmAddress,
    ) -> std::result::Result<Option<EvmBytecode>, EvmDbError> {
        self.state
            .get(&Self::code_key(address))
            .map_err(Self::map_state_error)?
            .map(|bytes| {
                let raw = EvmBytes::from(bytes);
                EvmBytecode::new_raw_checked(raw)
                    .map_err(|err| EvmDbError(format!("stored EVM bytecode invalid: {err}")))
            })
            .transpose()
    }

    fn map_state_error(err: impl std::fmt::Display) -> EvmDbError {
        EvmDbError(err.to_string())
    }
}

impl revm::Database for StateBackedEvmDb<'_> {
    type Error = EvmDbError;

    fn basic(
        &mut self,
        address: EvmAddress,
    ) -> std::result::Result<Option<revm::state::AccountInfo>, Self::Error> {
        if let Some((contract_address, contract_code)) = self.execution_target.clone() {
            if address == contract_address {
                let mut account = self.load_account_info(address)?.unwrap_or_default();
                account.code_hash = contract_code.hash_slow();
                account.code = Some(contract_code.clone());
                self.code_cache.insert(account.code_hash, contract_code);
                return Ok(Some(account));
            }
        }
        if address == self.caller_address {
            Ok(Some(self.caller_account.clone()))
        } else {
            self.load_account_info(address)
        }
    }

    fn code_by_hash(
        &mut self,
        code_hash: EvmB256,
    ) -> std::result::Result<EvmBytecode, Self::Error> {
        self.code_cache
            .get(&code_hash)
            .cloned()
            .ok_or_else(|| EvmDbError(format!("unknown code hash: 0x{}", hex::encode(code_hash))))
    }

    fn storage(
        &mut self,
        address: EvmAddress,
        index: EvmU256,
    ) -> std::result::Result<EvmU256, Self::Error> {
        match self
            .state
            .get(&Self::storage_key(address, index))
            .map_err(Self::map_state_error)?
        {
            Some(bytes) => {
                let bytes: [u8; 32] = bytes.try_into().map_err(|_| {
                    EvmDbError("stored EVM storage slot must be 32 bytes".to_owned())
                })?;
                Ok(EvmU256::from_be_bytes(bytes))
            }
            None => Ok(EvmU256::ZERO),
        }
    }

    fn block_hash(&mut self, number: u64) -> std::result::Result<EvmB256, Self::Error> {
        Ok(self.block_environment.block_hash(number))
    }
}

struct EvmStateCommitter;

impl EvmStateCommitter {
    fn commit(state: &dyn StateAccessor, changes: &EvmState) -> Result<()> {
        let mut addresses = changes.keys().copied().collect::<Vec<_>>();
        addresses.sort();

        for address in addresses {
            let account = changes
                .get(&address)
                .expect("sorted address list must come from state map");

            if account.is_selfdestructed()
                || (!account.info.exists() && account.original_info().exists())
            {
                Self::delete_account(state, address)?;
                continue;
            }

            // EOAs are supplied by the native-ledger provider and reconciled by
            // the node after execution. Persisting an EOA merely because BALANCE
            // or CALL loaded it would create a stale second source of truth.
            if !account.is_created()
                && account.info.code.is_none()
                && account.info.code_hash == revm::primitives::KECCAK_EMPTY
            {
                continue;
            }

            Self::commit_account_metadata(state, address, account)?;
            Self::commit_account_storage(state, address, account)?;
        }
        Ok(())
    }

    fn delete_account(state: &dyn StateAccessor, address: EvmAddress) -> Result<()> {
        let mut keys = state
            .iter_by_prefix(&StateBackedEvmDb::account_prefix(address))
            .map_err(Self::map_state_error)?
            .map(|(key, _)| key)
            .collect::<Vec<_>>();
        keys.extend(
            state
                .iter_by_prefix(&StateBackedEvmDb::storage_prefix(address))
                .map_err(Self::map_state_error)?
                .map(|(key, _)| key),
        );
        keys.sort();
        keys.dedup();
        for key in keys {
            state.delete(&key).map_err(Self::map_state_error)?;
        }
        Ok(())
    }

    fn commit_account_metadata(
        state: &dyn StateAccessor,
        address: EvmAddress,
        account: &EvmAccount,
    ) -> Result<()> {
        let code_key = StateBackedEvmDb::code_key(address);
        let code_hash_key = StateBackedEvmDb::code_hash_key(address);
        let code_missing_in_state = state
            .get(&code_key)
            .map_err(Self::map_state_error)?
            .is_none();
        let code_hash_missing_in_state = state
            .get(&code_hash_key)
            .map_err(Self::map_state_error)?
            .is_none();
        let info_changed = account.info != account.original_info()
            || account.is_created()
            || code_missing_in_state
            || code_hash_missing_in_state;
        if !info_changed {
            return Ok(());
        }

        if account.info.nonce == 0 {
            state
                .delete(&StateBackedEvmDb::nonce_key(address))
                .map_err(Self::map_state_error)?;
        } else {
            state
                .put(
                    &StateBackedEvmDb::nonce_key(address),
                    &account.info.nonce.to_le_bytes(),
                )
                .map_err(Self::map_state_error)?;
        }

        if account.info.balance.is_zero() {
            state
                .delete(&StateBackedEvmDb::balance_key(address))
                .map_err(Self::map_state_error)?;
        } else {
            state
                .put(
                    &StateBackedEvmDb::balance_key(address),
                    &account.info.balance.to_be_bytes::<32>(),
                )
                .map_err(Self::map_state_error)?;
        }

        if let Some(code) = account.info.code.as_ref() {
            if code.is_default() {
                state.delete(&code_key).map_err(Self::map_state_error)?;
            } else {
                let original = code.original_bytes();
                state
                    .put(&code_key, original.as_ref())
                    .map_err(Self::map_state_error)?;
            }
        }

        if account.info.is_code_hash_empty_or_zero() {
            state
                .delete(&code_hash_key)
                .map_err(Self::map_state_error)?;
        } else {
            state
                .put(&code_hash_key, account.info.code_hash.as_slice())
                .map_err(Self::map_state_error)?;
        }

        Ok(())
    }

    fn commit_account_storage(
        state: &dyn StateAccessor,
        address: EvmAddress,
        account: &EvmAccount,
    ) -> Result<()> {
        let mut slots = account.changed_storage_slots().collect::<Vec<_>>();
        slots.sort_by_key(|(slot, _)| **slot);
        for (slot, value) in slots {
            let key = StateBackedEvmDb::storage_key(address, *slot);
            if value.present_value().is_zero() {
                state.delete(&key).map_err(Self::map_state_error)?;
            } else {
                state
                    .put(&key, &value.present_value().to_be_bytes::<32>())
                    .map_err(Self::map_state_error)?;
            }
        }
        Ok(())
    }

    fn map_state_error(err: impl std::fmt::Display) -> ContractError {
        ContractError::InvalidConfig(format!("evm state commit failed: {err}"))
    }
}

#[derive(Clone)]
pub struct EvmVmEngine {
    config: VmConfig,
}

impl EvmVmEngine {
    pub fn new(config: VmConfig) -> Self {
        Self { config }
    }

    pub fn to_evm_address(address: &Address) -> EvmAddress {
        let public_key_hash = address.public_key_hash();
        EvmAddress::from_slice(&public_key_hash[NulsHash::LENGTH - 20..])
    }

    pub const fn fee_burn_address() -> [u8; 20] {
        [0xff; 20]
    }

    pub fn address_from_evm_bytes(
        chain_id: ChainId,
        address_type: AddressType,
        evm_address: [u8; 20],
    ) -> Address {
        let mut public_key_hash = [0u8; NulsHash::LENGTH];
        public_key_hash[NulsHash::LENGTH - 20..].copy_from_slice(&evm_address);
        Address::from_public_key_hash(
            chain_id,
            address_type,
            // The 20-byte value is only the EVM execution alias. The
            // externally visible NULS address must retain the chain's
            // ML-DSA-87/PqHigh address metadata.
            CryptoSuite::PqHigh,
            public_key_hash,
        )
    }

    pub fn address_from_evm_address(
        chain_id: ChainId,
        address_type: AddressType,
        evm_address: EvmAddress,
    ) -> Address {
        Self::address_from_evm_bytes(chain_id, address_type, evm_address.into_array())
    }

    pub fn predict_create_address(caller: &Address, nonce: u64) -> Address {
        let evm_address = Self::to_evm_address(caller).create(nonce);
        Self::address_from_evm_address(caller.chain_id(), AddressType::Contract, evm_address)
    }

    fn to_evm_bytecode(&self, bytecode: &[u8]) -> Result<EvmBytecode> {
        if bytecode.len() > self.config.max_code_size {
            return Err(ContractError::InvalidBytecode(format!(
                "bytecode exceeds max_code_size {}",
                self.config.max_code_size
            )));
        }
        let raw = EvmBytes::from(bytecode.to_vec());
        EvmBytecode::new_raw_checked(raw)
            .map_err(|err| ContractError::InvalidBytecode(format!("invalid evm bytecode: {err}")))
    }

    // These arguments map one-to-one to consensus transaction fields. Keeping
    // them explicit avoids silently defaulting fee or nonce inputs at this
    // validation boundary.
    #[allow(clippy::too_many_arguments)]
    fn build_tx_env(
        &self,
        context: &VmExecutionContext,
        contract_address: EvmAddress,
        caller_address: EvmAddress,
        input: &[u8],
        tx_nonce: u64,
        value: EvmU256,
        gas_price: u64,
    ) -> Result<revm::handler::context::tx::TxEnv> {
        revm::handler::context::tx::TxEnv::builder()
            .caller(caller_address)
            .chain_id(Some(u64::from(context.chain_id)))
            .gas_limit(context.gas_limit.min(self.config.max_gas))
            .gas_price(u128::from(gas_price))
            .kind(TxKind::Call(contract_address))
            .value(value)
            .data(EvmBytes::from(input.to_vec()))
            .nonce(tx_nonce)
            .build()
            .map_err(|err| ContractError::InvalidBytecode(format!("invalid evm tx env: {err}")))
    }

    fn build_create_tx_env(
        &self,
        context: &VmExecutionContext,
        caller_address: EvmAddress,
        init_code: &[u8],
        tx_nonce: u64,
        value: EvmU256,
        gas_price: u64,
    ) -> Result<revm::handler::context::tx::TxEnv> {
        revm::handler::context::tx::TxEnv::builder()
            .caller(caller_address)
            .chain_id(Some(u64::from(context.chain_id)))
            .gas_limit(context.gas_limit.min(self.config.max_gas))
            .gas_price(u128::from(gas_price))
            .kind(TxKind::Create)
            .value(value)
            .data(EvmBytes::from(init_code.to_vec()))
            .nonce(tx_nonce)
            .build()
            .map_err(|err| {
                ContractError::InvalidBytecode(format!("invalid evm create tx env: {err}"))
            })
    }

    fn build_execution_details(
        result: &revm::context::result::ExecutionResult<revm::context::result::HaltReason>,
        changes: &EvmState,
    ) -> Result<EvmExecutionDetails> {
        let created_address = result.created_address().map(|address| address.into_array());
        let logs = match result {
            revm::context::result::ExecutionResult::Success { logs, .. } => logs
                .iter()
                .map(|log| EvmLogEntry {
                    address: log.address.into_array(),
                    topics: log.data.topics().iter().map(|topic| topic.0).collect(),
                    data: log.data.data.to_vec(),
                })
                .collect(),
            revm::context::result::ExecutionResult::Revert { .. }
            | revm::context::result::ExecutionResult::Halt { .. } => Vec::new(),
        };
        let gas_used = result.gas().tx_gas_used();
        let output = match result {
            revm::context::result::ExecutionResult::Success { output, .. } => {
                output.data().to_vec()
            }
            revm::context::result::ExecutionResult::Revert { output, .. } => output.to_vec(),
            revm::context::result::ExecutionResult::Halt { .. } => Vec::new(),
        };
        let status = match result {
            revm::context::result::ExecutionResult::Success { .. } => VmExecutionStatus::Success,
            revm::context::result::ExecutionResult::Revert { output, .. } => {
                VmExecutionStatus::Revert(String::from_utf8_lossy(output).into_owned())
            }
            revm::context::result::ExecutionResult::Halt { reason, .. } => {
                VmExecutionStatus::Revert(format!("evm halted: {reason:?}"))
            }
        };
        let mut addresses = changes.keys().copied().collect::<Vec<_>>();
        addresses.sort();
        let mut account_changes = Vec::with_capacity(addresses.len());
        for address in addresses {
            let account = changes
                .get(&address)
                .expect("sorted address list must come from state map");
            let balance_bytes = account.info.balance.to_be_bytes::<32>();
            let high = u128::from_be_bytes(balance_bytes[..16].try_into().map_err(|_| {
                ContractError::InvalidConfig("invalid high bytes in EVM account balance".to_owned())
            })?);
            if high != 0 {
                return Err(ContractError::InvalidConfig(
                    "EVM account balance exceeds NULS u128 amount range".to_owned(),
                ));
            }
            let balance = u128::from_be_bytes(balance_bytes[16..].try_into().map_err(|_| {
                ContractError::InvalidConfig("invalid low bytes in EVM account balance".to_owned())
            })?);
            account_changes.push(EvmAccountChange {
                address: address.into_array(),
                balance,
                nonce: account.info.nonce,
                selfdestructed: account.is_selfdestructed(),
                created: account.is_created(),
            });
        }

        Ok(EvmExecutionDetails {
            execution: VmExecutionResult {
                status,
                gas_used,
                output,
            },
            created_address,
            logs,
            account_changes,
        })
    }

    /// Convenience entrypoint for non-consensus callers. It derives only the
    /// parent block hash from `context`; consensus execution must pass the
    /// full recent canonical view through `*_with_block_environment`.
    #[allow(clippy::too_many_arguments)]
    pub fn deploy_transaction_detailed(
        &self,
        context: &VmExecutionContext,
        init_code: &[u8],
        tx_nonce: u64,
        value: u128,
        caller_balance: u128,
        caller_nonce: u64,
        external_account_provider: Option<&dyn EvmExternalAccountProvider>,
        gas_price: u64,
        block_base_fee: u64,
        fee_beneficiary: [u8; 20],
    ) -> Result<EvmExecutionDetails> {
        let block_environment = EvmBlockEnvironment::from_execution_context(context)?;
        self.deploy_transaction_detailed_with_block_environment(
            context,
            init_code,
            tx_nonce,
            value,
            caller_balance,
            caller_nonce,
            external_account_provider,
            gas_price,
            block_base_fee,
            fee_beneficiary,
            &block_environment,
        )
    }

    // This is the detailed consensus execution boundary; all fee, balance,
    // nonce, beneficiary, and block environment inputs are explicit.
    #[allow(clippy::too_many_arguments)]
    pub fn deploy_transaction_detailed_with_block_environment(
        &self,
        context: &VmExecutionContext,
        init_code: &[u8],
        tx_nonce: u64,
        value: u128,
        caller_balance: u128,
        caller_nonce: u64,
        external_account_provider: Option<&dyn EvmExternalAccountProvider>,
        gas_price: u64,
        block_base_fee: u64,
        fee_beneficiary: [u8; 20],
        block_environment: &EvmBlockEnvironment,
    ) -> Result<EvmExecutionDetails> {
        self.deploy_transaction_inner(
            context,
            init_code,
            tx_nonce,
            value,
            caller_balance,
            caller_nonce,
            external_account_provider,
            gas_price,
            block_base_fee,
            fee_beneficiary,
            block_environment,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn simulate_deploy_transaction_detailed_with_block_environment(
        &self,
        context: &VmExecutionContext,
        init_code: &[u8],
        tx_nonce: u64,
        value: u128,
        caller_balance: u128,
        caller_nonce: u64,
        external_account_provider: Option<&dyn EvmExternalAccountProvider>,
        gas_price: u64,
        block_base_fee: u64,
        fee_beneficiary: [u8; 20],
        block_environment: &EvmBlockEnvironment,
    ) -> Result<EvmExecutionDetails> {
        self.deploy_transaction_inner(
            context,
            init_code,
            tx_nonce,
            value,
            caller_balance,
            caller_nonce,
            external_account_provider,
            gas_price,
            block_base_fee,
            fee_beneficiary,
            block_environment,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn deploy_transaction_inner(
        &self,
        context: &VmExecutionContext,
        init_code: &[u8],
        tx_nonce: u64,
        value: u128,
        caller_balance: u128,
        caller_nonce: u64,
        external_account_provider: Option<&dyn EvmExternalAccountProvider>,
        gas_price: u64,
        block_base_fee: u64,
        fee_beneficiary: [u8; 20],
        block_environment: &EvmBlockEnvironment,
        simulation: bool,
    ) -> Result<EvmExecutionDetails> {
        let _ = self.to_evm_bytecode(init_code)?;
        let expected_contract_address = context
            .contract_address
            .as_ref()
            .map(Self::to_evm_address)
            .unwrap_or(EvmAddress::ZERO);
        let caller_address = context
            .caller
            .as_ref()
            .map(Self::to_evm_address)
            .unwrap_or(EvmAddress::ZERO);
        let state = context.state.as_ref().ok_or_else(|| {
            ContractError::InvalidConfig(
                "evm deploy requires context.state to be present".to_owned(),
            )
        })?;
        let tx = self.build_create_tx_env(
            context,
            caller_address,
            init_code,
            tx_nonce,
            EvmU256::from(value),
            gas_price,
        )?;
        let db = StateBackedEvmDb::new_create(
            Arc::clone(state),
            caller_address,
            EvmU256::from(caller_balance),
            caller_nonce,
            expected_contract_address,
            external_account_provider,
            block_environment.clone(),
        );
        let mut evm = EvmContext::mainnet()
            .modify_cfg_chained(|cfg| {
                cfg.chain_id = u64::from(context.chain_id);
                cfg.set_spec_and_mainnet_gas_params(SpecId::OSAKA);
                cfg.disable_base_fee = simulation;
            })
            .with_db(db)
            .modify_block_chained(|block| {
                block.number = EvmU256::from(context.block_height);
                block.beneficiary = EvmAddress::from(fee_beneficiary);
                block.timestamp = EvmU256::from(context.timestamp);
                // The transaction/block context is consensus input.  The VM
                // configuration is only a node-local safety ceiling; using
                // `max` here could silently inflate GASLIMIT above the block
                // value supplied by consensus.
                block.gas_limit = nuls_core::protocol::EVM_BLOCK_GAS_LIMIT;
                block.basefee = block_base_fee;
                block.difficulty = EvmU256::ZERO;
                block.prevrandao = Some(block_environment.prevrandao());
            })
            .build_mainnet();
        let result = evm.transact(tx).map_err(|err| {
            ContractError::InvalidBytecode(format!("evm create execution failed: {err}"))
        })?;
        if let Some(created_address) = result.result.created_address() {
            if created_address != expected_contract_address {
                return Err(ContractError::InvalidConfig(format!(
                    "evm create derived address mismatch: expected 0x{}, got 0x{}",
                    hex::encode(expected_contract_address),
                    hex::encode(created_address),
                )));
            }
        }
        if !state.is_read_only() {
            EvmStateCommitter::commit(state.as_ref(), &result.state)?;
        }
        Self::build_execution_details(&result.result, &result.state)
    }

    /// Convenience entrypoint for non-consensus callers. It derives only the
    /// parent block hash from `context`; consensus execution must pass the
    /// full recent canonical view through `*_with_block_environment`.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_transaction_detailed(
        &self,
        context: &VmExecutionContext,
        bytecode: &[u8],
        input: &[u8],
        tx_nonce: u64,
        value: u128,
        caller_balance: u128,
        caller_nonce: u64,
        external_account_provider: Option<&dyn EvmExternalAccountProvider>,
        gas_price: u64,
        block_base_fee: u64,
        fee_beneficiary: [u8; 20],
    ) -> Result<EvmExecutionDetails> {
        let block_environment = EvmBlockEnvironment::from_execution_context(context)?;
        self.execute_transaction_detailed_with_block_environment(
            context,
            bytecode,
            input,
            tx_nonce,
            value,
            caller_balance,
            caller_nonce,
            external_account_provider,
            gas_price,
            block_base_fee,
            fee_beneficiary,
            &block_environment,
        )
    }

    // This is the detailed consensus execution boundary; all fee, balance,
    // nonce, beneficiary, and block environment inputs are explicit.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_transaction_detailed_with_block_environment(
        &self,
        context: &VmExecutionContext,
        bytecode: &[u8],
        input: &[u8],
        tx_nonce: u64,
        value: u128,
        caller_balance: u128,
        caller_nonce: u64,
        external_account_provider: Option<&dyn EvmExternalAccountProvider>,
        gas_price: u64,
        block_base_fee: u64,
        fee_beneficiary: [u8; 20],
        block_environment: &EvmBlockEnvironment,
    ) -> Result<EvmExecutionDetails> {
        self.execute_transaction_inner(
            context,
            bytecode,
            input,
            tx_nonce,
            value,
            caller_balance,
            caller_nonce,
            external_account_provider,
            gas_price,
            block_base_fee,
            fee_beneficiary,
            block_environment,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn simulate_execute_transaction_detailed_with_block_environment(
        &self,
        context: &VmExecutionContext,
        bytecode: &[u8],
        input: &[u8],
        tx_nonce: u64,
        value: u128,
        caller_balance: u128,
        caller_nonce: u64,
        external_account_provider: Option<&dyn EvmExternalAccountProvider>,
        gas_price: u64,
        block_base_fee: u64,
        fee_beneficiary: [u8; 20],
        block_environment: &EvmBlockEnvironment,
    ) -> Result<EvmExecutionDetails> {
        self.execute_transaction_inner(
            context,
            bytecode,
            input,
            tx_nonce,
            value,
            caller_balance,
            caller_nonce,
            external_account_provider,
            gas_price,
            block_base_fee,
            fee_beneficiary,
            block_environment,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_transaction_inner(
        &self,
        context: &VmExecutionContext,
        bytecode: &[u8],
        input: &[u8],
        tx_nonce: u64,
        value: u128,
        caller_balance: u128,
        caller_nonce: u64,
        external_account_provider: Option<&dyn EvmExternalAccountProvider>,
        gas_price: u64,
        block_base_fee: u64,
        fee_beneficiary: [u8; 20],
        block_environment: &EvmBlockEnvironment,
        simulation: bool,
    ) -> Result<EvmExecutionDetails> {
        let contract_code = self.to_evm_bytecode(bytecode)?;
        let contract_address = context
            .contract_address
            .as_ref()
            .map(Self::to_evm_address)
            .unwrap_or(EvmAddress::ZERO);
        let caller_address = context
            .caller
            .as_ref()
            .map(Self::to_evm_address)
            .unwrap_or(EvmAddress::ZERO);
        let tx = self.build_tx_env(
            context,
            contract_address,
            caller_address,
            input,
            tx_nonce,
            EvmU256::from(value),
            gas_price,
        )?;

        let result = if let Some(state) = context.state.as_ref() {
            let db = StateBackedEvmDb::new_call(
                Arc::clone(state),
                contract_address,
                contract_code.clone(),
                caller_address,
                EvmU256::from(caller_balance),
                caller_nonce,
                external_account_provider,
                block_environment.clone(),
            );
            let mut evm = EvmContext::mainnet()
                .modify_cfg_chained(|cfg| {
                    cfg.chain_id = u64::from(context.chain_id);
                    cfg.set_spec_and_mainnet_gas_params(SpecId::OSAKA);
                    cfg.disable_base_fee = simulation;
                })
                .with_db(db)
                .modify_block_chained(|block| {
                    block.number = EvmU256::from(context.block_height);
                    block.beneficiary = EvmAddress::from(fee_beneficiary);
                    block.timestamp = EvmU256::from(context.timestamp);
                    block.gas_limit = nuls_core::protocol::EVM_BLOCK_GAS_LIMIT;
                    block.basefee = block_base_fee;
                    block.difficulty = EvmU256::ZERO;
                    block.prevrandao = Some(block_environment.prevrandao());
                })
                .build_mainnet();
            let result = evm.transact(tx).map_err(|err| {
                ContractError::InvalidBytecode(format!("evm execution failed: {err}"))
            })?;
            if !state.is_read_only() {
                EvmStateCommitter::commit(state.as_ref(), &result.state)?;
            }
            result
        } else {
            let db = EvmContractDb::new(
                contract_address,
                contract_code,
                caller_address,
                EvmU256::from(caller_balance),
                block_environment.clone(),
            );
            let mut evm = EvmContext::mainnet()
                .modify_cfg_chained(|cfg| {
                    cfg.chain_id = u64::from(context.chain_id);
                    cfg.set_spec_and_mainnet_gas_params(SpecId::OSAKA);
                    cfg.disable_base_fee = simulation;
                })
                .with_db(db)
                .modify_block_chained(|block| {
                    block.number = EvmU256::from(context.block_height);
                    block.beneficiary = EvmAddress::from(fee_beneficiary);
                    block.timestamp = EvmU256::from(context.timestamp);
                    block.gas_limit = nuls_core::protocol::EVM_BLOCK_GAS_LIMIT;
                    block.basefee = block_base_fee;
                    block.difficulty = EvmU256::ZERO;
                    block.prevrandao = Some(block_environment.prevrandao());
                })
                .build_mainnet();
            evm.transact(tx).map_err(|err| {
                ContractError::InvalidBytecode(format!("evm execution failed: {err}"))
            })?
        };

        Self::build_execution_details(&result.result, &result.state)
    }

    pub fn deploy_detailed(
        &self,
        context: &VmExecutionContext,
        init_code: &[u8],
        tx_nonce: u64,
    ) -> Result<EvmExecutionDetails> {
        let block_environment = EvmBlockEnvironment::from_execution_context(context)?;
        let _ = self.to_evm_bytecode(init_code)?;
        let expected_contract_address = context
            .contract_address
            .as_ref()
            .map(Self::to_evm_address)
            .unwrap_or(EvmAddress::ZERO);
        let caller_address = context
            .caller
            .as_ref()
            .map(Self::to_evm_address)
            .unwrap_or(EvmAddress::ZERO);
        let state = context.state.as_ref().ok_or_else(|| {
            ContractError::InvalidConfig(
                "evm deploy requires context.state to be present".to_owned(),
            )
        })?;
        let tx = self.build_create_tx_env(
            context,
            caller_address,
            init_code,
            tx_nonce,
            EvmU256::ZERO,
            0,
        )?;
        let db = StateBackedEvmDb::new_create(
            Arc::clone(state),
            caller_address,
            EvmU256::from(u64::MAX),
            tx_nonce,
            expected_contract_address,
            None,
            block_environment.clone(),
        );
        let mut evm = EvmContext::mainnet()
            .modify_cfg_chained(|cfg| {
                cfg.chain_id = u64::from(context.chain_id);
                cfg.set_spec_and_mainnet_gas_params(SpecId::OSAKA);
            })
            .with_db(db)
            .modify_block_chained(|block| {
                block.number = EvmU256::from(context.block_height);
                block.beneficiary = caller_address;
                block.timestamp = EvmU256::from(context.timestamp);
                block.gas_limit = nuls_core::protocol::EVM_BLOCK_GAS_LIMIT;
                block.basefee = 0;
                block.difficulty = EvmU256::ZERO;
                block.prevrandao = Some(block_environment.prevrandao());
            })
            .build_mainnet();
        let result = evm.transact(tx).map_err(|err| {
            ContractError::InvalidBytecode(format!("evm create execution failed: {err}"))
        })?;
        if let Some(created_address) = result.result.created_address() {
            if created_address != expected_contract_address {
                return Err(ContractError::InvalidConfig(format!(
                    "evm create derived address mismatch: expected 0x{}, got 0x{}",
                    hex::encode(expected_contract_address),
                    hex::encode(created_address),
                )));
            }
        }
        if !state.is_read_only() {
            EvmStateCommitter::commit(state.as_ref(), &result.state)?;
        }
        Self::build_execution_details(&result.result, &result.state)
    }

    pub fn deploy(
        &self,
        context: &VmExecutionContext,
        init_code: &[u8],
        tx_nonce: u64,
    ) -> Result<VmExecutionResult> {
        self.deploy_transaction_detailed(
            context,
            init_code,
            tx_nonce,
            0,
            u128::from(u64::MAX),
            tx_nonce,
            None,
            0,
            0,
            [0; 20],
        )
        .map(|details| details.execution)
    }

    pub fn execute_detailed(
        &self,
        context: &VmExecutionContext,
        bytecode: &[u8],
        input: &[u8],
    ) -> Result<EvmExecutionDetails> {
        self.execute_transaction_detailed(
            context,
            bytecode,
            input,
            0,
            0,
            u128::from(u64::MAX),
            0,
            None,
            0,
            0,
            [0; 20],
        )
    }
}

impl VmEngine for EvmVmEngine {
    fn vm_type(&self) -> VmType {
        VmType::Evm
    }

    fn name(&self) -> &str {
        "vm-evm"
    }

    fn validate_bytecode(&self, bytecode: &[u8]) -> Result<()> {
        let _ = self.to_evm_bytecode(bytecode)?;
        Ok(())
    }

    fn execute(
        &self,
        context: &VmExecutionContext,
        bytecode: &[u8],
        input: &[u8],
    ) -> Result<VmExecutionResult> {
        self.execute_detailed(context, bytecode, input)
            .map(|details| details.execution)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use nuls_core::{Address, AddressType, ChainId, CryptoSuite, NulsHash};
    use nuls_storage::{MemoryEngine, StorageEngine};
    use nuls_vm_core::{StorageBackedStateAccessor, VmExecutionContext};

    use super::*;

    fn address(seed: u8) -> Address {
        Address::from_public_key(
            ChainId::new(1).unwrap(),
            AddressType::External,
            CryptoSuite::PqStandard,
            [seed; 32],
        )
    }

    fn context(
        contract_address: Address,
        caller: Address,
        state: Option<Arc<dyn StateAccessor>>,
    ) -> VmExecutionContext {
        VmExecutionContext {
            chain_id: 1,
            contract_address: Some(contract_address),
            caller: Some(caller),
            block_hash: NulsHash::digest(b"evm-state-test"),
            block_height: 7,
            timestamp: 1_700_000_222,
            gas_limit: 500_000,
            state,
        }
    }

    #[test]
    fn evm_aliases_use_the_canonical_pq_high_nuls_address_metadata() {
        let chain_id = ChainId::new(2).unwrap();
        let evm_address = [0x42; 20];
        let contract =
            EvmVmEngine::address_from_evm_bytes(chain_id, AddressType::Contract, evm_address);

        assert_eq!(contract.chain_id(), chain_id);
        assert_eq!(contract.address_type(), AddressType::Contract);
        assert_eq!(contract.crypto_suite(), CryptoSuite::PqHigh);
        assert_eq!(
            EvmVmEngine::to_evm_address(&contract).into_array(),
            evm_address
        );
    }

    fn store_slot_zero_bytecode() -> Vec<u8> {
        vec![0x60, 0x01, 0x60, 0x01, 0x55, 0x00]
    }

    struct StaticExternalAccountProvider {
        address: [u8; 20],
        account: EvmExternalAccount,
    }

    impl EvmExternalAccountProvider for StaticExternalAccountProvider {
        fn account(&self, address: [u8; 20]) -> Result<Option<EvmExternalAccount>> {
            Ok((address == self.address).then_some(self.account.clone()))
        }
    }

    #[test]
    fn evm_vm_execute_without_state_still_works() {
        let engine = EvmVmEngine::new(VmConfig {
            default_vm_type: VmType::Evm,
            enable_wasm: false,
            enable_evm: true,
            ..VmConfig::default()
        });
        let ctx = context(address(3), address(4), None);

        let result = engine
            .execute(
                &ctx,
                &[0x36, 0x60, 0x00, 0x60, 0x00, 0x37, 0x36, 0x60, 0x00, 0xf3],
                b"hello evm runtime",
            )
            .unwrap();
        assert_eq!(result.status, VmExecutionStatus::Success);
        assert_eq!(result.output, b"hello evm runtime");
    }

    #[test]
    fn evm_uses_canonical_block_hashes_and_nonzero_deterministic_prevrandao() {
        let engine = EvmVmEngine::new(VmConfig {
            default_vm_type: VmType::Evm,
            enable_wasm: false,
            enable_evm: true,
            ..VmConfig::default()
        });
        let ctx = context(address(3), address(4), None);
        let older_hash = NulsHash::digest(b"canonical-evm-history-height-5");
        let environment = EvmBlockEnvironment::from_canonical_block_hashes(
            &ctx,
            [(5, older_hash), (6, ctx.block_hash)],
        )
        .unwrap();
        assert_ne!(environment.prevrandao(), EvmB256::ZERO);

        // PUSH1 5; BLOCKHASH; MSTORE(0); RETURN(0, 32)
        let block_hash_code = [
            0x60, 0x05, 0x40, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
        ];
        let hash_result = engine
            .execute_transaction_detailed_with_block_environment(
                &ctx,
                &block_hash_code,
                &[],
                0,
                0,
                u128::from(u64::MAX),
                0,
                None,
                0,
                0,
                [0; 20],
                &environment,
            )
            .unwrap();
        assert_eq!(hash_result.execution.status, VmExecutionStatus::Success);
        assert_eq!(
            hash_result.execution.output,
            evm_b256_from_nuls_hash(&older_hash).as_slice()
        );

        // PREVRANDAO; MSTORE(0); RETURN(0, 32)
        let randao_code = [0x44, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3];
        let randao_result = engine
            .execute_transaction_detailed_with_block_environment(
                &ctx,
                &randao_code,
                &[],
                0,
                0,
                u128::from(u64::MAX),
                0,
                None,
                0,
                0,
                [0; 20],
                &environment,
            )
            .unwrap();
        assert_eq!(randao_result.execution.status, VmExecutionStatus::Success);
        assert_eq!(
            randao_result.execution.output,
            environment.prevrandao().as_slice()
        );

        assert!(EvmBlockEnvironment::from_canonical_block_hashes(
            &ctx,
            [(6, NulsHash::digest(b"not-the-parent"))],
        )
        .is_err());
    }

    #[test]
    fn evm_genesis_boundary_uses_zero_blockhash_without_zero_prevrandao() {
        let mut ctx = context(address(3), address(4), None);
        ctx.block_height = 1;

        // NULS height zero is a pre-chain sentinel and deliberately has no
        // canonical block-hash entry. EVM defines the absent lookup as zero.
        let environment = EvmBlockEnvironment::from_canonical_block_hashes(
            &ctx,
            std::iter::empty::<(u64, NulsHash)>(),
        )
        .unwrap();
        assert_eq!(environment.block_hash(0), EvmB256::ZERO);
        assert_ne!(environment.prevrandao(), EvmB256::ZERO);
    }

    #[test]
    fn evm_vm_deploy_executes_constructor_and_commits_runtime_code() {
        let namespace = address(210);
        let caller = address(4);
        let contract = EvmVmEngine::predict_create_address(&caller, 0);
        let engine = EvmVmEngine::new(VmConfig {
            default_vm_type: VmType::Evm,
            enable_wasm: false,
            enable_evm: true,
            ..VmConfig::default()
        });
        let storage_engine: Arc<dyn StorageEngine> = Arc::new(MemoryEngine::new());
        let state: Arc<dyn StateAccessor> =
            Arc::new(StorageBackedStateAccessor::new(storage_engine, namespace));
        let init_code = vec![
            0x60, 0x0a, 0x60, 0x11, 0x60, 0x00, 0x39, 0x60, 0x01, 0x60, 0x01, 0x55, 0x60, 0x0a,
            0x60, 0x00, 0xf3, 0x60, 0x2a, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
        ];

        let result = engine
            .deploy(
                &context(contract, caller, Some(Arc::clone(&state))),
                &init_code,
                0,
            )
            .unwrap();
        assert_eq!(result.status, VmExecutionStatus::Success);

        let stored_code = state
            .get(&EvmStateLayout::code_key(&contract))
            .unwrap()
            .expect("runtime code should be committed");
        assert_eq!(
            stored_code,
            vec![0x60, 0x2a, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]
        );

        let mut slot = [0u8; 32];
        slot[31] = 1;
        let stored_slot = state
            .get(&EvmStateLayout::storage_key(&contract, slot))
            .unwrap()
            .expect("constructor storage should be committed");
        assert_eq!(stored_slot.len(), 32);
        assert_eq!(stored_slot[31], 1);
    }

    #[test]
    fn evm_vm_commits_storage_to_state_accessor() {
        let namespace = address(200);
        let contract = address(3);
        let caller = address(4);
        let engine = EvmVmEngine::new(VmConfig {
            default_vm_type: VmType::Evm,
            enable_wasm: false,
            enable_evm: true,
            ..VmConfig::default()
        });
        let storage_engine: Arc<dyn StorageEngine> = Arc::new(MemoryEngine::new());
        let state: Arc<dyn StateAccessor> =
            Arc::new(StorageBackedStateAccessor::new(storage_engine, namespace));

        let store_result = engine
            .execute(
                &context(contract, caller, Some(Arc::clone(&state))),
                &store_slot_zero_bytecode(),
                &[],
            )
            .unwrap();
        assert_eq!(store_result.status, VmExecutionStatus::Success);

        let contract_evm = EvmVmEngine::to_evm_address(&contract);
        let stored_slot = state
            .get(&StateBackedEvmDb::storage_key(
                contract_evm,
                EvmU256::from(1u64),
            ))
            .unwrap()
            .expect("slot one should be committed");
        assert_eq!(stored_slot.len(), 32);
        assert_eq!(EvmU256::from_be_slice(&stored_slot), EvmU256::from(1u64));

        let stored_code = state
            .get(&StateBackedEvmDb::code_key(contract_evm))
            .unwrap()
            .expect("contract code should be committed");
        assert_eq!(stored_code, store_slot_zero_bytecode());
    }

    #[test]
    fn evm_vm_reads_external_balance_from_provider_without_persisting_eoa_state() {
        let namespace = address(220);
        let contract = address(3);
        let caller = address(4);
        let external = address(5);
        let engine = EvmVmEngine::new(VmConfig {
            default_vm_type: VmType::Evm,
            enable_wasm: false,
            enable_evm: true,
            ..VmConfig::default()
        });
        let storage_engine: Arc<dyn StorageEngine> = Arc::new(MemoryEngine::new());
        let state: Arc<dyn StateAccessor> =
            Arc::new(StorageBackedStateAccessor::new(storage_engine, namespace));
        let external_evm = EvmVmEngine::to_evm_address(&external).into_array();
        let provider = StaticExternalAccountProvider {
            address: external_evm,
            account: EvmExternalAccount {
                balance: 7,
                nonce: 2,
            },
        };
        let mut bytecode = vec![0x73];
        bytecode.extend_from_slice(&external_evm);
        bytecode.extend_from_slice(&[0x31, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]);

        let result = engine
            .execute_transaction_detailed(
                &context(contract, caller, Some(Arc::clone(&state))),
                &bytecode,
                &[],
                0,
                0,
                100,
                0,
                Some(&provider),
                0,
                0,
                [0; 20],
            )
            .unwrap();
        assert_eq!(result.execution.status, VmExecutionStatus::Success);
        assert_eq!(result.execution.output.len(), 32);
        assert_eq!(result.execution.output[31], 7);
        assert!(state
            .get(&EvmStateLayout::balance_key(&external))
            .unwrap()
            .is_none());
    }
    include!("mainnet_regression_tests.rs");
}
