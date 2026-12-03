use std::{
    collections::BTreeMap,
    error::Error,
    fmt,
    sync::{Arc, Mutex},
};

use nuls_vm_core::{
    ContractError, Result as VmResult, StateAccessor, VmConfig, VmEngine, VmExecutionContext,
    VmExecutionResult, VmExecutionStatus, VmType,
};
use serde::{Deserialize, Serialize};
use solana_sbpf::{
    aligned_memory::AlignedMemory,
    assembler as svm_assembler, declare_builtin_function, ebpf,
    elf::Executable as SvmExecutable,
    error::ProgramResult as SvmProgramResult,
    memory_region::{MemoryMapping as SvmMemoryMapping, MemoryRegion as SvmMemoryRegion},
    program::{
        BuiltinFunction as SvmBuiltinFunction, BuiltinProgram as SvmBuiltinProgram,
        FunctionRegistry as SvmFunctionRegistry, SBPFVersion,
    },
    verifier::RequisiteVerifier as SvmRequisiteVerifier,
    vm::{Config as SvmConfig, ContextObject as SvmContextObjectTrait, EbpfVm as SvmEbpfVm},
};

pub const SVM_TEXT_MAGIC: &[u8] = b"NSVM1\0";
pub const SVM_TOKEN_STATE_MAGIC: &[u8] = b"NSTK1\0";
pub const SVM_TOKEN_INSTRUCTION_MAGIC: &[u8] = b"NSTI1\0";
pub const SVM_NFT_STATE_MAGIC: &[u8] = b"NSNF1\0";
pub const SVM_NFT_INSTRUCTION_MAGIC: &[u8] = b"NSNI1\0";
pub const SVM_NFT_MAX_TOKENS: usize = 100_000;
pub const SVM_NFT_MAX_METADATA_BYTES: usize = 4 * 1024;
const SVM_ACCOUNT_PREFIX: &str = "svm:";
const SVM_PROGRAM_PREFIX: &str = "svm:program:";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SvmPubkey(pub [u8; 32]);

impl SvmPubkey {
    pub fn to_base58(self) -> String {
        bs58::encode(self.0).into_string()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SvmAccountMeta {
    pub lamports: u64,
    pub data_len: u64,
    pub executable: bool,
    pub rent_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SvmExecutionRequest {
    pub state_account_pubkey: [u8; 32],
    /// Claimed transaction signer. The engine derives the expected value from
    /// `VmExecutionContext::caller` and rejects a mismatch.
    pub owner_pubkey: [u8; 32],
    /// Legacy account metadata fields are retained for wire compatibility but
    /// must be zero/false during invocation. Account metadata is immutable
    /// execution input loaded from storage, never caller controlled.
    pub lamports: u64,
    pub executable: bool,
    pub rent_epoch: u64,
    /// Retained solely to make legacy payloads decode. Stateful execution
    /// rejects non-empty values: account data must come from the persisted
    /// account record, not from a caller-provided request.
    pub account_data: Vec<u8>,
    /// Ephemeral instruction bytes. These are not committed as account state.
    #[serde(default)]
    pub instruction_data: Vec<u8>,
}

impl SvmExecutionRequest {
    pub fn to_bytes(&self) -> VmResult<Vec<u8>> {
        bcs::to_bytes(self).map_err(|err| {
            ContractError::InvalidBytecode(format!("svm request encode failed: {err}"))
        })
    }

    pub fn from_bytes(bytes: &[u8]) -> VmResult<Self> {
        bcs::from_bytes(bytes).map_err(|err| {
            ContractError::InvalidBytecode(format!("svm request decode failed: {err}"))
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SvmTokenState {
    pub decimals: u8,
    pub mint_authority: SvmPubkey,
    pub total_supply: u64,
    pub balances: BTreeMap<SvmPubkey, u64>,
}

/// Canonical state for the built-in SVM NFT program.
///
/// The state is deliberately kept in the program account, just like the
/// existing token fixture, but ownership and approvals are explicit protocol
/// fields rather than caller-provided account data.  Every mutation is
/// validated and committed atomically by the host after the program returns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SvmNftToken {
    pub owner: SvmPubkey,
    pub token_uri: String,
    pub approved: Option<SvmPubkey>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SvmNftState {
    pub mint_authority: SvmPubkey,
    pub collection_name: String,
    pub symbol: String,
    pub base_uri: String,
    pub next_token_id: u64,
    pub tokens: BTreeMap<u64, SvmNftToken>,
    /// `(owner, operator) -> true`; false entries are never persisted.
    pub operator_approvals: BTreeMap<(SvmPubkey, SvmPubkey), bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SvmNftMetadataView {
    pub token_id: u64,
    pub owner: SvmPubkey,
    pub approved: Option<SvmPubkey>,
    pub collection_name: String,
    pub symbol: String,
    pub base_uri: String,
    pub token_uri: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SvmTokenInvocation {
    state_data: Vec<u8>,
    instruction_data: Vec<u8>,
    caller: SvmPubkey,
    output_state: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SvmNftInvocation {
    state_data: Vec<u8>,
    instruction_data: Vec<u8>,
    caller: SvmPubkey,
    output_state: Option<Vec<u8>>,
    output_data: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SvmTokenError(String);

impl fmt::Display for SvmTokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Error for SvmTokenError {}

fn token_invalid(message: impl Into<String>) -> ContractError {
    ContractError::InvalidConfig(format!("svm token: {}", message.into()))
}

fn nft_invalid(message: impl Into<String>) -> ContractError {
    ContractError::InvalidConfig(format!("svm nft: {}", message.into()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SvmNftError(String);

impl fmt::Display for SvmNftError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Error for SvmNftError {}

fn nft_error(message: impl Into<String>) -> SvmNftError {
    SvmNftError(message.into())
}

fn ensure_nft_string(value: &str, field: &str) -> std::result::Result<(), SvmNftError> {
    if value.is_empty() {
        return Err(nft_error(format!("{field} must not be empty")));
    }
    if value.len() > SVM_NFT_MAX_METADATA_BYTES {
        return Err(nft_error(format!(
            "{field} exceeds {SVM_NFT_MAX_METADATA_BYTES} bytes"
        )));
    }
    Ok(())
}

fn ensure_nft_pubkey(value: SvmPubkey, field: &str) -> std::result::Result<(), SvmNftError> {
    if value.0 == [0u8; 32] {
        return Err(nft_error(format!("{field} must not be the zero pubkey")));
    }
    Ok(())
}

fn validate_nft_state(state: &SvmNftState) -> std::result::Result<(), SvmNftError> {
    ensure_nft_pubkey(state.mint_authority, "mint authority")?;
    ensure_nft_string(&state.collection_name, "collection name")?;
    ensure_nft_string(&state.symbol, "symbol")?;
    if state.base_uri.len() > SVM_NFT_MAX_METADATA_BYTES {
        return Err(nft_error(format!(
            "base URI exceeds {SVM_NFT_MAX_METADATA_BYTES} bytes"
        )));
    }
    if state.next_token_id == 0 {
        return Err(nft_error("next token id must be greater than zero"));
    }
    if state.tokens.len() > SVM_NFT_MAX_TOKENS {
        return Err(nft_error(format!(
            "token count exceeds {SVM_NFT_MAX_TOKENS}"
        )));
    }
    for (token_id, token) in &state.tokens {
        if *token_id == 0 || *token_id >= state.next_token_id {
            return Err(nft_error("token id is outside the monotonic id range"));
        }
        ensure_nft_pubkey(token.owner, "token owner")?;
        if token.token_uri.len() > SVM_NFT_MAX_METADATA_BYTES {
            return Err(nft_error(format!(
                "token URI exceeds {SVM_NFT_MAX_METADATA_BYTES} bytes"
            )));
        }
        if let Some(approved) = token.approved {
            ensure_nft_pubkey(approved, "token approval")?;
            if approved == token.owner {
                return Err(nft_error("token owner cannot approve itself"));
            }
        }
    }
    for ((owner, operator), enabled) in &state.operator_approvals {
        ensure_nft_pubkey(*owner, "operator owner")?;
        ensure_nft_pubkey(*operator, "operator")?;
        if owner == operator || !*enabled {
            return Err(nft_error("invalid operator approval entry"));
        }
    }
    Ok(())
}

pub fn encode_nft_state(state: &SvmNftState) -> VmResult<Vec<u8>> {
    validate_nft_state(state).map_err(|err| nft_invalid(err.to_string()))?;
    let encoded = bcs::to_bytes(state)
        .map_err(|err| nft_invalid(format!("nft state encode failed: {err}")))?;
    let total_len = SVM_NFT_STATE_MAGIC
        .len()
        .checked_add(encoded.len())
        .ok_or_else(|| nft_invalid("nft state length overflow"))?;
    if total_len > 8 * 1024 * 1024 {
        return Err(nft_invalid("nft state exceeds 8 MiB"));
    }
    let mut output = Vec::with_capacity(total_len);
    output.extend_from_slice(SVM_NFT_STATE_MAGIC);
    output.extend_from_slice(&encoded);
    Ok(output)
}

pub fn decode_nft_state(bytes: &[u8]) -> VmResult<SvmNftState> {
    if bytes.len() > 8 * 1024 * 1024 || !bytes.starts_with(SVM_NFT_STATE_MAGIC) {
        return Err(nft_invalid("nft state magic or size is invalid"));
    }
    let state: SvmNftState = bcs::from_bytes(&bytes[SVM_NFT_STATE_MAGIC.len()..])
        .map_err(|err| nft_invalid(format!("nft state decode failed: {err}")))?;
    validate_nft_state(&state).map_err(|err| nft_invalid(err.to_string()))?;
    Ok(state)
}

fn write_nft_bytes(output: &mut Vec<u8>, bytes: &[u8], field: &str) -> Result<(), SvmNftError> {
    if bytes.len() > SVM_NFT_MAX_METADATA_BYTES {
        return Err(nft_error(format!(
            "{field} exceeds {SVM_NFT_MAX_METADATA_BYTES} bytes"
        )));
    }
    let length = u32::try_from(bytes.len()).map_err(|_| nft_error("metadata length overflow"))?;
    output.extend_from_slice(&length.to_le_bytes());
    output.extend_from_slice(bytes);
    Ok(())
}

fn read_nft_bytes(
    bytes: &[u8],
    offset: &mut usize,
    field: &str,
) -> std::result::Result<Vec<u8>, SvmNftError> {
    let length_end = offset
        .checked_add(4)
        .ok_or_else(|| nft_error("instruction offset overflow"))?;
    let length_bytes = bytes
        .get(*offset..length_end)
        .ok_or_else(|| nft_error(format!("{field} length is missing")))?;
    let length = u32::from_le_bytes(length_bytes.try_into().expect("four-byte slice")) as usize;
    *offset = length_end;
    if length > SVM_NFT_MAX_METADATA_BYTES {
        return Err(nft_error(format!(
            "{field} exceeds {SVM_NFT_MAX_METADATA_BYTES} bytes"
        )));
    }
    let end = offset
        .checked_add(length)
        .ok_or_else(|| nft_error("instruction offset overflow"))?;
    let value = bytes
        .get(*offset..end)
        .ok_or_else(|| nft_error(format!("{field} is truncated")))?
        .to_vec();
    *offset = end;
    Ok(value)
}

fn read_nft_string(
    bytes: &[u8],
    offset: &mut usize,
    field: &str,
    allow_empty: bool,
) -> std::result::Result<String, SvmNftError> {
    let raw = read_nft_bytes(bytes, offset, field)?;
    let value = String::from_utf8(raw).map_err(|_| nft_error(format!("{field} is not UTF-8")))?;
    if !allow_empty {
        ensure_nft_string(&value, field)?;
    }
    Ok(value)
}

fn read_nft_u64(
    bytes: &[u8],
    offset: &mut usize,
    field: &str,
) -> std::result::Result<u64, SvmNftError> {
    let end = offset
        .checked_add(8)
        .ok_or_else(|| nft_error("instruction offset overflow"))?;
    let raw = bytes
        .get(*offset..end)
        .ok_or_else(|| nft_error(format!("{field} is missing")))?;
    *offset = end;
    Ok(u64::from_le_bytes(
        raw.try_into().expect("eight-byte slice"),
    ))
}

fn read_nft_pubkey(
    bytes: &[u8],
    offset: &mut usize,
    field: &str,
) -> std::result::Result<SvmPubkey, SvmNftError> {
    let end = offset
        .checked_add(32)
        .ok_or_else(|| nft_error("instruction offset overflow"))?;
    let raw = bytes
        .get(*offset..end)
        .ok_or_else(|| nft_error(format!("{field} is missing")))?;
    *offset = end;
    Ok(SvmPubkey(raw.try_into().expect("32-byte slice")))
}

fn read_token_u32(bytes: &[u8], offset: &mut usize) -> std::result::Result<u32, ContractError> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| token_invalid("state offset overflow"))?;
    let raw = bytes
        .get(*offset..end)
        .ok_or_else(|| token_invalid("truncated state count"))?;
    *offset = end;
    Ok(u32::from_le_bytes(raw.try_into().expect("four-byte slice")))
}

fn read_token_u64(bytes: &[u8], offset: &mut usize) -> std::result::Result<u64, ContractError> {
    let end = offset
        .checked_add(8)
        .ok_or_else(|| token_invalid("state offset overflow"))?;
    let raw = bytes
        .get(*offset..end)
        .ok_or_else(|| token_invalid("truncated state amount"))?;
    *offset = end;
    Ok(u64::from_le_bytes(
        raw.try_into().expect("eight-byte slice"),
    ))
}

pub fn encode_token_state(state: &SvmTokenState) -> VmResult<Vec<u8>> {
    if state.balances.values().any(|balance| *balance == 0) {
        return Err(token_invalid("zero token balances must not be persisted"));
    }
    let count = u32::try_from(state.balances.len())
        .map_err(|_| token_invalid("too many token accounts"))?;
    let mut output = Vec::with_capacity(
        SVM_TOKEN_STATE_MAGIC.len() + 1 + 32 + 8 + 4 + state.balances.len() * 40,
    );
    output.extend_from_slice(SVM_TOKEN_STATE_MAGIC);
    output.push(state.decimals);
    output.extend_from_slice(&state.mint_authority.0);
    output.extend_from_slice(&state.total_supply.to_le_bytes());
    output.extend_from_slice(&count.to_le_bytes());
    for (owner, balance) in &state.balances {
        output.extend_from_slice(&owner.0);
        output.extend_from_slice(&balance.to_le_bytes());
    }
    Ok(output)
}

pub fn decode_token_state(bytes: &[u8]) -> VmResult<SvmTokenState> {
    if !bytes.starts_with(SVM_TOKEN_STATE_MAGIC) {
        return Err(token_invalid("token state magic is invalid"));
    }
    let mut offset = SVM_TOKEN_STATE_MAGIC.len();
    let decimals = *bytes
        .get(offset)
        .ok_or_else(|| token_invalid("truncated token decimals"))?;
    offset += 1;
    let authority_end = offset
        .checked_add(32)
        .ok_or_else(|| token_invalid("state offset overflow"))?;
    let authority = bytes
        .get(offset..authority_end)
        .ok_or_else(|| token_invalid("truncated token authority"))?;
    offset = authority_end;
    let mint_authority = SvmPubkey(authority.try_into().expect("32-byte slice"));
    let total_supply = read_token_u64(bytes, &mut offset)?;
    let count = read_token_u32(bytes, &mut offset)? as usize;
    let expected_entries = count
        .checked_mul(40)
        .ok_or_else(|| token_invalid("token account count overflow"))?;
    let expected_end = offset
        .checked_add(expected_entries)
        .ok_or_else(|| token_invalid("state length overflow"))?;
    if bytes.len() != expected_end {
        return Err(token_invalid("token state has trailing or truncated bytes"));
    }
    let mut balances = BTreeMap::new();
    for _ in 0..count {
        let owner_end = offset
            .checked_add(32)
            .ok_or_else(|| token_invalid("state offset overflow"))?;
        let owner = SvmPubkey(
            bytes
                .get(offset..owner_end)
                .ok_or_else(|| token_invalid("truncated token owner"))?
                .try_into()
                .expect("32-byte slice"),
        );
        offset = owner_end;
        let balance = read_token_u64(bytes, &mut offset)?;
        if balance == 0 || balances.insert(owner, balance).is_some() {
            return Err(token_invalid(
                "token state contains a duplicate or zero balance",
            ));
        }
    }
    let state = SvmTokenState {
        decimals,
        mint_authority,
        total_supply,
        balances,
    };
    let sum = state.balances.values().try_fold(0u64, |sum, balance| {
        sum.checked_add(*balance)
            .ok_or_else(|| token_invalid("token balance sum overflow"))
    })?;
    if sum != state.total_supply {
        return Err(token_invalid("token balances do not equal total supply"));
    }
    Ok(state)
}

pub fn token_initialize_instruction(
    decimals: u8,
    total_supply: u64,
    mint_authority: SvmPubkey,
) -> Vec<u8> {
    let mut output = Vec::with_capacity(SVM_TOKEN_INSTRUCTION_MAGIC.len() + 1 + 1 + 8 + 32);
    output.extend_from_slice(SVM_TOKEN_INSTRUCTION_MAGIC);
    output.push(0);
    output.push(decimals);
    output.extend_from_slice(&total_supply.to_le_bytes());
    output.extend_from_slice(&mint_authority.0);
    output
}

pub fn token_transfer_instruction(destination: SvmPubkey, amount: u64) -> Vec<u8> {
    let mut output = Vec::with_capacity(SVM_TOKEN_INSTRUCTION_MAGIC.len() + 1 + 32 + 8);
    output.extend_from_slice(SVM_TOKEN_INSTRUCTION_MAGIC);
    output.push(1);
    output.extend_from_slice(&destination.0);
    output.extend_from_slice(&amount.to_le_bytes());
    output
}

fn execute_token_instruction(
    state_data: &[u8],
    instruction_data: &[u8],
    caller: SvmPubkey,
) -> std::result::Result<Vec<u8>, SvmTokenError> {
    if !instruction_data.starts_with(SVM_TOKEN_INSTRUCTION_MAGIC) {
        return Err(SvmTokenError("instruction magic is invalid".to_owned()));
    }
    let mut offset = SVM_TOKEN_INSTRUCTION_MAGIC.len();
    let opcode = *instruction_data
        .get(offset)
        .ok_or_else(|| SvmTokenError("instruction opcode is missing".to_owned()))?;
    offset += 1;
    match opcode {
        0 => {
            if !state_data.is_empty() {
                return Err(SvmTokenError("token is already initialized".to_owned()));
            }
            let decimals = *instruction_data
                .get(offset)
                .ok_or_else(|| SvmTokenError("initialize decimals are missing".to_owned()))?;
            offset += 1;
            let total_supply = read_token_u64(instruction_data, &mut offset)
                .map_err(|err| SvmTokenError(err.to_string()))?;
            let authority_end = offset
                .checked_add(32)
                .ok_or_else(|| SvmTokenError("initialize authority overflow".to_owned()))?;
            let authority = SvmPubkey(
                instruction_data
                    .get(offset..authority_end)
                    .ok_or_else(|| SvmTokenError("initialize authority is missing".to_owned()))?
                    .try_into()
                    .expect("32-byte slice"),
            );
            offset = authority_end;
            if offset != instruction_data.len() {
                return Err(SvmTokenError(
                    "initialize instruction has trailing bytes".to_owned(),
                ));
            }
            if authority != caller {
                return Err(SvmTokenError(
                    "mint authority must be the transaction caller".to_owned(),
                ));
            }
            if total_supply == 0 {
                return Err(SvmTokenError(
                    "total supply must be greater than zero".to_owned(),
                ));
            }
            encode_token_state(&SvmTokenState {
                decimals,
                mint_authority: authority,
                total_supply,
                balances: BTreeMap::from([(caller, total_supply)]),
            })
            .map_err(|err| SvmTokenError(err.to_string()))
        }
        1 => {
            let destination_end = offset
                .checked_add(32)
                .ok_or_else(|| SvmTokenError("transfer destination overflow".to_owned()))?;
            let destination = SvmPubkey(
                instruction_data
                    .get(offset..destination_end)
                    .ok_or_else(|| SvmTokenError("transfer destination is missing".to_owned()))?
                    .try_into()
                    .expect("32-byte slice"),
            );
            offset = destination_end;
            let amount = read_token_u64(instruction_data, &mut offset)
                .map_err(|err| SvmTokenError(err.to_string()))?;
            if offset != instruction_data.len() {
                return Err(SvmTokenError(
                    "transfer instruction has trailing bytes".to_owned(),
                ));
            }
            if amount == 0 {
                return Err(SvmTokenError(
                    "transfer amount must be greater than zero".to_owned(),
                ));
            }
            let mut state =
                decode_token_state(state_data).map_err(|err| SvmTokenError(err.to_string()))?;
            let source_balance = state
                .balances
                .get_mut(&caller)
                .ok_or_else(|| SvmTokenError("caller has no token balance".to_owned()))?;
            if *source_balance < amount {
                return Err(SvmTokenError("insufficient token balance".to_owned()));
            }
            *source_balance -= amount;
            if *source_balance == 0 {
                state.balances.remove(&caller);
            }
            let destination_balance = state.balances.entry(destination).or_default();
            *destination_balance = destination_balance
                .checked_add(amount)
                .ok_or_else(|| SvmTokenError("destination token balance overflow".to_owned()))?;
            encode_token_state(&state).map_err(|err| SvmTokenError(err.to_string()))
        }
        _ => Err(SvmTokenError(format!("unsupported token opcode {opcode}"))),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SvmNftInstructionResult {
    state: Option<Vec<u8>>,
    output: Vec<u8>,
}

pub fn nft_initialize_instruction(
    collection_name: &str,
    symbol: &str,
    base_uri: &str,
    mint_authority: SvmPubkey,
) -> VmResult<Vec<u8>> {
    ensure_nft_string(collection_name, "collection name")
        .map_err(|err| nft_invalid(err.to_string()))?;
    ensure_nft_string(symbol, "symbol").map_err(|err| nft_invalid(err.to_string()))?;
    if base_uri.len() > SVM_NFT_MAX_METADATA_BYTES {
        return Err(nft_invalid("base URI exceeds metadata limit"));
    }
    ensure_nft_pubkey(mint_authority, "mint authority")
        .map_err(|err| nft_invalid(err.to_string()))?;
    let mut output = Vec::new();
    output.extend_from_slice(SVM_NFT_INSTRUCTION_MAGIC);
    output.push(0);
    write_nft_bytes(&mut output, collection_name.as_bytes(), "collection name")
        .map_err(|err| nft_invalid(err.to_string()))?;
    write_nft_bytes(&mut output, symbol.as_bytes(), "symbol")
        .map_err(|err| nft_invalid(err.to_string()))?;
    write_nft_bytes(&mut output, base_uri.as_bytes(), "base URI")
        .map_err(|err| nft_invalid(err.to_string()))?;
    output.extend_from_slice(&mint_authority.0);
    Ok(output)
}

pub fn nft_mint_instruction(
    recipient: SvmPubkey,
    token_id: u64,
    token_uri: &str,
) -> VmResult<Vec<u8>> {
    ensure_nft_pubkey(recipient, "recipient").map_err(|err| nft_invalid(err.to_string()))?;
    if token_id == 0 {
        return Err(nft_invalid("token id must be greater than zero"));
    }
    if token_uri.len() > SVM_NFT_MAX_METADATA_BYTES {
        return Err(nft_invalid("token URI exceeds metadata limit"));
    }
    let mut output = Vec::new();
    output.extend_from_slice(SVM_NFT_INSTRUCTION_MAGIC);
    output.push(1);
    output.extend_from_slice(&token_id.to_le_bytes());
    output.extend_from_slice(&recipient.0);
    write_nft_bytes(&mut output, token_uri.as_bytes(), "token URI")
        .map_err(|err| nft_invalid(err.to_string()))?;
    Ok(output)
}

pub fn nft_transfer_instruction(token_id: u64, recipient: SvmPubkey) -> VmResult<Vec<u8>> {
    ensure_nft_pubkey(recipient, "recipient").map_err(|err| nft_invalid(err.to_string()))?;
    if token_id == 0 {
        return Err(nft_invalid("token id must be greater than zero"));
    }
    let mut output = Vec::with_capacity(SVM_NFT_INSTRUCTION_MAGIC.len() + 1 + 8 + 32);
    output.extend_from_slice(SVM_NFT_INSTRUCTION_MAGIC);
    output.push(2);
    output.extend_from_slice(&token_id.to_le_bytes());
    output.extend_from_slice(&recipient.0);
    Ok(output)
}

pub fn nft_approve_instruction(token_id: u64, approved: Option<SvmPubkey>) -> VmResult<Vec<u8>> {
    if token_id == 0 {
        return Err(nft_invalid("token id must be greater than zero"));
    }
    if let Some(approved) = approved {
        ensure_nft_pubkey(approved, "approved account")
            .map_err(|err| nft_invalid(err.to_string()))?;
    }
    let mut output = Vec::with_capacity(SVM_NFT_INSTRUCTION_MAGIC.len() + 1 + 8 + 32);
    output.extend_from_slice(SVM_NFT_INSTRUCTION_MAGIC);
    output.push(3);
    output.extend_from_slice(&token_id.to_le_bytes());
    output.extend_from_slice(&approved.unwrap_or(SvmPubkey([0u8; 32])).0);
    Ok(output)
}

pub fn nft_set_operator_instruction(operator: SvmPubkey, enabled: bool) -> VmResult<Vec<u8>> {
    ensure_nft_pubkey(operator, "operator").map_err(|err| nft_invalid(err.to_string()))?;
    let mut output = Vec::with_capacity(SVM_NFT_INSTRUCTION_MAGIC.len() + 1 + 32 + 1);
    output.extend_from_slice(SVM_NFT_INSTRUCTION_MAGIC);
    output.push(4);
    output.extend_from_slice(&operator.0);
    output.push(u8::from(enabled));
    Ok(output)
}

pub fn nft_metadata_instruction(token_id: u64) -> VmResult<Vec<u8>> {
    if token_id == 0 {
        return Err(nft_invalid("token id must be greater than zero"));
    }
    let mut output = Vec::with_capacity(SVM_NFT_INSTRUCTION_MAGIC.len() + 1 + 8);
    output.extend_from_slice(SVM_NFT_INSTRUCTION_MAGIC);
    output.push(5);
    output.extend_from_slice(&token_id.to_le_bytes());
    Ok(output)
}

pub fn nft_burn_instruction(token_id: u64) -> VmResult<Vec<u8>> {
    if token_id == 0 {
        return Err(nft_invalid("token id must be greater than zero"));
    }
    let mut output = Vec::with_capacity(SVM_NFT_INSTRUCTION_MAGIC.len() + 1 + 8);
    output.extend_from_slice(SVM_NFT_INSTRUCTION_MAGIC);
    output.push(6);
    output.extend_from_slice(&token_id.to_le_bytes());
    Ok(output)
}

pub fn nft_update_collection_instruction(
    collection_name: &str,
    symbol: &str,
    base_uri: &str,
) -> VmResult<Vec<u8>> {
    ensure_nft_string(collection_name, "collection name")
        .map_err(|err| nft_invalid(err.to_string()))?;
    ensure_nft_string(symbol, "symbol").map_err(|err| nft_invalid(err.to_string()))?;
    if base_uri.len() > SVM_NFT_MAX_METADATA_BYTES {
        return Err(nft_invalid("base URI exceeds metadata limit"));
    }
    let mut output = Vec::new();
    output.extend_from_slice(SVM_NFT_INSTRUCTION_MAGIC);
    output.push(7);
    write_nft_bytes(&mut output, collection_name.as_bytes(), "collection name")
        .map_err(|err| nft_invalid(err.to_string()))?;
    write_nft_bytes(&mut output, symbol.as_bytes(), "symbol")
        .map_err(|err| nft_invalid(err.to_string()))?;
    write_nft_bytes(&mut output, base_uri.as_bytes(), "base URI")
        .map_err(|err| nft_invalid(err.to_string()))?;
    Ok(output)
}

/// Converts the legacy single-supply `NSTK1` fixture into the canonical NFT
/// state without deleting or rewriting the program account.  The migration is
/// accepted only when the old state has `decimals == 0`, `total_supply == 1`,
/// and exactly one holder; the legacy mint authority must sign the call.
pub fn nft_migrate_single_supply_instruction(
    collection_name: &str,
    symbol: &str,
    base_uri: &str,
    token_id: u64,
    token_uri: &str,
) -> VmResult<Vec<u8>> {
    ensure_nft_string(collection_name, "collection name")
        .map_err(|err| nft_invalid(err.to_string()))?;
    ensure_nft_string(symbol, "symbol").map_err(|err| nft_invalid(err.to_string()))?;
    if base_uri.len() > SVM_NFT_MAX_METADATA_BYTES {
        return Err(nft_invalid("base URI exceeds metadata limit"));
    }
    if token_id == 0 || token_uri.len() > SVM_NFT_MAX_METADATA_BYTES {
        return Err(nft_invalid("token id or token URI is invalid"));
    }
    let mut output = Vec::new();
    output.extend_from_slice(SVM_NFT_INSTRUCTION_MAGIC);
    output.push(8);
    output.extend_from_slice(&token_id.to_le_bytes());
    write_nft_bytes(&mut output, collection_name.as_bytes(), "collection name")
        .map_err(|err| nft_invalid(err.to_string()))?;
    write_nft_bytes(&mut output, symbol.as_bytes(), "symbol")
        .map_err(|err| nft_invalid(err.to_string()))?;
    write_nft_bytes(&mut output, base_uri.as_bytes(), "base URI")
        .map_err(|err| nft_invalid(err.to_string()))?;
    write_nft_bytes(&mut output, token_uri.as_bytes(), "token URI")
        .map_err(|err| nft_invalid(err.to_string()))?;
    Ok(output)
}

fn nft_is_authorized(state: &SvmNftState, token: &SvmNftToken, caller: SvmPubkey) -> bool {
    token.owner == caller
        || token.approved == Some(caller)
        || state
            .operator_approvals
            .get(&(token.owner, caller))
            .copied()
            .unwrap_or(false)
}

fn nft_metadata_view(
    state: &SvmNftState,
    token_id: u64,
) -> std::result::Result<SvmNftMetadataView, SvmNftError> {
    let token = state
        .tokens
        .get(&token_id)
        .ok_or_else(|| nft_error("token does not exist"))?;
    Ok(SvmNftMetadataView {
        token_id,
        owner: token.owner,
        approved: token.approved,
        collection_name: state.collection_name.clone(),
        symbol: state.symbol.clone(),
        base_uri: state.base_uri.clone(),
        token_uri: token.token_uri.clone(),
    })
}

fn execute_nft_instruction(
    state_data: &[u8],
    instruction_data: &[u8],
    caller: SvmPubkey,
) -> std::result::Result<SvmNftInstructionResult, SvmNftError> {
    if !instruction_data.starts_with(SVM_NFT_INSTRUCTION_MAGIC) {
        return Err(nft_error("instruction magic is invalid"));
    }
    let mut offset = SVM_NFT_INSTRUCTION_MAGIC.len();
    let opcode = *instruction_data
        .get(offset)
        .ok_or_else(|| nft_error("instruction opcode is missing"))?;
    offset += 1;
    if opcode == 8 {
        let legacy = decode_token_state(state_data)
            .map_err(|err| nft_error(format!("legacy single-supply state is invalid: {err}")))?;
        if legacy.decimals != 0 || legacy.total_supply != 1 || legacy.balances.len() != 1 {
            return Err(nft_error(
                "only a decimals-zero, single-supply token can migrate to NFT state",
            ));
        }
        let token_id = read_nft_u64(instruction_data, &mut offset, "migration token id")?;
        let collection_name =
            read_nft_string(instruction_data, &mut offset, "collection name", false)?;
        let symbol = read_nft_string(instruction_data, &mut offset, "symbol", false)?;
        let base_uri = read_nft_string(instruction_data, &mut offset, "base URI", true)?;
        let token_uri = read_nft_string(instruction_data, &mut offset, "token URI", true)?;
        if offset != instruction_data.len() {
            return Err(nft_error("migration instruction has trailing bytes"));
        }
        if token_id == 0 || legacy.mint_authority != caller {
            return Err(nft_error("legacy mint authority must authorize migration"));
        }
        let (owner, balance) = legacy
            .balances
            .iter()
            .next()
            .expect("single-supply state has one holder");
        if *balance != 1 {
            return Err(nft_error("legacy single-supply holder balance is invalid"));
        }
        let state = SvmNftState {
            mint_authority: legacy.mint_authority,
            collection_name,
            symbol,
            base_uri,
            next_token_id: token_id
                .checked_add(1)
                .ok_or_else(|| nft_error("token id overflow"))?,
            tokens: BTreeMap::from([(
                token_id,
                SvmNftToken {
                    owner: *owner,
                    token_uri,
                    approved: None,
                },
            )]),
            operator_approvals: BTreeMap::new(),
        };
        return Ok(SvmNftInstructionResult {
            state: Some(encode_nft_state(&state).map_err(|err| nft_error(err.to_string()))?),
            output: Vec::new(),
        });
    }
    if opcode == 0 {
        if !state_data.is_empty() {
            return Err(nft_error("NFT collection is already initialized"));
        }
        let collection_name =
            read_nft_string(instruction_data, &mut offset, "collection name", false)?;
        let symbol = read_nft_string(instruction_data, &mut offset, "symbol", false)?;
        let base_uri = read_nft_string(instruction_data, &mut offset, "base URI", true)?;
        let mint_authority = read_nft_pubkey(instruction_data, &mut offset, "mint authority")?;
        if offset != instruction_data.len() {
            return Err(nft_error("initialize instruction has trailing bytes"));
        }
        if mint_authority != caller {
            return Err(nft_error("mint authority must be the transaction caller"));
        }
        let state = SvmNftState {
            mint_authority,
            collection_name,
            symbol,
            base_uri,
            next_token_id: 1,
            tokens: BTreeMap::new(),
            operator_approvals: BTreeMap::new(),
        };
        return Ok(SvmNftInstructionResult {
            state: Some(encode_nft_state(&state).map_err(|err| nft_error(err.to_string()))?),
            output: Vec::new(),
        });
    }

    if state_data.is_empty() {
        return Err(nft_error("NFT collection is not initialized"));
    }
    let mut state = decode_nft_state(state_data).map_err(|err| nft_error(err.to_string()))?;
    match opcode {
        1 => {
            let token_id = read_nft_u64(instruction_data, &mut offset, "token id")?;
            let recipient = read_nft_pubkey(instruction_data, &mut offset, "recipient")?;
            let token_uri = read_nft_string(instruction_data, &mut offset, "token URI", true)?;
            if offset != instruction_data.len() {
                return Err(nft_error("mint instruction has trailing bytes"));
            }
            if caller != state.mint_authority {
                return Err(nft_error("only the mint authority may mint NFTs"));
            }
            ensure_nft_pubkey(recipient, "recipient")?;
            if token_id == 0 || state.tokens.contains_key(&token_id) {
                return Err(nft_error("token id is zero or already minted"));
            }
            if token_id >= state.next_token_id {
                state.next_token_id = token_id
                    .checked_add(1)
                    .ok_or_else(|| nft_error("token id overflow"))?;
            }
            if state.tokens.len() >= SVM_NFT_MAX_TOKENS {
                return Err(nft_error("NFT collection has reached its token limit"));
            }
            state.tokens.insert(
                token_id,
                SvmNftToken {
                    owner: recipient,
                    token_uri,
                    approved: None,
                },
            );
        }
        2 => {
            let token_id = read_nft_u64(instruction_data, &mut offset, "token id")?;
            let recipient = read_nft_pubkey(instruction_data, &mut offset, "recipient")?;
            if offset != instruction_data.len() {
                return Err(nft_error("transfer instruction has trailing bytes"));
            }
            ensure_nft_pubkey(recipient, "recipient")?;
            let token_snapshot = state
                .tokens
                .get(&token_id)
                .cloned()
                .ok_or_else(|| nft_error("token does not exist"))?;
            if !nft_is_authorized(&state, &token_snapshot, caller) {
                return Err(nft_error("caller is not authorized to transfer token"));
            }
            let token = state
                .tokens
                .get_mut(&token_id)
                .expect("token existence checked above");
            token.owner = recipient;
            token.approved = None;
        }
        3 => {
            let token_id = read_nft_u64(instruction_data, &mut offset, "token id")?;
            let approved = read_nft_pubkey(instruction_data, &mut offset, "approved account")?;
            if offset != instruction_data.len() {
                return Err(nft_error("approval instruction has trailing bytes"));
            }
            let token = state
                .tokens
                .get_mut(&token_id)
                .ok_or_else(|| nft_error("token does not exist"))?;
            if token.owner != caller {
                return Err(nft_error("only the token owner may approve an account"));
            }
            token.approved = if approved.0 == [0u8; 32] {
                None
            } else {
                ensure_nft_pubkey(approved, "approved account")?;
                if approved == token.owner {
                    return Err(nft_error("token owner cannot approve itself"));
                }
                Some(approved)
            };
        }
        4 => {
            let operator = read_nft_pubkey(instruction_data, &mut offset, "operator")?;
            let enabled = *instruction_data
                .get(offset)
                .ok_or_else(|| nft_error("operator enabled flag is missing"))?;
            offset += 1;
            if offset != instruction_data.len() {
                return Err(nft_error("operator approval has trailing bytes"));
            }
            ensure_nft_pubkey(operator, "operator")?;
            if operator == caller {
                return Err(nft_error("owner cannot approve itself as operator"));
            }
            if enabled > 1 {
                return Err(nft_error("operator enabled flag is invalid"));
            }
            let key = (caller, operator);
            if enabled == 1 {
                state.operator_approvals.insert(key, true);
            } else {
                state.operator_approvals.remove(&key);
            }
        }
        5 => {
            let token_id = read_nft_u64(instruction_data, &mut offset, "token id")?;
            if offset != instruction_data.len() {
                return Err(nft_error("metadata instruction has trailing bytes"));
            }
            let view = nft_metadata_view(&state, token_id)?;
            let output = bcs::to_bytes(&view).map_err(|err| nft_error(err.to_string()))?;
            return Ok(SvmNftInstructionResult {
                state: None,
                output,
            });
        }
        6 => {
            let token_id = read_nft_u64(instruction_data, &mut offset, "token id")?;
            if offset != instruction_data.len() {
                return Err(nft_error("burn instruction has trailing bytes"));
            }
            let token = state
                .tokens
                .get(&token_id)
                .ok_or_else(|| nft_error("token does not exist"))?;
            if !nft_is_authorized(&state, token, caller) {
                return Err(nft_error("caller is not authorized to burn token"));
            }
            state.tokens.remove(&token_id);
        }
        7 => {
            let collection_name =
                read_nft_string(instruction_data, &mut offset, "collection name", false)?;
            let symbol = read_nft_string(instruction_data, &mut offset, "symbol", false)?;
            let base_uri = read_nft_string(instruction_data, &mut offset, "base URI", true)?;
            if offset != instruction_data.len() {
                return Err(nft_error("collection metadata has trailing bytes"));
            }
            if caller != state.mint_authority {
                return Err(nft_error(
                    "only the mint authority may update collection metadata",
                ));
            }
            state.collection_name = collection_name;
            state.symbol = symbol;
            state.base_uri = base_uri;
        }
        _ => return Err(nft_error(format!("unsupported NFT opcode {opcode}"))),
    }
    Ok(SvmNftInstructionResult {
        state: Some(encode_nft_state(&state).map_err(|err| nft_error(err.to_string()))?),
        output: Vec::new(),
    })
}

declare_builtin_function!(
    SvmTokenSyscall,
    fn rust(
        context: &mut SvmContextObject,
        _arg1: u64,
        _arg2: u64,
        _arg3: u64,
        _arg4: u64,
        _arg5: u64,
        _memory_mapping: &mut SvmMemoryMapping,
    ) -> Result<u64, Box<dyn Error>> {
        if let Some(invocation) = context.token_invocation.as_ref() {
            let mut invocation = invocation
                .lock()
                .map_err(|_| SvmTokenError("token invocation lock is poisoned".to_owned()))?;
            invocation.output_state = Some(execute_token_instruction(
                &invocation.state_data,
                &invocation.instruction_data,
                invocation.caller,
            )?);
            return Ok(0);
        }

        // Tourna02 previously deployed the NFT fixture using the token loader
        // program.  Keep that account executable while routing the explicit
        // NSNI1 instruction to the NFT state machine, so migration is a
        // protocol upgrade rather than an account reset or redeploy.
        let invocation = context
            .nft_invocation
            .as_ref()
            .ok_or_else(|| SvmTokenError("token syscall is unavailable".to_owned()))?;
        let mut invocation = invocation
            .lock()
            .map_err(|_| SvmTokenError("nft invocation lock is poisoned".to_owned()))?;
        let result = execute_nft_instruction(
            &invocation.state_data,
            &invocation.instruction_data,
            invocation.caller,
        )
        .map_err(|err| SvmTokenError(err.to_string()))?;
        invocation.output_state = result.state;
        invocation.output_data = Some(result.output);
        Ok(0)
    }
);

declare_builtin_function!(
    SvmNftSyscall,
    fn rust(
        context: &mut SvmContextObject,
        _arg1: u64,
        _arg2: u64,
        _arg3: u64,
        _arg4: u64,
        _arg5: u64,
        _memory_mapping: &mut SvmMemoryMapping,
    ) -> Result<u64, Box<dyn Error>> {
        let invocation = context
            .nft_invocation
            .as_ref()
            .ok_or_else(|| SvmNftError("nft syscall is unavailable".to_owned()))?;
        let mut invocation = invocation
            .lock()
            .map_err(|_| SvmNftError("nft invocation lock is poisoned".to_owned()))?;
        let result = execute_nft_instruction(
            &invocation.state_data,
            &invocation.instruction_data,
            invocation.caller,
        )?;
        invocation.output_state = result.state;
        invocation.output_data = Some(result.output);
        Ok(0)
    }
);

#[derive(Debug, Clone, PartialEq, Eq)]
struct SvmAccountRecord {
    pubkey: SvmPubkey,
    owner: SvmPubkey,
    lamports: u64,
    data: Vec<u8>,
    executable: bool,
    rent_epoch: u64,
}

impl SvmAccountRecord {
    fn from_request(request: &SvmExecutionRequest) -> Self {
        Self {
            pubkey: SvmPubkey(request.state_account_pubkey),
            owner: SvmPubkey(request.owner_pubkey),
            lamports: request.lamports,
            data: request.account_data.clone(),
            executable: request.executable,
            rent_epoch: request.rent_epoch,
        }
    }

    fn meta_key(&self) -> Vec<u8> {
        format!("{SVM_ACCOUNT_PREFIX}{}:meta", self.pubkey.to_base58()).into_bytes()
    }

    fn data_key(&self) -> Vec<u8> {
        format!("{SVM_ACCOUNT_PREFIX}{}:data", self.pubkey.to_base58()).into_bytes()
    }

    fn owner_key(&self) -> Vec<u8> {
        format!("{SVM_ACCOUNT_PREFIX}{}:owner", self.pubkey.to_base58()).into_bytes()
    }

    fn elf_key(&self) -> Vec<u8> {
        format!("{SVM_PROGRAM_PREFIX}{}:elf", self.pubkey.to_base58()).into_bytes()
    }

    fn load(
        state: &dyn StateAccessor,
        pubkey: SvmPubkey,
    ) -> std::result::Result<Option<Self>, ContractError> {
        let base58 = pubkey.to_base58();
        let meta_key = format!("{SVM_ACCOUNT_PREFIX}{base58}:meta").into_bytes();
        let Some(meta_bytes) = state
            .get(&meta_key)
            .map_err(|err| ContractError::InvalidConfig(format!("svm state read failed: {err}")))?
        else {
            return Ok(None);
        };
        let meta: SvmAccountMeta = bcs::from_bytes(&meta_bytes).map_err(|err| {
            ContractError::InvalidConfig(format!("svm account meta decode failed: {err}"))
        })?;
        let data = state
            .get(format!("{SVM_ACCOUNT_PREFIX}{base58}:data").as_bytes())
            .map_err(|err| ContractError::InvalidConfig(format!("svm state read failed: {err}")))?
            .unwrap_or_default();
        let owner_bytes = state
            .get(format!("{SVM_ACCOUNT_PREFIX}{base58}:owner").as_bytes())
            .map_err(|err| ContractError::InvalidConfig(format!("svm state read failed: {err}")))?
            .unwrap_or_else(|| vec![0u8; 32]);
        let owner: [u8; 32] = owner_bytes.try_into().map_err(|_| {
            ContractError::InvalidConfig("svm account owner must be 32 bytes".to_owned())
        })?;
        Ok(Some(Self {
            pubkey,
            owner: SvmPubkey(owner),
            lamports: meta.lamports,
            data,
            executable: meta.executable,
            rent_epoch: meta.rent_epoch,
        }))
    }

    fn commit(&self, state: &dyn StateAccessor, bytecode: &[u8]) -> VmResult<()> {
        let meta = SvmAccountMeta {
            lamports: self.lamports,
            data_len: self.data.len() as u64,
            executable: self.executable,
            rent_epoch: self.rent_epoch,
        };
        let meta_bytes = bcs::to_bytes(&meta).map_err(|err| {
            ContractError::InvalidConfig(format!("svm account meta encode failed: {err}"))
        })?;
        state.put(&self.meta_key(), &meta_bytes).map_err(|err| {
            ContractError::InvalidConfig(format!("svm state write failed: {err}"))
        })?;
        state.put(&self.data_key(), &self.data).map_err(|err| {
            ContractError::InvalidConfig(format!("svm state write failed: {err}"))
        })?;
        state.put(&self.owner_key(), &self.owner.0).map_err(|err| {
            ContractError::InvalidConfig(format!("svm state write failed: {err}"))
        })?;
        if self.executable {
            state.put(&self.elf_key(), bytecode).map_err(|err| {
                ContractError::InvalidConfig(format!("svm program write failed: {err}"))
            })?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct SvmContextObject {
    remaining: u64,
    token_invocation: Option<Arc<Mutex<SvmTokenInvocation>>>,
    nft_invocation: Option<Arc<Mutex<SvmNftInvocation>>>,
}

impl SvmContextObject {
    pub fn new(remaining: u64) -> Self {
        Self {
            remaining,
            token_invocation: None,
            nft_invocation: None,
        }
    }

    fn with_token_invocation(remaining: u64, invocation: Arc<Mutex<SvmTokenInvocation>>) -> Self {
        Self {
            remaining,
            token_invocation: Some(invocation),
            nft_invocation: None,
        }
    }

    fn with_nft_invocation(remaining: u64, invocation: Arc<Mutex<SvmNftInvocation>>) -> Self {
        Self {
            remaining,
            token_invocation: None,
            nft_invocation: Some(invocation),
        }
    }
}

impl SvmContextObjectTrait for SvmContextObject {
    fn trace(&mut self, _state: [u64; 12]) {}

    fn consume(&mut self, amount: u64) {
        self.remaining = self.remaining.saturating_sub(amount);
    }

    fn get_remaining(&self) -> u64 {
        self.remaining
    }
}

struct SvmLoadedProgram {
    loader: Arc<SvmBuiltinProgram<SvmContextObject>>,
    executable: SvmExecutable<SvmContextObject>,
}

#[derive(Clone)]
pub struct SvmVmEngine {
    config: VmConfig,
}

impl SvmVmEngine {
    pub fn new(config: VmConfig) -> Self {
        Self { config }
    }

    pub fn program_bytecode_key(pubkey: SvmPubkey) -> Vec<u8> {
        format!("{SVM_PROGRAM_PREFIX}{}:elf", pubkey.to_base58()).into_bytes()
    }

    pub fn account_data_key(pubkey: SvmPubkey) -> Vec<u8> {
        format!("{SVM_ACCOUNT_PREFIX}{}:data", pubkey.to_base58()).into_bytes()
    }

    pub fn caller_pubkey(context: &VmExecutionContext) -> VmResult<SvmPubkey> {
        let caller = context.caller.as_ref().ok_or_else(|| {
            ContractError::InvalidConfig(
                "stateful SVM execution requires an authenticated NULS caller".to_owned(),
            )
        })?;
        let mut pubkey = [0u8; 32];
        pubkey.copy_from_slice(&caller.public_key_hash()[..32]);
        Ok(SvmPubkey(pubkey))
    }

    fn validate_stateful_request(
        &self,
        context: &VmExecutionContext,
        request: &SvmExecutionRequest,
        account: &SvmAccountRecord,
    ) -> VmResult<SvmPubkey> {
        let caller = Self::caller_pubkey(context)?;
        if request.owner_pubkey != caller.0 {
            return Err(ContractError::InvalidConfig(
                "svm request signer does not match the authenticated caller".to_owned(),
            ));
        }
        if !request.account_data.is_empty() {
            return Err(ContractError::InvalidConfig(
                "svm request must not supply persisted account data".to_owned(),
            ));
        }
        if request.lamports != 0 || request.executable || request.rent_epoch != 0 {
            return Err(ContractError::InvalidConfig(
                "svm request must not supply account metadata".to_owned(),
            ));
        }
        if !account.executable {
            return Err(ContractError::InvalidConfig(
                "svm state account is not an executable program account".to_owned(),
            ));
        }
        Ok(caller)
    }

    pub fn install_program(
        &self,
        state: &dyn StateAccessor,
        program_pubkey: SvmPubkey,
        owner_pubkey: SvmPubkey,
        lamports: u64,
        rent_epoch: u64,
        bytecode: &[u8],
    ) -> VmResult<()> {
        let _ = self.load_program(bytecode)?;
        let request = SvmExecutionRequest {
            state_account_pubkey: program_pubkey.0,
            owner_pubkey: owner_pubkey.0,
            lamports,
            executable: true,
            rent_epoch,
            account_data: Vec::new(),
            instruction_data: Vec::new(),
        };
        let mut account = SvmAccountRecord::load(state, program_pubkey)?
            .unwrap_or_else(|| SvmAccountRecord::from_request(&request));
        account.owner = owner_pubkey;
        account.lamports = lamports;
        account.executable = true;
        account.rent_epoch = rent_epoch;
        account.commit(state, bytecode)
    }

    pub fn delete_program(
        &self,
        state: &dyn StateAccessor,
        program_pubkey: SvmPubkey,
    ) -> VmResult<()> {
        let base58 = program_pubkey.to_base58();
        for key in [
            format!("{SVM_ACCOUNT_PREFIX}{base58}:meta").into_bytes(),
            format!("{SVM_ACCOUNT_PREFIX}{base58}:data").into_bytes(),
            format!("{SVM_ACCOUNT_PREFIX}{base58}:owner").into_bytes(),
            Self::program_bytecode_key(program_pubkey),
        ] {
            state.delete(&key).map_err(|err| {
                ContractError::InvalidConfig(format!("svm state delete failed: {err}"))
            })?;
        }
        Ok(())
    }

    fn loader(&self) -> Arc<SvmBuiltinProgram<SvmContextObject>> {
        let svm_config = SvmConfig {
            enable_instruction_meter: true,
            aligned_memory_mapping: true,
            ..SvmConfig::default()
        };
        let token_syscall: SvmBuiltinFunction<SvmContextObject> = SvmTokenSyscall::vm;
        let nft_syscall: SvmBuiltinFunction<SvmContextObject> = SvmNftSyscall::vm;
        let mut loader = SvmBuiltinProgram::new_loader(svm_config);
        loader
            .register_function("nuls_token_execute", token_syscall)
            .expect("token syscall symbol must not collide");
        loader
            .register_function("nuls_nft_execute", nft_syscall)
            .expect("nft syscall symbol must not collide");
        Arc::new(loader)
    }

    pub fn token_program_bytecode() -> VmResult<Vec<u8>> {
        let engine = Self::new(VmConfig {
            default_vm_type: VmType::Svm,
            enable_wasm: false,
            enable_evm: false,
            enable_svm: true,
            enable_move: false,
            ..VmConfig::default()
        });
        let executable = svm_assembler::assemble::<SvmContextObject>(
            "syscall nuls_token_execute\nmov64 r0, 0\nexit",
            engine.loader(),
        )
        .map_err(|err| {
            ContractError::InvalidBytecode(format!("token program assembly failed: {err}"))
        })?;
        let (_program_vm_addr, text_bytes) = executable.get_text_bytes();
        let mut bytecode = SVM_TEXT_MAGIC.to_vec();
        bytecode.extend_from_slice(text_bytes);
        Ok(bytecode)
    }

    pub fn nft_program_bytecode() -> VmResult<Vec<u8>> {
        let engine = Self::new(VmConfig {
            default_vm_type: VmType::Svm,
            enable_wasm: false,
            enable_evm: false,
            enable_svm: true,
            enable_move: false,
            ..VmConfig::default()
        });
        let executable = svm_assembler::assemble::<SvmContextObject>(
            "syscall nuls_nft_execute\nmov64 r0, 0\nexit",
            engine.loader(),
        )
        .map_err(|err| {
            ContractError::InvalidBytecode(format!("nft program assembly failed: {err}"))
        })?;
        let (_program_vm_addr, text_bytes) = executable.get_text_bytes();
        let mut bytecode = SVM_TEXT_MAGIC.to_vec();
        bytecode.extend_from_slice(text_bytes);
        Ok(bytecode)
    }

    fn is_builtin_token_program(&self, bytecode: &[u8]) -> bool {
        Self::token_program_bytecode()
            .map(|canonical| canonical == bytecode)
            .unwrap_or(false)
    }

    fn is_builtin_nft_program(&self, bytecode: &[u8]) -> bool {
        Self::nft_program_bytecode()
            .map(|canonical| canonical == bytecode)
            .unwrap_or(false)
            // The first tourna02 NFT fixture used the token program with a
            // decimals-zero, supply-one state.  Keep that bytecode eligible
            // for the authenticated one-time migration instruction so the
            // protocol upgrade can preserve the deployed account.
            || self.is_builtin_token_program(bytecode)
    }

    fn load_program(&self, bytecode: &[u8]) -> VmResult<SvmLoadedProgram> {
        if bytecode.len() > self.config.max_code_size {
            return Err(ContractError::InvalidBytecode(format!(
                "bytecode exceeds max_code_size {}",
                self.config.max_code_size
            )));
        }
        if bytecode.is_empty() {
            return Err(ContractError::InvalidBytecode(
                "svm bytecode must not be empty".to_owned(),
            ));
        }

        let loader = self.loader();
        let executable = if let Some(text_bytes) = bytecode.strip_prefix(SVM_TEXT_MAGIC) {
            SvmExecutable::<SvmContextObject>::from_text_bytes(
                text_bytes,
                loader.clone(),
                SBPFVersion::V3,
                SvmFunctionRegistry::default(),
            )
        } else {
            SvmExecutable::<SvmContextObject>::from_elf(bytecode, loader.clone())
        }
        .map_err(|err| ContractError::InvalidBytecode(format!("invalid svm program: {err}")))?;

        executable.verify::<SvmRequisiteVerifier>().map_err(|err| {
            ContractError::InvalidBytecode(format!("svm verifier rejected program: {err}"))
        })?;

        Ok(SvmLoadedProgram { loader, executable })
    }
}

pub fn token_program_bytecode() -> VmResult<Vec<u8>> {
    SvmVmEngine::token_program_bytecode()
}

pub fn nft_program_bytecode() -> VmResult<Vec<u8>> {
    SvmVmEngine::nft_program_bytecode()
}

impl VmEngine for SvmVmEngine {
    fn vm_type(&self) -> VmType {
        VmType::Svm
    }

    fn name(&self) -> &str {
        "vm-svm"
    }

    fn validate_bytecode(&self, bytecode: &[u8]) -> VmResult<()> {
        let _ = self.load_program(bytecode)?;
        Ok(())
    }

    fn execute(
        &self,
        context: &VmExecutionContext,
        bytecode: &[u8],
        input: &[u8],
    ) -> VmResult<VmExecutionResult> {
        let SvmLoadedProgram { loader, executable } = self.load_program(bytecode)?;
        let sbpf_version = executable.get_sbpf_version();
        let request = context
            .state
            .as_ref()
            .map(|_| SvmExecutionRequest::from_bytes(input))
            .transpose()?;
        let existing_account = if let (Some(state), Some(request)) =
            (context.state.as_ref(), request.as_ref())
        {
            Some(
                SvmAccountRecord::load(state.as_ref(), SvmPubkey(request.state_account_pubkey))?
                    .ok_or_else(|| {
                        ContractError::InvalidConfig(
                            "svm state account must be created by an authorized deployment first"
                                .to_owned(),
                        )
                    })?,
            )
        } else {
            None
        };
        let authenticated_caller = match (existing_account.as_ref(), request.as_ref()) {
            (Some(account), Some(request)) => {
                Some(self.validate_stateful_request(context, request, account)?)
            }
            _ => None,
        };
        let mut initial_memory = request
            .as_ref()
            .map(|request| request.instruction_data.clone())
            .unwrap_or_else(|| input.to_vec());
        if initial_memory.is_empty() {
            initial_memory.push(0);
        }
        let token_invocation = request
            .as_ref()
            .zip(existing_account.as_ref())
            .filter(|request| {
                request
                    .0
                    .instruction_data
                    .starts_with(SVM_TOKEN_INSTRUCTION_MAGIC)
                    && self.is_builtin_token_program(bytecode)
            })
            .map(|(request, account)| {
                Arc::new(Mutex::new(SvmTokenInvocation {
                    state_data: account.data.clone(),
                    instruction_data: request.instruction_data.clone(),
                    caller: authenticated_caller.expect("stateful token request was authenticated"),
                    output_state: None,
                }))
            });
        let nft_invocation = request
            .as_ref()
            .zip(existing_account.as_ref())
            .filter(|request| {
                request
                    .0
                    .instruction_data
                    .starts_with(SVM_NFT_INSTRUCTION_MAGIC)
                    && self.is_builtin_nft_program(bytecode)
            })
            .map(|(request, account)| {
                Arc::new(Mutex::new(SvmNftInvocation {
                    state_data: account.data.clone(),
                    instruction_data: request.instruction_data.clone(),
                    caller: authenticated_caller.expect("stateful nft request was authenticated"),
                    output_state: None,
                    output_data: None,
                }))
            });
        let mut svm_context = token_invocation
            .as_ref()
            .map(|invocation| {
                SvmContextObject::with_token_invocation(
                    context.gas_limit.min(self.config.max_gas),
                    Arc::clone(invocation),
                )
            })
            .or_else(|| {
                nft_invocation.as_ref().map(|invocation| {
                    SvmContextObject::with_nft_invocation(
                        context.gas_limit.min(self.config.max_gas),
                        Arc::clone(invocation),
                    )
                })
            })
            .unwrap_or_else(|| SvmContextObject::new(context.gas_limit.min(self.config.max_gas)));
        let mut stack = AlignedMemory::<{ ebpf::HOST_ALIGN }>::zero_filled(
            executable.get_config().stack_size(),
        );
        let stack_len = stack.len();
        let mut heap = AlignedMemory::<{ ebpf::HOST_ALIGN }>::with_capacity(0);
        let mut input_memory = initial_memory;
        let regions = vec![
            executable.get_ro_region(),
            SvmMemoryRegion::new_writable(stack.as_slice_mut(), ebpf::MM_STACK_START),
            SvmMemoryRegion::new_writable(heap.as_slice_mut(), ebpf::MM_HEAP_START),
            SvmMemoryRegion::new_writable(input_memory.as_mut_slice(), ebpf::MM_INPUT_START),
        ];
        let memory_mapping = SvmMemoryMapping::new(regions, executable.get_config(), sbpf_version)
            .map_err(|err| {
                ContractError::InvalidBytecode(format!("failed to map svm memory: {err}"))
            })?;
        let mut vm = SvmEbpfVm::new(
            loader,
            sbpf_version,
            &mut svm_context,
            memory_mapping,
            stack_len,
        );
        let (instruction_count, result) = vm.execute_program(&executable, true);
        let gas_used = instruction_count.min(self.config.max_gas);
        let status = match result {
            SvmProgramResult::Ok(0) => VmExecutionStatus::Success,
            SvmProgramResult::Ok(code) => {
                VmExecutionStatus::Revert(format!("svm program returned non-zero code {code}"))
            }
            SvmProgramResult::Err(err)
                if svm_context.get_remaining() == 0
                    || err.to_string().to_ascii_lowercase().contains("instruction") =>
            {
                VmExecutionStatus::OutOfGas
            }
            SvmProgramResult::Err(err) => VmExecutionStatus::Revert(format!("svm error: {err}")),
        };

        let token_output = token_invocation.as_ref().and_then(|invocation| {
            invocation
                .lock()
                .ok()
                .and_then(|invocation| invocation.output_state.clone())
        });
        let nft_output = nft_invocation.as_ref().and_then(|invocation| {
            invocation.lock().ok().map(|invocation| {
                (
                    invocation.output_state.clone(),
                    invocation.output_data.clone(),
                )
            })
        });
        if let (VmExecutionStatus::Success, Some(state), Some(account), Some(output)) = (
            &status,
            context.state.as_ref(),
            existing_account.as_ref(),
            token_output.as_ref(),
        ) {
            let mut account = account.clone();
            account.data = output.clone();
            account.commit(state.as_ref(), bytecode)?;
        }
        if let (VmExecutionStatus::Success, Some(state), Some(account), Some((Some(output), _))) = (
            &status,
            context.state.as_ref(),
            existing_account.as_ref(),
            nft_output.as_ref(),
        ) {
            let mut account = account.clone();
            account.data = output.clone();
            account.commit(state.as_ref(), bytecode)?;
        }

        let output = nft_output
            .and_then(|(_, output)| output)
            .or(token_output)
            .unwrap_or(input_memory);

        Ok(VmExecutionResult {
            status,
            gas_used,
            output,
        })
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
            block_hash: NulsHash::digest(b"svm-state-test"),
            block_height: 9,
            timestamp: 1_700_000_333,
            gas_limit: 300_000,
            state,
        }
    }

    fn mutate_first_byte_program() -> Vec<u8> {
        let executable = solana_sbpf::assembler::assemble::<SvmContextObject>(
            r#"
            stb [r1+0], 42
            mov64 r0, 0
            exit
            "#,
            Arc::new(SvmBuiltinProgram::new_mock()),
        )
        .expect("test svm assembly should compile");
        let (_program_vm_addr, text_bytes) = executable.get_text_bytes();
        let mut bytecode = SVM_TEXT_MAGIC.to_vec();
        bytecode.extend_from_slice(text_bytes);
        bytecode
    }

    #[test]
    fn svm_vm_execute_without_state_still_works() {
        let engine = SvmVmEngine::new(VmConfig {
            default_vm_type: VmType::Svm,
            enable_wasm: false,
            enable_svm: true,
            ..VmConfig::default()
        });
        let ctx = context(address(3), address(4), None);

        let result = engine
            .execute(&ctx, &mutate_first_byte_program(), &[0, 1, 2, 3])
            .unwrap();
        assert_eq!(result.status, VmExecutionStatus::Success);
        assert_eq!(result.output, vec![42, 1, 2, 3]);
    }

    #[test]
    fn svm_vm_rejects_caller_supplied_account_data_and_metadata() {
        let namespace = address(201);
        let contract = address(3);
        let caller = address(4);
        let engine = SvmVmEngine::new(VmConfig {
            default_vm_type: VmType::Svm,
            enable_wasm: false,
            enable_svm: true,
            ..VmConfig::default()
        });
        let storage_engine: Arc<dyn StorageEngine> = Arc::new(MemoryEngine::new());
        let state: Arc<dyn StateAccessor> =
            Arc::new(StorageBackedStateAccessor::new(storage_engine, namespace));

        let request = SvmExecutionRequest {
            state_account_pubkey: [7u8; 32],
            owner_pubkey: [8u8; 32],
            lamports: 55,
            executable: false,
            rent_epoch: 9,
            account_data: vec![0, 1, 2, 3],
            instruction_data: Vec::new(),
        };
        let error = engine
            .execute(
                &context(contract, caller, Some(Arc::clone(&state))),
                &mutate_first_byte_program(),
                &request.to_bytes().unwrap(),
            )
            .unwrap_err();
        assert!(matches!(error, ContractError::InvalidConfig(_)));
        assert!(SvmAccountRecord::load(state.as_ref(), SvmPubkey([7u8; 32]))
            .unwrap()
            .is_none());
    }

    #[test]
    fn svm_rejects_account_data_overwrite_even_for_an_existing_owned_program() {
        let namespace = address(203);
        let contract = address(3);
        let caller_address = address(4);
        let engine = SvmVmEngine::new(VmConfig {
            default_vm_type: VmType::Svm,
            enable_wasm: false,
            enable_svm: true,
            ..VmConfig::default()
        });
        let storage_engine: Arc<dyn StorageEngine> = Arc::new(MemoryEngine::new());
        let state: Arc<dyn StateAccessor> =
            Arc::new(StorageBackedStateAccessor::new(storage_engine, namespace));
        let caller = SvmVmEngine::caller_pubkey(&context(contract, caller_address, None)).unwrap();
        let program = SvmPubkey([7u8; 32]);
        let bytecode = mutate_first_byte_program();
        engine
            .install_program(state.as_ref(), program, caller, 0, 0, &bytecode)
            .unwrap();

        let request = SvmExecutionRequest {
            state_account_pubkey: program.0,
            owner_pubkey: caller.0,
            lamports: 0,
            executable: false,
            rent_epoch: 0,
            account_data: vec![1, 2, 3],
            instruction_data: vec![9, 9, 9],
        };
        let error = engine
            .execute(
                &context(contract, caller_address, Some(Arc::clone(&state))),
                &bytecode,
                &request.to_bytes().unwrap(),
            )
            .unwrap_err();
        assert!(matches!(error, ContractError::InvalidConfig(_)));
        assert!(state
            .get(&SvmVmEngine::account_data_key(program))
            .unwrap()
            .unwrap()
            .is_empty());
    }

    #[test]
    fn svm_token_program_initializes_and_transfers_persisted_balances() {
        let namespace = address(202);
        let contract = address(3);
        let caller_address = address(8);
        let caller = SvmVmEngine::caller_pubkey(&context(contract, caller_address, None)).unwrap();
        let recipient = SvmPubkey([9u8; 32]);
        let engine = SvmVmEngine::new(VmConfig {
            default_vm_type: VmType::Svm,
            enable_wasm: false,
            enable_evm: false,
            enable_svm: true,
            enable_move: false,
            ..VmConfig::default()
        });
        let storage_engine: Arc<dyn StorageEngine> = Arc::new(MemoryEngine::new());
        let state: Arc<dyn StateAccessor> =
            Arc::new(StorageBackedStateAccessor::new(storage_engine, namespace));
        let program = SvmPubkey([7u8; 32]);
        let token_program = SvmVmEngine::token_program_bytecode().unwrap();
        engine
            .install_program(state.as_ref(), program, caller, 0, 0, &token_program)
            .unwrap();
        let initialize = token_initialize_instruction(6, 1_000, caller);
        let initialize_request = SvmExecutionRequest {
            state_account_pubkey: program.0,
            owner_pubkey: caller.0,
            lamports: 0,
            executable: false,
            rent_epoch: 0,
            account_data: Vec::new(),
            instruction_data: initialize,
        };
        let initialize_result = engine
            .execute(
                &context(contract, caller_address, Some(Arc::clone(&state))),
                &token_program,
                &initialize_request.to_bytes().unwrap(),
            )
            .unwrap();
        assert_eq!(initialize_result.status, VmExecutionStatus::Success);
        let initialized = decode_token_state(
            &state
                .get(&SvmVmEngine::account_data_key(program))
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(initialized.total_supply, 1_000);
        assert_eq!(initialized.balances.get(&caller), Some(&1_000));

        let transfer = token_transfer_instruction(recipient, 275);
        let transfer_request = SvmExecutionRequest {
            state_account_pubkey: program.0,
            owner_pubkey: caller.0,
            lamports: 0,
            executable: false,
            rent_epoch: 0,
            account_data: Vec::new(),
            instruction_data: transfer,
        };
        let transfer_result = engine
            .execute(
                &context(contract, caller_address, Some(Arc::clone(&state))),
                &token_program,
                &transfer_request.to_bytes().unwrap(),
            )
            .unwrap();
        assert_eq!(transfer_result.status, VmExecutionStatus::Success);
        let transferred = decode_token_state(&transfer_result.output).unwrap();
        assert_eq!(transferred.total_supply, 1_000);
        assert_eq!(transferred.balances.get(&caller), Some(&725));
        assert_eq!(transferred.balances.get(&recipient), Some(&275));
    }

    #[test]
    fn svm_nft_program_enforces_ownership_approvals_metadata_and_atomic_transfers() {
        let namespace = address(204);
        let contract = address(3);
        let authority_address = address(8);
        let owner_address = address(9);
        let operator_address = address(10);
        let recipient_address = address(11);
        let authority =
            SvmVmEngine::caller_pubkey(&context(contract, authority_address, None)).unwrap();
        let owner = SvmVmEngine::caller_pubkey(&context(contract, owner_address, None)).unwrap();
        let operator =
            SvmVmEngine::caller_pubkey(&context(contract, operator_address, None)).unwrap();
        let recipient =
            SvmVmEngine::caller_pubkey(&context(contract, recipient_address, None)).unwrap();
        let engine = SvmVmEngine::new(VmConfig {
            default_vm_type: VmType::Svm,
            enable_wasm: false,
            enable_evm: false,
            enable_svm: true,
            enable_move: false,
            ..VmConfig::default()
        });
        let storage_engine: Arc<dyn StorageEngine> = Arc::new(MemoryEngine::new());
        let state: Arc<dyn StateAccessor> =
            Arc::new(StorageBackedStateAccessor::new(storage_engine, namespace));
        let program = SvmPubkey([7u8; 32]);
        let nft_program = SvmVmEngine::nft_program_bytecode().unwrap();
        engine
            .install_program(state.as_ref(), program, authority, 0, 0, &nft_program)
            .unwrap();

        let execute = |caller_address: Address, instruction: Vec<u8>| {
            let caller =
                SvmVmEngine::caller_pubkey(&context(contract, caller_address, None)).unwrap();
            let request = SvmExecutionRequest {
                state_account_pubkey: program.0,
                owner_pubkey: caller.0,
                lamports: 0,
                executable: false,
                rent_epoch: 0,
                account_data: Vec::new(),
                instruction_data: instruction,
            };
            engine.execute(
                &context(contract, caller_address, Some(Arc::clone(&state))),
                &nft_program,
                &request.to_bytes().unwrap(),
            )
        };

        execute(
            authority_address,
            nft_initialize_instruction("Mars Collection", "MNFT", "ipfs://mars/", authority)
                .unwrap(),
        )
        .unwrap();
        execute(
            authority_address,
            nft_mint_instruction(owner, 1, "token-1.json").unwrap(),
        )
        .unwrap();

        let state_bytes = state
            .get(&SvmVmEngine::account_data_key(program))
            .unwrap()
            .unwrap();
        let initialized = decode_nft_state(&state_bytes).unwrap();
        assert_eq!(initialized.collection_name, "Mars Collection");
        assert_eq!(initialized.tokens.get(&1).unwrap().owner, owner);

        let unauthorized = execute(
            operator_address,
            nft_transfer_instruction(1, recipient).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            unauthorized.status,
            VmExecutionStatus::Revert(ref message) if message.contains("not authorized")
        ));
        assert_eq!(
            decode_nft_state(&state_bytes)
                .unwrap()
                .tokens
                .get(&1)
                .unwrap()
                .owner,
            owner
        );

        execute(
            owner_address,
            nft_approve_instruction(1, Some(operator)).unwrap(),
        )
        .unwrap();
        execute(
            operator_address,
            nft_transfer_instruction(1, recipient).unwrap(),
        )
        .unwrap();
        let transferred = decode_nft_state(
            &state
                .get(&SvmVmEngine::account_data_key(program))
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(transferred.tokens.get(&1).unwrap().owner, recipient);
        assert_eq!(transferred.tokens.get(&1).unwrap().approved, None);

        let metadata = execute(recipient_address, nft_metadata_instruction(1).unwrap()).unwrap();
        assert_eq!(metadata.status, VmExecutionStatus::Success);
        let metadata: SvmNftMetadataView = bcs::from_bytes(&metadata.output).unwrap();
        assert_eq!(metadata.token_id, 1);
        assert_eq!(metadata.owner, recipient);
        assert_eq!(metadata.collection_name, "Mars Collection");
        assert_eq!(metadata.token_uri, "token-1.json");

        execute(
            recipient_address,
            nft_set_operator_instruction(operator, true).unwrap(),
        )
        .unwrap();
        execute(
            operator_address,
            nft_transfer_instruction(1, owner).unwrap(),
        )
        .unwrap();
        assert_eq!(
            decode_nft_state(
                &state
                    .get(&SvmVmEngine::account_data_key(program))
                    .unwrap()
                    .unwrap(),
            )
            .unwrap()
            .tokens
            .get(&1)
            .unwrap()
            .owner,
            owner
        );

        execute(
            authority_address,
            nft_update_collection_instruction("Mars Collection v2", "MNFT2", "https://mars/")
                .unwrap(),
        )
        .unwrap();
        let updated = execute(authority_address, nft_metadata_instruction(1).unwrap()).unwrap();
        let updated: SvmNftMetadataView = bcs::from_bytes(&updated.output).unwrap();
        assert_eq!(updated.collection_name, "Mars Collection v2");
        assert_eq!(updated.base_uri, "https://mars/");

        execute(owner_address, nft_burn_instruction(1).unwrap()).unwrap();
        let burned = decode_nft_state(
            &state
                .get(&SvmVmEngine::account_data_key(program))
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert!(!burned.tokens.contains_key(&1));
    }

    #[test]
    fn svm_legacy_single_supply_fixture_migrates_without_resetting_account_state() {
        let namespace = address(205);
        let contract = address(3);
        let authority_address = address(12);
        let recipient_address = address(13);
        let authority =
            SvmVmEngine::caller_pubkey(&context(contract, authority_address, None)).unwrap();
        let recipient =
            SvmVmEngine::caller_pubkey(&context(contract, recipient_address, None)).unwrap();
        let engine = SvmVmEngine::new(VmConfig {
            default_vm_type: VmType::Svm,
            enable_wasm: false,
            enable_evm: false,
            enable_svm: true,
            enable_move: false,
            ..VmConfig::default()
        });
        let storage_engine: Arc<dyn StorageEngine> = Arc::new(MemoryEngine::new());
        let state: Arc<dyn StateAccessor> =
            Arc::new(StorageBackedStateAccessor::new(storage_engine, namespace));
        let program = SvmPubkey([8u8; 32]);
        let token_program = SvmVmEngine::token_program_bytecode().unwrap();
        engine
            .install_program(state.as_ref(), program, authority, 0, 0, &token_program)
            .unwrap();

        let execute = |caller_address: Address, instruction: Vec<u8>| {
            let caller =
                SvmVmEngine::caller_pubkey(&context(contract, caller_address, None)).unwrap();
            let request = SvmExecutionRequest {
                state_account_pubkey: program.0,
                owner_pubkey: caller.0,
                lamports: 0,
                executable: false,
                rent_epoch: 0,
                account_data: Vec::new(),
                instruction_data: instruction,
            };
            engine.execute(
                &context(contract, caller_address, Some(Arc::clone(&state))),
                &token_program,
                &request.to_bytes().unwrap(),
            )
        };

        execute(
            authority_address,
            token_initialize_instruction(0, 1, authority),
        )
        .unwrap();
        assert!(decode_token_state(
            &state
                .get(&SvmVmEngine::account_data_key(program))
                .unwrap()
                .unwrap()
        )
        .is_ok());

        execute(
            authority_address,
            nft_migrate_single_supply_instruction(
                "Mars Legacy NFT",
                "MLNFT",
                "ipfs://legacy/",
                7,
                "7.json",
            )
            .unwrap(),
        )
        .unwrap();
        let migrated = decode_nft_state(
            &state
                .get(&SvmVmEngine::account_data_key(program))
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(migrated.tokens.get(&7).unwrap().owner, authority);
        assert_eq!(migrated.collection_name, "Mars Legacy NFT");

        execute(
            authority_address,
            nft_transfer_instruction(7, recipient).unwrap(),
        )
        .unwrap();
        let transferred = decode_nft_state(
            &state
                .get(&SvmVmEngine::account_data_key(program))
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(transferred.tokens.get(&7).unwrap().owner, recipient);
    }
}
