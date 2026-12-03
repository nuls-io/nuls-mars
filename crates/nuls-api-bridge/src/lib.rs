//! Transport-neutral, versioned API bridge shared by `nuls-node`, `nuls-api`,
//! `nuls-cli`, and `nuls-service-api`.
//!
//! This crate owns only method names, DTOs, validation, errors, and service
//! traits. It deliberately contains no private key, seed phrase, password,
//! storage handle, HTTP server, database, or explorer-indexing policy.

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const API_VERSION_V1: &str = "v1";
pub const DEFAULT_PAGE_LIMIT: u32 = 50;
pub const MAX_PAGE_LIMIT: u32 = 1_000;
pub const MAX_POC_PAGE_LIMIT: u32 = 200;
pub const MAX_CURSOR_BYTES: usize = 256;
pub const MAX_IDEMPOTENCY_KEY_BYTES: usize = 128;
pub const MAX_RAW_TRANSACTION_HEX_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_CONTRACT_INPUT_HEX_BYTES: usize = 1024 * 1024;
pub const MAX_CONTRACT_SIMULATION_GAS: u64 = 50_000_000;

pub mod method {
    pub const CHAIN_INFO: &str = "nuls_v1_chainInfo";
    pub const BLOCK_BY_HEIGHT: &str = "nuls_v1_blockByHeight";
    pub const BLOCK_BY_HASH: &str = "nuls_v1_blockByHash";
    pub const BLOCK_HEADER_BY_HEIGHT: &str = "nuls_v1_blockHeaderByHeight";
    pub const TRANSACTION_BY_HASH: &str = "nuls_v1_transactionByHash";
    pub const RECEIPT_BY_HASH: &str = "nuls_v1_receiptByHash";
    pub const ACCOUNT: &str = "nuls_v1_account";
    pub const BALANCE: &str = "nuls_v1_balance";
    pub const CONSENSUS_STATUS: &str = "nuls_v1_consensusStatus";
    pub const POC_AGENTS: &str = "nuls_v1_pocAgents";
    pub const POC_DELEGATIONS: &str = "nuls_v1_pocDelegations";
    pub const POC_ROUND: &str = "nuls_v1_pocRound";
    pub const POC_SUBMIT_FORK_EVIDENCE: &str = "nuls_v1_pocSubmitForkEvidence";
    pub const PRIVACY_SHIELDED_TOTAL: &str = "nuls_v1_privacyShieldedTotal";
    pub const CONTRACT_CODE: &str = "nuls_v1_contractCode";
    pub const SVM_ACCOUNT_DATA: &str = "nuls_v1_svmAccountData";
    pub const CONTRACT_STORAGE: &str = "nuls_v1_contractStorage";
    pub const CONTRACT_SIMULATE: &str = "nuls_v1_contractSimulate";
    pub const EXECUTION_LIGHT_STATUS: &str = "nuls_v1_executionLightStatus";
    pub const SUBMIT_TRANSACTION: &str = "nuls_v1_submitTransaction";
    pub const CONTRACT_CALL: &str = "nuls_v1_contractCall";
    pub const AI_MODELS: &str = "nuls_v1_aiGetModels";
    pub const AI_HEALTH: &str = "nuls_v1_aiGetHealth";
    pub const AI_ENERGY: &str = "nuls_v1_aiGetEnergy";
    pub const AI_SELECT_PROVIDER: &str = "nuls_v1_aiSelectProvider";
    pub const AI_RENTAL_ORDERS: &str = "nuls_v1_aiGetRentalOrders";
    pub const AI_RENTALS: &str = "nuls_v1_aiGetRentals";
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeErrorCode {
    InvalidParams,
    NotFound,
    HistoryPruned,
    Unavailable,
    Conflict,
    Unauthorized,
    RateLimited,
    Internal,
}

#[derive(Debug, Clone, PartialEq, Eq, Error, Serialize, Deserialize)]
#[error("{code:?}: {message}")]
pub struct NativeServiceError {
    pub code: NativeErrorCode,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested_height: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub available_from: Option<u64>,
    pub retryable: bool,
}

impl NativeServiceError {
    pub fn invalid_params(message: impl Into<String>) -> Self {
        Self {
            code: NativeErrorCode::InvalidParams,
            message: message.into(),
            requested_height: None,
            available_from: None,
            retryable: false,
        }
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self {
            code: NativeErrorCode::NotFound,
            message: message.into(),
            requested_height: None,
            available_from: None,
            retryable: false,
        }
    }

    pub fn history_pruned(requested_height: u64, available_from: u64) -> Self {
        Self {
            code: NativeErrorCode::HistoryPruned,
            message: format!(
                "history pruned: requested height {requested_height}, available from {available_from}"
            ),
            requested_height: Some(requested_height),
            available_from: Some(available_from),
            retryable: false,
        }
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self {
            code: NativeErrorCode::Internal,
            message: message.into(),
            requested_height: None,
            available_from: None,
            retryable: false,
        }
    }

    pub fn unavailable(message: impl Into<String>) -> Self {
        Self {
            code: NativeErrorCode::Unavailable,
            message: message.into(),
            requested_height: None,
            available_from: None,
            retryable: false,
        }
    }
}

pub type NativeResult<T> = Result<T, NativeServiceError>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageRequest {
    #[serde(default = "default_page_limit")]
    pub limit: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
}

const fn default_page_limit() -> u32 {
    DEFAULT_PAGE_LIMIT
}

impl Default for PageRequest {
    fn default() -> Self {
        Self {
            limit: DEFAULT_PAGE_LIMIT,
            cursor: None,
        }
    }
}

impl PageRequest {
    pub fn validate_poc(&self) -> NativeResult<()> {
        self.validate()?;
        if self.limit > MAX_POC_PAGE_LIMIT {
            return Err(NativeServiceError::invalid_params(format!(
                "PoC page limit must be between 1 and {MAX_POC_PAGE_LIMIT}"
            )));
        }
        if let Some(cursor) = &self.cursor {
            parse_poc_cursor(cursor)?;
        }
        Ok(())
    }

    pub fn validate(&self) -> NativeResult<()> {
        if self.limit == 0 || self.limit > MAX_PAGE_LIMIT {
            return Err(NativeServiceError::invalid_params(format!(
                "page limit must be between 1 and {MAX_PAGE_LIMIT}"
            )));
        }
        if self
            .cursor
            .as_ref()
            .is_some_and(|cursor| cursor.len() > MAX_CURSOR_BYTES)
        {
            return Err(NativeServiceError::invalid_params(format!(
                "cursor exceeds {MAX_CURSOR_BYTES} bytes"
            )));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainInfo {
    pub api_version: String,
    pub chain_id: u16,
    pub best_height: u64,
    pub best_hash: String,
    pub consensus_confirmed_height: u64,
    pub network_confirmed_height: u64,
    pub execution_light: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockQuery {
    pub include_transactions: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeaderView {
    pub hash: String,
    pub parent_hash: String,
    pub state_root: String,
    pub merkle_root: String,
    pub height: u64,
    pub time: u64,
    pub transaction_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockView {
    pub header: BlockHeaderView,
    pub body_available: bool,
    pub transaction_hashes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transactions: Option<Vec<TransactionView>>,
}

/// One native coin-data leg. Explorer consumers use this to associate a
/// canonical transaction with account activity without exposing raw
/// transaction bytes or signatures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionCoinView {
    pub address: String,
    pub amount: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionView {
    pub hash: String,
    pub transaction_type: u16,
    pub timestamp: u64,
    pub size_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_height: Option<u64>,
    /// Present only for CoinBase transactions. Amounts are decimal strings so
    /// browser clients never lose precision when rendering protocol values.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coinbase: Option<CoinbaseRewardView>,
    /// Native coin-data inputs and outputs. These are intentionally bounded
    /// projections rather than raw transaction payloads.
    #[serde(default)]
    pub inputs: Vec<TransactionCoinView>,
    #[serde(default)]
    pub outputs: Vec<TransactionCoinView>,
    /// Contract target or created address when the node can identify it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contract_address: Option<String>,
    /// VM selected by a contract transaction. This is a string at the
    /// transport boundary so the bridge does not depend on a concrete VM
    /// implementation crate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm_type: Option<String>,
    /// Contract call input used by VM-aware indexers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contract_input: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CoinbaseRewardView {
    pub height: u64,
    pub unlock_height: u64,
    pub total_amount: String,
    pub outputs: Vec<CoinbaseOutputView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoinbaseOutputView {
    pub address: String,
    pub amount: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptLogView {
    pub address: String,
    pub topics: Vec<String>,
    pub data_hex: String,
    pub log_index: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptView {
    pub transaction_hash: String,
    pub block_hash: String,
    pub block_height: u64,
    pub transaction_index: u32,
    pub success: bool,
    pub gas_used: u64,
    pub effective_gas_price: String,
    pub contract_address: Option<String>,
    pub log_count: u32,
    pub logs: Vec<ReceiptLogView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountView {
    pub address: String,
    pub available: String,
    pub frozen: String,
    /// Outstanding CoinBase rewards that are not yet spendable.
    #[serde(default)]
    pub locked_coinbase: String,
    pub total: String,
    pub nonce: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BalanceView {
    pub address: String,
    pub available: String,
    pub frozen: String,
    /// Outstanding CoinBase rewards that are not yet spendable.
    #[serde(default)]
    pub locked_coinbase: String,
    pub total: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsensusStatusView {
    pub consensus_type: String,
    pub confirmed_height: u64,
    pub confirmed_hash: String,
    pub participation_enabled: bool,
}

/// Public aggregate for the native shielded pool. The amount is public by
/// design; the note breakdown and account ownership remain private. The node
/// only publishes this after accepting formal spend/output ZK transactions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyShieldedTotalView {
    pub asset_chain_id: u16,
    pub asset_id: u16,
    pub amount: String,
    pub block_height: u64,
    pub block_hash: String,
    pub state_root: String,
    pub privacy_root: String,
    pub privacy_leaf_count: u64,
    pub proof_system: String,
    pub proof_version: String,
    pub proof_verified: bool,
    /// False means the chain has no accepted formal shielded transaction yet.
    /// The empty pool is still a valid canonical state and must not be
    /// reported as a missing resource by browser-facing services.
    #[serde(default)]
    pub initialized: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractCodeView {
    pub address: String,
    pub code_hex: String,
    /// Runtime VM that owns this code when the node can identify it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm_type: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SvmAccountDataView {
    pub address: String,
    pub data_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractStorageView {
    pub address: String,
    pub slot_hex: String,
    pub value_hex: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractSimulationRequest {
    pub contract_address: String,
    pub caller_address: Option<String>,
    pub input_hex: String,
    pub gas_limit: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_na: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gas_price_na: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_fee_per_gas_na: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_priority_fee_per_gas_na: Option<u64>,
}

impl ContractSimulationRequest {
    pub fn validate(&self) -> NativeResult<()> {
        if self
            .value_na
            .as_deref()
            .is_some_and(|value| value.parse::<u128>().is_err())
        {
            return Err(NativeServiceError::invalid_params(
                "value_na must be a decimal u128 amount",
            ));
        }
        if (self.gas_price_na.is_some()
            && (self.max_fee_per_gas_na.is_some() || self.max_priority_fee_per_gas_na.is_some()))
            || self.max_priority_fee_per_gas_na.is_some_and(|priority| {
                self.max_fee_per_gas_na
                    .is_none_or(|maximum| priority > maximum)
            })
        {
            return Err(NativeServiceError::invalid_params(
                "invalid simulation gas fee fields",
            ));
        }
        let input = self.input_hex.strip_prefix("0x").unwrap_or(&self.input_hex);
        if input.len() > MAX_CONTRACT_INPUT_HEX_BYTES * 2
            || !input.len().is_multiple_of(2)
            || !input.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(NativeServiceError::invalid_params(
                "contract input must be bounded even-length hex",
            ));
        }
        if self.gas_limit == 0 || self.gas_limit > MAX_CONTRACT_SIMULATION_GAS {
            return Err(NativeServiceError::invalid_params(
                "contract simulation gas limit is outside the supported range",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractSimulationView {
    pub status: String,
    pub gas_used: u64,
    pub output_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionLightStatusView {
    pub phase: String,
    pub anchor_height: Option<u64>,
    pub anchor_block_hash: Option<String>,
    pub last_verified_height: Option<u64>,
    pub prune_boundary: Option<u64>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitTransactionRequest {
    pub raw_transaction_hex: String,
    pub idempotency_key: String,
}

impl SubmitTransactionRequest {
    pub fn validate(&self) -> NativeResult<()> {
        if self.idempotency_key.is_empty() || self.idempotency_key.len() > MAX_IDEMPOTENCY_KEY_BYTES
        {
            return Err(NativeServiceError::invalid_params(format!(
                "idempotency key must be between 1 and {MAX_IDEMPOTENCY_KEY_BYTES} bytes"
            )));
        }
        if self.raw_transaction_hex.len() > MAX_RAW_TRANSACTION_HEX_BYTES
            || !self.raw_transaction_hex.len().is_multiple_of(2)
            || !self
                .raw_transaction_hex
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(NativeServiceError::invalid_params(
                "raw transaction must be bounded even-length hexadecimal",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitTransactionResponse {
    pub transaction_hash: String,
    pub accepted: bool,
    pub duplicate: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contract_address: Option<String>,
}

/// PoC pagination pins the observed height. The server separately checks that
/// this height is still current; clients must restart if it has advanced.
pub fn parse_poc_cursor(cursor: &str) -> NativeResult<(u64, &str)> {
    if cursor.len() > MAX_CURSOR_BYTES {
        return Err(NativeServiceError::invalid_params(
            "PoC cursor is oversized",
        ));
    }
    let (height, hash) = cursor
        .split_once(':')
        .ok_or_else(|| NativeServiceError::invalid_params("PoC cursor must be height:hash"))?;
    let parsed = height
        .parse::<u64>()
        .map_err(|_| NativeServiceError::invalid_params("invalid PoC cursor height"))?;
    if parsed.to_string() != height
        || hash.len() != 128
        || !hash
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(NativeServiceError::invalid_params(
            "PoC cursor must contain canonical height and lowercase 64-byte hash",
        ));
    }
    Ok((parsed, hash))
}

/// Public consensus registry projections. Amounts are decimal NA strings so
/// JSON consumers never round u128 balances through floating-point numbers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PocAgentView {
    pub agent_hash: String,
    pub owner: String,
    pub packing_address: String,
    pub reward_address: String,
    pub deposit: String,
    /// Exact basis points. PoC v1 permits whole percentages (multiples of 100).
    pub commission_bps: u16,
    pub total_delegation: String,
    pub status: String,
    pub credit_ppm: i64,
    pub yellow_count: u32,
    pub register_height: u64,
    pub stop_height: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PocDelegationView {
    pub delegation_hash: String,
    pub agent_hash: String,
    pub owner: String,
    pub amount: String,
    pub register_height: u64,
    pub unlock_height: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PocAgentPage {
    pub height: u64,
    pub items: Vec<PocAgentView>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PocDelegationPage {
    pub height: u64,
    pub items: Vec<PocDelegationView>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PocRoundMemberView {
    pub agent_hash: Option<String>,
    pub packing_address: String,
    pub reward_address: String,
    pub credit_ppm: i64,
    pub weight: String,
    pub packing_index: u16,
    pub pack_start_time: u64,
    pub pack_end_time: u64,
    pub genesis: bool,
    #[serde(default)]
    pub disabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PocForkEvidenceSubmission {
    pub evidence_hash: String,
    pub queued: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PocRoundView {
    pub height: u64,
    pub round_index: u64,
    pub start_time: u64,
    pub end_time: u64,
    pub degraded: bool,
    pub members: Vec<PocRoundMemberView>,
}

pub trait NativeNodeService: Send + Sync {
    fn chain_info(&self) -> NativeResult<ChainInfo>;
    fn block_by_height(&self, height: u64, query: BlockQuery) -> NativeResult<BlockView>;
    fn block_by_hash(&self, hash_hex: &str, query: BlockQuery) -> NativeResult<BlockView>;
    fn block_header_by_height(&self, height: u64) -> NativeResult<BlockHeaderView>;
    fn transaction_by_hash(&self, hash_hex: &str) -> NativeResult<TransactionView>;
    fn receipt_by_hash(&self, hash_hex: &str) -> NativeResult<ReceiptView>;
    fn account(&self, address_hex: &str) -> NativeResult<AccountView>;
    fn balance(&self, address_hex: &str) -> NativeResult<BalanceView>;
    fn consensus_status(&self) -> NativeResult<ConsensusStatusView>;
    fn poc_agents(&self, _request: PageRequest) -> NativeResult<PocAgentPage> {
        Err(NativeServiceError::unavailable(
            "PoC registry is unavailable on this service",
        ))
    }
    fn poc_delegations(
        &self,
        _agent_hash: Option<&str>,
        _request: PageRequest,
    ) -> NativeResult<PocDelegationPage> {
        Err(NativeServiceError::unavailable(
            "PoC delegations are unavailable on this service",
        ))
    }
    fn poc_round(&self) -> NativeResult<PocRoundView> {
        Err(NativeServiceError::unavailable(
            "PoC round is unavailable on this service",
        ))
    }
    fn submit_poc_fork_evidence(
        &self,
        _evidence_hex: &str,
    ) -> NativeResult<PocForkEvidenceSubmission> {
        Err(NativeServiceError::unavailable(
            "PoC fork evidence submission is unavailable on this service",
        ))
    }
    fn privacy_shielded_total(&self) -> NativeResult<PrivacyShieldedTotalView>;
    fn contract_code(&self, address_hex: &str) -> NativeResult<ContractCodeView>;
    fn svm_account_data(&self, address_hex: &str) -> NativeResult<SvmAccountDataView>;
    fn contract_storage(
        &self,
        address_hex: &str,
        slot_hex: &str,
    ) -> NativeResult<ContractStorageView>;
    fn contract_simulate(
        &self,
        request: ContractSimulationRequest,
    ) -> NativeResult<ContractSimulationView>;
    fn execution_light_status(&self) -> NativeResult<Option<ExecutionLightStatusView>>;
    fn submit_transaction(
        &self,
        request: SubmitTransactionRequest,
    ) -> NativeResult<SubmitTransactionResponse>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_limits_and_cursor_are_bounded() {
        assert!(PageRequest::default().validate().is_ok());
        assert!(PageRequest {
            limit: 0,
            cursor: None,
        }
        .validate()
        .is_err());
        assert!(PageRequest {
            limit: MAX_PAGE_LIMIT + 1,
            cursor: None,
        }
        .validate()
        .is_err());
        assert!(PageRequest {
            limit: 1,
            cursor: Some("x".repeat(MAX_CURSOR_BYTES + 1)),
        }
        .validate()
        .is_err());
    }

    #[test]
    fn poc_pages_are_bounded_and_native_amounts_remain_decimal_strings() {
        let cursor = format!("9:{}", "ab".repeat(64));
        assert_eq!(
            parse_poc_cursor(&cursor).unwrap(),
            (9, "ab".repeat(64).as_str())
        );
        assert!(parse_poc_cursor(&format!("09:{}", "ab".repeat(64))).is_err());
        assert!(parse_poc_cursor(&"ab".repeat(64)).is_err());
        assert!(PageRequest {
            limit: MAX_POC_PAGE_LIMIT,
            cursor: None
        }
        .validate_poc()
        .is_ok());
        assert!(PageRequest {
            limit: MAX_POC_PAGE_LIMIT + 1,
            cursor: None
        }
        .validate_poc()
        .is_err());
        let agent = PocAgentView {
            agent_hash: "00".repeat(64),
            owner: "owner".into(),
            packing_address: "packer".into(),
            reward_address: "reward".into(),
            deposit: u128::MAX.to_string(),
            commission_bps: 1100,
            total_delegation: u128::MAX.to_string(),
            status: "active".into(),
            credit_ppm: -250_001,
            yellow_count: 1,
            register_height: 1,
            stop_height: None,
        };
        let json = serde_json::to_value(&agent).unwrap();
        assert_eq!(
            json["deposit"].as_str(),
            Some(u128::MAX.to_string().as_str())
        );
        assert_eq!(serde_json::from_value::<PocAgentView>(json).unwrap(), agent);
    }

    #[test]
    fn contract_simulation_requires_bounded_hex_and_gas() {
        assert!(ContractSimulationRequest {
            contract_address: "00".repeat(32),
            caller_address: None,
            input_hex: "00ff".to_owned(),
            gas_limit: 1_000_000,

            ..ContractSimulationRequest::default()
        }
        .validate()
        .is_ok());
        assert!(ContractSimulationRequest {
            contract_address: "00".repeat(32),
            caller_address: None,
            input_hex: "0".to_owned(),
            gas_limit: 1_000_000,

            ..ContractSimulationRequest::default()
        }
        .validate()
        .is_err());
        assert!(ContractSimulationRequest {
            contract_address: "00".repeat(32),
            caller_address: None,
            input_hex: String::new(),
            gas_limit: MAX_CONTRACT_SIMULATION_GAS + 1,

            ..ContractSimulationRequest::default()
        }
        .validate()
        .is_err());
    }

    #[test]
    fn transaction_submission_requires_bounded_hex_and_idempotency() {
        assert!(SubmitTransactionRequest {
            raw_transaction_hex: "00ff".to_owned(),
            idempotency_key: "request-1".to_owned(),
        }
        .validate()
        .is_ok());
        assert!(SubmitTransactionRequest {
            raw_transaction_hex: "xyz".to_owned(),
            idempotency_key: "".to_owned(),
        }
        .validate()
        .is_err());
    }

    #[test]
    fn contract_crate_has_no_node_storage_dependency() {
        let manifest = include_str!("../Cargo.toml");
        assert!(!manifest.contains("nuls-storage"));
        assert!(!manifest.contains("nuls-node"));
    }

    #[test]
    fn history_pruned_error_is_typed_and_non_retryable() {
        let error = NativeServiceError::history_pruned(10, 20);
        assert_eq!(error.code, NativeErrorCode::HistoryPruned);
        assert_eq!(error.requested_height, Some(10));
        assert_eq!(error.available_from, Some(20));
        assert!(!error.retryable);
    }
}
