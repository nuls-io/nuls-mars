//! Optional native JSON-RPC adapter for a NULS Mars node.
//!
//! `nuls-api` remains the default complete chain API and raw source for
//! `nuls-service-api`. This adapter is a deliberately bounded extension for a
//! colocated node or a transport-specific deployment; it does not replace
//! `nuls-api`. Remote RPC support must add TLS verification rather than
//! silently sending an authorization token over plaintext.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use nuls_api_bridge::{
    method, AccountView, BlockView, ChainInfo, ConsensusStatusView, ContractCodeView,
    ContractSimulationRequest, ContractSimulationView, ContractStorageView, NativeErrorCode,
    NativeResult, NativeServiceError, PrivacyShieldedTotalView, ReceiptView, SvmAccountDataView,
    TransactionView,
};
use nuls_core::{Address, AddressType, CryptoSuite, ADDRESS_LENGTH};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};

use crate::ingestion::RawChainSource;

const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const NATIVE_RPC_PATH: &str = "/v1/native/jsonrpc";
const EVM_RPC_PATH: &str = "/v1/evm/jsonrpc";
pub(crate) const MAX_CREATION_INPUT_BYTES: usize = 256 * 1024;

#[derive(Clone)]
pub struct NulsMarsRpcAdapter {
    endpoint: LoopbackRpcEndpoint,
    auth_token: Option<String>,
    timeout: Duration,
}

#[derive(Clone)]
struct LoopbackRpcEndpoint {
    host_header: String,
    socket: SocketAddr,
}

impl NulsMarsRpcAdapter {
    pub fn new(native_rpc_url: &str, auth_token: Option<String>) -> NativeResult<Self> {
        let endpoint = LoopbackRpcEndpoint::parse(native_rpc_url)?;
        if auth_token
            .as_deref()
            .is_some_and(|token| token.is_empty() || token.contains(['\r', '\n']))
        {
            return Err(NativeServiceError::invalid_params(
                "native RPC auth token is invalid",
            ));
        }
        Ok(Self {
            endpoint,
            auth_token,
            timeout: Duration::from_secs(5),
        })
    }

    pub fn with_timeout(mut self, timeout: Duration) -> NativeResult<Self> {
        if timeout.is_zero() || timeout > Duration::from_secs(30) {
            return Err(NativeServiceError::invalid_params(
                "native RPC timeout must be between 1ms and 30s",
            ));
        }
        self.timeout = timeout;
        Ok(self)
    }

    fn call<T: DeserializeOwned>(&self, method: &str, params: Value) -> NativeResult<T> {
        self.call_path(NATIVE_RPC_PATH, method, params)
    }

    fn call_path<T: DeserializeOwned>(
        &self,
        path: &str,
        method: &str,
        params: Value,
    ) -> NativeResult<T> {
        let body = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        }))
        .map_err(|_| unavailable("native RPC request could not be serialized"))?;
        let response = self.request("POST", path, Some(&body))?;
        if response.status != 200 {
            return Err(http_error(response.status));
        }
        let response: Value = serde_json::from_slice(&response.body)
            .map_err(|_| unavailable("native RPC returned an invalid response"))?;
        if response.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
            || response.get("id").and_then(Value::as_u64) != Some(1)
        {
            return Err(unavailable("native RPC response version is invalid"));
        }
        if let Some(error) = response.get("error") {
            return Err(json_rpc_error(error));
        }
        let result = response
            .get("result")
            .cloned()
            .ok_or_else(|| unavailable("native RPC response result is missing"))?;
        serde_json::from_value(result)
            .map_err(|_| unavailable("native RPC result does not match the v1 contract"))
    }

    pub(crate) fn get_json<T: DeserializeOwned>(&self, path: &str) -> NativeResult<T> {
        if !is_safe_rest_path(path) {
            return Err(NativeServiceError::invalid_params(
                "nuls-api REST path is invalid",
            ));
        }
        let response = self.request("GET", path, None)?;
        if response.status != 200 {
            return Err(http_error(response.status));
        }
        serde_json::from_slice(&response.body)
            .map_err(|_| unavailable("nuls-api REST response does not match the v1 contract"))
    }

    /// The retained node's native projection omits creation bytecode, but its
    /// read-only transaction RPC projects the original native payload for all
    /// four VMs. This is historical input, never a latest-code fallback.
    pub(crate) fn creation_input(
        &self,
        block: &BlockView,
        position: usize,
    ) -> NativeResult<String> {
        let transaction = creation_member(block, position)?;
        let hash = normalized_hash(&transaction.hash)?;
        let result: Value =
            self.call_path(EVM_RPC_PATH, "eth_getTransactionByHash", json!([hash]))?;
        validate_creation_projection(block, position, &result)
    }

    pub(crate) fn consensus_status(&self) -> NativeResult<ConsensusStatusView> {
        self.call(method::CONSENSUS_STATUS, json!([]))
    }

    pub(crate) fn privacy_shielded_total(&self) -> NativeResult<PrivacyShieldedTotalView> {
        self.call(method::PRIVACY_SHIELDED_TOTAL, json!([]))
    }

    pub(crate) fn svm_account_data(&self, address: &str) -> NativeResult<SvmAccountDataView> {
        self.call(
            method::SVM_ACCOUNT_DATA,
            json!([normalized_nuls_address(address)?]),
        )
    }

    pub(crate) fn contract_simulate(
        &self,
        request: ContractSimulationRequest,
    ) -> NativeResult<ContractSimulationView> {
        request.validate()?;
        self.call(method::CONTRACT_SIMULATE, json!([request]))
    }

    pub(crate) fn evm_call(&self, to: &str, data: &str) -> NativeResult<String> {
        self.call_path(
            EVM_RPC_PATH,
            "eth_call",
            json!([
                {
                    "to": normalize_evm_address(to)?,
                    "data": normalize_evm_data(data)?
                },
                "latest"
            ]),
        )
    }

    fn request(
        &self,
        http_method: &str,
        path: &str,
        body: Option<&[u8]>,
    ) -> NativeResult<HttpResponse> {
        let mut stream = TcpStream::connect_timeout(&self.endpoint.socket, self.timeout)
            .map_err(|_| unavailable("native RPC connection failed"))?;
        stream
            .set_read_timeout(Some(self.timeout))
            .and_then(|_| stream.set_write_timeout(Some(self.timeout)))
            .map_err(|_| unavailable("native RPC timeout configuration failed"))?;
        let authorization = self
            .auth_token
            .as_ref()
            .map(|token| format!("Authorization: Bearer {token}\r\n"))
            .unwrap_or_default();
        let content_headers = body.map_or_else(String::new, |body| {
            format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                body.len()
            )
        });
        let mut request = format!(
            "{http_method} {path} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\n{content_headers}{authorization}Connection: close\r\n\r\n",
            self.endpoint.host_header,
        )
        .into_bytes();
        if let Some(body) = body {
            request.extend_from_slice(body);
        }
        stream
            .write_all(&request)
            .map_err(|_| unavailable("native RPC request failed"))?;
        read_response(&mut stream)
    }
}

impl RawChainSource for NulsMarsRpcAdapter {
    fn chain_info(&self) -> NativeResult<ChainInfo> {
        self.call(method::CHAIN_INFO, json!([]))
    }

    fn block_by_height(&self, height: u64, include_transactions: bool) -> NativeResult<BlockView> {
        self.call(
            method::BLOCK_BY_HEIGHT,
            json!([height, include_transactions]),
        )
    }

    fn receipt_by_hash(&self, hash: &str) -> NativeResult<ReceiptView> {
        self.call(method::RECEIPT_BY_HASH, json!([normalized_hash(hash)?]))
    }

    fn account(&self, address: &str) -> NativeResult<AccountView> {
        self.call(method::ACCOUNT, json!([normalized_nuls_address(address)?]))
    }

    fn contract_code(&self, address: &str) -> NativeResult<ContractCodeView> {
        self.call(
            method::CONTRACT_CODE,
            json!([normalized_contract_address(address)?]),
        )
    }

    fn contract_storage(&self, address: &str, slot: &str) -> NativeResult<ContractStorageView> {
        self.call(
            method::CONTRACT_STORAGE,
            json!([
                normalized_contract_address(address)?,
                normalized_storage_slot(slot)?
            ]),
        )
    }

    fn evm_call(&self, to: &str, data: &str) -> NativeResult<String> {
        self.evm_call(to, data)
    }

    fn contract_simulate(
        &self,
        request: ContractSimulationRequest,
    ) -> NativeResult<ContractSimulationView> {
        self.contract_simulate(request)
    }
}

impl LoopbackRpcEndpoint {
    fn parse(value: &str) -> NativeResult<Self> {
        let authority = value.strip_prefix("http://").ok_or_else(|| {
            NativeServiceError::invalid_params("native RPC must use a loopback http URL")
        })?;
        if authority.is_empty()
            || authority.contains(['/', '?', '#', '@'])
            || authority.contains(['\r', '\n'])
        {
            return Err(NativeServiceError::invalid_params(
                "native RPC URL is invalid",
            ));
        }
        let socket = authority
            .to_socket_addrs()
            .map_err(|_| NativeServiceError::invalid_params("native RPC URL cannot be resolved"))?
            .find(|candidate| candidate.ip().is_loopback())
            .ok_or_else(|| {
                NativeServiceError::invalid_params("native RPC URL must resolve to loopback")
            })?;
        Ok(Self {
            host_header: authority.to_owned(),
            socket,
        })
    }
}

pub(crate) fn normalized_hash(value: &str) -> NativeResult<String> {
    // Mars v3 uses the canonical SHA3-512 commitment for blocks and
    // transactions: 64 bytes, represented as 128 hexadecimal characters.
    normalize_hex(value, 64, "transaction hash")
}

pub(crate) fn normalized_contract_address(value: &str) -> NativeResult<String> {
    normalized_nuls_address_of_type(value, AddressType::Contract, "contract address")
}

/// Validates a canonical 72-byte NULS Mars V3 address and returns its
/// lowercase hexadecimal wire representation. Human-facing `NULS`/`tNULS`
/// Base58 addresses and hexadecimal input are both accepted at this boundary.
pub(crate) fn normalized_nuls_address(value: &str) -> NativeResult<String> {
    normalized_nuls_address_with_type(value, None, "address")
}

pub(crate) fn nuls_address_metadata(value: &str) -> Option<(u16, AddressType)> {
    parse_nuls_address(value)
        .ok()
        .map(|address| (address.chain_id().get(), address.address_type()))
}

pub(crate) fn normalized_storage_slot(value: &str) -> NativeResult<String> {
    normalize_hex(value, 32, "contract storage slot")
}

fn normalize_hex(value: &str, bytes: usize, label: &str) -> NativeResult<String> {
    let raw = value.strip_prefix("0x").unwrap_or(value);
    if raw.len() != bytes * 2 || !raw.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(NativeServiceError::invalid_params(format!(
            "{label} is invalid"
        )));
    }
    Ok(format!("0x{}", raw.to_ascii_lowercase()))
}

fn normalize_evm_address(value: &str) -> NativeResult<String> {
    let raw = value.strip_prefix("0x").unwrap_or(value);
    if raw.len() != 40 || !raw.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(NativeServiceError::invalid_params(
            "EVM contract address is invalid",
        ));
    }
    Ok(format!("0x{}", raw.to_ascii_lowercase()))
}

fn normalize_evm_data(value: &str) -> NativeResult<String> {
    let raw = value.strip_prefix("0x").unwrap_or(value);
    if raw.is_empty()
        || !raw.len().is_multiple_of(2)
        || !raw.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(NativeServiceError::invalid_params(
            "EVM call data is invalid",
        ));
    }
    Ok(format!("0x{}", raw.to_ascii_lowercase()))
}

fn normalized_nuls_address_of_type(
    value: &str,
    expected_type: AddressType,
    label: &str,
) -> NativeResult<String> {
    normalized_nuls_address_with_type(value, Some(expected_type), label)
}

fn normalized_nuls_address_with_type(
    value: &str,
    expected_type: Option<AddressType>,
    label: &str,
) -> NativeResult<String> {
    let mut address = parse_nuls_address(value).map_err(|_| {
        NativeServiceError::invalid_params(format!(
            "{label} must be a checksummed 72-byte NULS V3 address"
        ))
    })?;
    if let Some(expected_type) = expected_type {
        if address.address_type() != expected_type {
            return Err(NativeServiceError::invalid_params(format!(
                "{label} must use NULS V3 {:?} type",
                expected_type
            )));
        }
    }
    // All VM contract identifiers share the chain's ML-DSA-87 address
    // namespace. Accept legacy metadata for historical reads, but normalize
    // the wire value so new callers never propagate an Ed25519 VM address.
    if expected_type == Some(AddressType::Contract) {
        address = address.with_crypto_suite(CryptoSuite::PqHigh);
    }
    Ok(address
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

fn parse_nuls_address(value: &str) -> NativeResult<Address> {
    let trimmed = value.trim();
    if trimmed.starts_with(Address::MAINNET_PREFIX) || trimmed.starts_with(Address::TESTNET_PREFIX)
    {
        return Address::from_string_address(trimmed).map_err(|_| {
            NativeServiceError::invalid_params(
                "address checksum, prefix, or NULS V3 metadata is invalid",
            )
        });
    }
    let raw = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if raw.len() != ADDRESS_LENGTH * 2 || !raw.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(NativeServiceError::invalid_params(
            "address must be a 72-byte NULS V3 hexadecimal or NULS/tNULS Base58 value",
        ));
    }
    let mut bytes = [0_u8; ADDRESS_LENGTH];
    for (index, pair) in raw.as_bytes().chunks_exact(2).enumerate() {
        bytes[index] = hex_nibble(pair[0]).ok_or_else(|| {
            NativeServiceError::invalid_params("address contains invalid hexadecimal data")
        })? << 4
            | hex_nibble(pair[1]).ok_or_else(|| {
                NativeServiceError::invalid_params("address contains invalid hexadecimal data")
            })?;
    }
    Address::try_from_slice(&bytes).map_err(|_| {
        NativeServiceError::invalid_params("address checksum or NULS V3 metadata is invalid")
    })
}

fn hex_nibble(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

fn is_safe_rest_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= 2048
        && path.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'/' | b'?' | b'=' | b'&' | b'-' | b'_' | b'.')
        })
}

struct HttpResponse {
    status: u16,
    body: Vec<u8>,
}

fn creation_member(block: &BlockView, position: usize) -> NativeResult<&TransactionView> {
    let transactions = block
        .transactions
        .as_ref()
        .ok_or_else(|| unavailable("creation input requires a complete canonical block body"))?;
    let transaction = transactions
        .get(position)
        .ok_or_else(|| unavailable("creation input position is outside its block"))?;
    if !block.body_available
        || transactions.len() > 8192
        || transactions.len() != block.header.transaction_count as usize
        || block.transaction_hashes.len() != transactions.len()
        || transaction.transaction_type != 15
        || !matches!(
            transaction.vm_type.as_deref(),
            Some("evm" | "move" | "svm" | "wasm")
        )
        || transaction.block_height != Some(block.header.height)
        || transaction
            .block_hash
            .as_deref()
            .map(normalized_hash)
            .transpose()?
            != Some(normalized_hash(&block.header.hash)?)
        || normalized_hash(&transaction.hash)?
            != normalized_hash(&block.transaction_hashes[position])?
    {
        return Err(unavailable(
            "creation input canonical membership is inconsistent",
        ));
    }
    // Reject duplicate or out-of-order native commitments before trusting the
    // separate projection. A 32-byte Ethereum alias cannot satisfy this check.
    let mut seen = std::collections::BTreeSet::new();
    for (member, hash) in transactions.iter().zip(&block.transaction_hashes) {
        let hash = normalized_hash(hash)?;
        if normalized_hash(&member.hash)? != hash || !seen.insert(hash) {
            return Err(unavailable(
                "creation input block commitments are inconsistent",
            ));
        }
    }
    Ok(transaction)
}

fn rpc_quantity(value: Option<&Value>) -> NativeResult<u64> {
    let raw = value
        .and_then(Value::as_str)
        .and_then(|v| v.strip_prefix("0x"))
        .filter(|v| !v.is_empty() && v.len() <= 16 && v.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| unavailable("creation projection quantity is invalid"))?;
    u64::from_str_radix(raw, 16)
        .map_err(|_| unavailable("creation projection quantity exceeds bound"))
}

fn validate_creation_projection(
    block: &BlockView,
    position: usize,
    result: &Value,
) -> NativeResult<String> {
    let transaction = creation_member(block, position)?;
    let text = |key: &str| {
        result
            .get(key)
            .and_then(Value::as_str)
            .ok_or_else(|| unavailable("creation projection binding is missing"))
    };
    let target = parse_nuls_address(text("nulsContractAddress")?)?;
    let expected = parse_nuls_address(
        transaction
            .contract_address
            .as_deref()
            .ok_or_else(|| unavailable("native creation target is missing"))?,
    )?;
    if normalized_hash(text("hash")?)? != normalized_hash(&transaction.hash)?
        || normalized_hash(text("blockHash")?)? != normalized_hash(&block.header.hash)?
        || rpc_quantity(result.get("blockNumber"))? != block.header.height
        || rpc_quantity(result.get("transactionIndex"))? != position as u64
        || target != expected
        || target.address_type() != AddressType::Contract
        || result.get("to") != Some(&Value::Null)
        || result.get("nulsTo") != Some(&Value::Null)
    {
        return Err(unavailable(
            "historical creation projection differs from its native block",
        ));
    }
    let input = text("input")?
        .strip_prefix("0x")
        .ok_or_else(|| unavailable("creation bytecode is not hexadecimal"))?;
    if input.is_empty()
        || input.len() > 2 * MAX_CREATION_INPUT_BYTES
        || !input.len().is_multiple_of(2)
        || !input.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(unavailable(
            "creation bytecode is empty, malformed or exceeds bound",
        ));
    }
    Ok(input.to_ascii_lowercase())
}

fn read_response(stream: &mut TcpStream) -> NativeResult<HttpResponse> {
    let mut bytes = Vec::with_capacity(4096);
    stream
        .take(u64::try_from(MAX_RESPONSE_BYTES + 1).expect("constant fits u64"))
        .read_to_end(&mut bytes)
        .map_err(|_| unavailable("native RPC response read failed"))?;
    if bytes.len() > MAX_RESPONSE_BYTES {
        return Err(unavailable("native RPC response exceeds the service limit"));
    }
    let header_end = bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|index| index + 4)
        .ok_or_else(|| unavailable("native RPC response is malformed"))?;
    let header = std::str::from_utf8(&bytes[..header_end])
        .map_err(|_| unavailable("native RPC response headers are invalid"))?;
    let status = header
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|status| status.parse::<u16>().ok())
        .ok_or_else(|| unavailable("native RPC response status is invalid"))?;
    Ok(HttpResponse {
        status,
        body: bytes[header_end..].to_vec(),
    })
}

fn http_error(status: u16) -> NativeServiceError {
    match status {
        400 => NativeServiceError::invalid_params("native RPC rejected the request"),
        404 => NativeServiceError::not_found("native RPC resource was not found"),
        410 => NativeServiceError {
            code: NativeErrorCode::HistoryPruned,
            message: "native RPC history is pruned".to_owned(),
            requested_height: None,
            available_from: None,
            retryable: false,
        },
        401 | 403 => NativeServiceError {
            code: NativeErrorCode::Unauthorized,
            message: "native RPC authentication was rejected".to_owned(),
            requested_height: None,
            available_from: None,
            retryable: false,
        },
        429 => NativeServiceError {
            code: NativeErrorCode::RateLimited,
            message: "native RPC rate limit reached".to_owned(),
            requested_height: None,
            available_from: None,
            retryable: true,
        },
        _ => unavailable("native RPC is unavailable"),
    }
}

fn json_rpc_error(error: &Value) -> NativeServiceError {
    match error.get("code").and_then(Value::as_i64) {
        Some(-32602) => NativeServiceError::invalid_params("native RPC rejected the request"),
        Some(-32001) => NativeServiceError {
            code: NativeErrorCode::HistoryPruned,
            message: "native RPC history is pruned".to_owned(),
            requested_height: None,
            available_from: None,
            retryable: false,
        },
        Some(-32003) => NativeServiceError {
            code: NativeErrorCode::Unauthorized,
            message: "native RPC authentication was rejected".to_owned(),
            requested_height: None,
            available_from: None,
            retryable: false,
        },
        Some(-32004) => NativeServiceError::not_found("native RPC resource was not found"),
        Some(-32009) => NativeServiceError {
            code: NativeErrorCode::Conflict,
            message: "native RPC source conflict".to_owned(),
            requested_height: None,
            available_from: None,
            retryable: false,
        },
        Some(-32029) => NativeServiceError {
            code: NativeErrorCode::RateLimited,
            message: "native RPC rate limit reached".to_owned(),
            requested_height: None,
            available_from: None,
            retryable: true,
        },
        _ => unavailable("native RPC request failed"),
    }
}

fn unavailable(message: &str) -> NativeServiceError {
    NativeServiceError {
        code: NativeErrorCode::Unavailable,
        message: message.to_owned(),
        requested_height: None,
        available_from: None,
        retryable: true,
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::thread;

    use super::*;

    fn creation_fixture() -> (BlockView, Value) {
        let target = Address::from_public_key(
            nuls_core::ChainId::new(2).unwrap(),
            AddressType::Contract,
            CryptoSuite::PqHigh,
            b"historical-bytecode",
        );
        let address = target
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let block = BlockView {
            header: nuls_api_bridge::BlockHeaderView {
                hash: "aa".repeat(64),
                parent_hash: "00".repeat(64),
                state_root: "bb".repeat(64),
                merkle_root: "cc".repeat(64),
                height: 11,
                time: 1,
                transaction_count: 1,
            },
            body_available: true,
            transaction_hashes: vec!["dd".repeat(64)],
            transactions: Some(vec![TransactionView {
                hash: "dd".repeat(64),
                transaction_type: 15,
                timestamp: 1,
                size_bytes: 100,
                block_hash: Some("aa".repeat(64)),
                block_height: Some(11),
                coinbase: None,
                inputs: vec![],
                outputs: vec![],
                contract_address: Some(address.clone()),
                vm_type: Some("move".into()),
                contract_input: None,
            }]),
        };
        let result = json!({"hash":format!("0x{}","dd".repeat(64)),"blockHash":format!("0x{}","aa".repeat(64)),
            "blockNumber":"0xb","transactionIndex":"0x0","to":null,"nulsTo":null,
            "nulsContractAddress":format!("0x{address}"),"input":"0xAa00"});
        (block, result)
    }

    #[test]
    fn historical_creation_projection_retains_original_input_for_each_native_vm() {
        let (mut block, result) = creation_fixture();
        for vm in ["evm", "move", "svm", "wasm"] {
            block.transactions.as_mut().unwrap()[0].vm_type = Some(vm.into());
            assert_eq!(
                validate_creation_projection(&block, 0, &result).unwrap(),
                "aa00"
            );
        }
    }

    #[test]
    fn historical_creation_projection_rejects_aliases_mismatched_commitments_and_call_targets() {
        let (block, result) = creation_fixture();
        let another = Address::from_public_key(
            nuls_core::ChainId::new(2).unwrap(),
            AddressType::Contract,
            CryptoSuite::PqHigh,
            b"another-deployment",
        )
        .to_string_address();
        for (field, value) in [
            ("hash", json!(format!("0x{}", "dd".repeat(32)))),
            ("hash", json!(format!("0x{}", "ee".repeat(64)))),
            ("blockHash", json!(format!("0x{}", "ee".repeat(64)))),
            ("blockNumber", json!("0xc")),
            ("transactionIndex", json!("0x1")),
            ("blockNumber", json!("0x10000000000000000")),
            ("nulsContractAddress", json!(another)),
            ("to", json!("0x1234")),
            ("nulsTo", json!("0x1234")),
            ("input", json!("0x")),
            ("input", json!("abcd")),
            ("input", json!("0x0")),
            ("input", json!("0xgg")),
            (
                "input",
                json!(format!("0x{}", "aa".repeat(MAX_CREATION_INPUT_BYTES + 1))),
            ),
        ] {
            let mut wrong = result.clone();
            wrong[field] = value;
            assert!(
                validate_creation_projection(&block, 0, &wrong).is_err(),
                "accepted {field}"
            );
        }
        for field in [
            "hash",
            "blockHash",
            "blockNumber",
            "transactionIndex",
            "nulsContractAddress",
            "to",
            "nulsTo",
            "input",
        ] {
            let mut missing = result.clone();
            missing.as_object_mut().unwrap().remove(field);
            assert!(
                validate_creation_projection(&block, 0, &missing).is_err(),
                "accepted missing {field}"
            );
        }
        assert!(validate_creation_projection(&block, 0, &Value::Null).is_err());
    }

    #[test]
    fn historical_creation_projection_rejects_incomplete_wrong_vm_or_noncanonical_native_body() {
        let (block, result) = creation_fixture();
        for index in 0..8 {
            let mut wrong = block.clone();
            match index {
                0 => wrong.body_available = false,
                1 => wrong.header.transaction_count = 2,
                2 => wrong.transaction_hashes[0] = "ee".repeat(64),
                3 => wrong.transactions.as_mut().unwrap()[0].transaction_type = 16,
                4 => wrong.transactions.as_mut().unwrap()[0].vm_type = Some("other".into()),
                5 => wrong.transactions.as_mut().unwrap()[0].block_height = Some(12),
                6 => wrong.transactions.as_mut().unwrap()[0].block_hash = Some("ee".repeat(64)),
                _ => wrong.transactions.as_mut().unwrap()[0].block_hash = None,
            }
            assert!(
                validate_creation_projection(&wrong, 0, &result).is_err(),
                "accepted case {index}"
            );
        }
        assert!(validate_creation_projection(&block, 1, &result).is_err());
        let mut duplicate = block;
        duplicate.header.transaction_count = 2;
        duplicate
            .transaction_hashes
            .push(duplicate.transaction_hashes[0].clone());
        let transaction = duplicate.transactions.as_ref().unwrap()[0].clone();
        duplicate.transactions.as_mut().unwrap().push(transaction);
        assert!(validate_creation_projection(&duplicate, 0, &result).is_err());
    }

    #[test]
    fn adapter_calls_the_versioned_native_rpc_contract_without_leaking_upstream_details() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0_u8; 4096];
            let len = stream.read(&mut request).unwrap();
            let request = std::str::from_utf8(&request[..len]).unwrap();
            assert!(request.starts_with("POST /v1/native/jsonrpc HTTP/1.1"));
            assert!(request.contains("Authorization: Bearer internal-token"));
            assert!(request.contains(r#""method":"nuls_v1_chainInfo""#));
            let body = json!({
                "jsonrpc": "2.0", "id": 1,
                "result": {
                    "api_version": "v1", "chain_id": 2, "best_height": 9, "best_hash": "aa",
                    "consensus_confirmed_height": 8, "network_confirmed_height": 8,
                    "execution_light": false
                }
            })
            .to_string();
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).unwrap();
        });
        let source = NulsMarsRpcAdapter::new(
            &format!("http://{address}"),
            Some("internal-token".to_owned()),
        )
        .unwrap();

        let info = source.chain_info().unwrap();
        assert_eq!(info.best_height, 9);
        assert_eq!(info.chain_id, 2);
        server.join().unwrap();
    }

    #[test]
    fn adapter_rejects_non_loopback_endpoints_and_bad_identifiers_before_network_io() {
        assert!(NulsMarsRpcAdapter::new("https://rpc.example.test", None).is_err());
        assert!(NulsMarsRpcAdapter::new("http://192.0.2.2:18003", None).is_err());
        let source = NulsMarsRpcAdapter::new("http://127.0.0.1:1", None).unwrap();
        assert!(source.receipt_by_hash("0x123").is_err());
        assert!(source.contract_storage("0x123", "0x123").is_err());
        assert!(normalized_hash(&"aa".repeat(64)).is_ok());
    }

    #[test]
    fn normalized_address_accepts_nuls_base58_and_returns_wire_hex() {
        let address = Address::from_public_key(
            nuls_core::ChainId::new(2).unwrap(),
            AddressType::External,
            nuls_core::CryptoSuite::PqHigh,
            b"service-api-address",
        );
        let human = address.to_string_address();
        let normalized = normalized_nuls_address(&human).unwrap();
        let expected = address
            .as_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        assert_eq!(normalized, expected);
        assert_eq!(
            nuls_address_metadata(&human),
            Some((2, AddressType::External))
        );
    }

    #[test]
    fn normalized_contract_address_rewrites_legacy_suite_to_pq_high() {
        let legacy = Address::from_public_key(
            nuls_core::ChainId::new(2).unwrap(),
            AddressType::Contract,
            nuls_core::CryptoSuite::Ed25519,
            b"legacy-contract",
        );
        let normalized = normalized_contract_address(
            &legacy
                .as_bytes()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>(),
        )
        .unwrap();
        let normalized_bytes = (0..normalized.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&normalized[index..index + 2], 16).unwrap())
            .collect::<Vec<_>>();
        let normalized = Address::try_from_slice(&normalized_bytes).unwrap();
        assert_eq!(normalized.address_type(), AddressType::Contract);
        assert_eq!(normalized.crypto_suite(), nuls_core::CryptoSuite::PqHigh);
        assert_eq!(normalized.public_key_hash(), legacy.public_key_hash());
    }
}
