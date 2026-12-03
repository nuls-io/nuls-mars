//! Default private raw-source adapter for the retained `nuls-api` service.
//!
//! The browser service speaks the versioned native RPC contract exposed by
//! `nuls-api`, rather than linking to its server implementation. Keeping this
//! boundary transport-neutral makes a chain integration a manifest and API
//! configuration change, while preserving a single contract in
//! `nuls-api-bridge`.

use std::time::Duration;

use nuls_api_bridge::{
    AccountView, BlockView, ChainInfo, ConsensusStatusView, ContractCodeView,
    ContractSimulationRequest, ContractSimulationView, ContractStorageView, NativeResult,
    PrivacyShieldedTotalView, ReceiptView, SvmAccountDataView,
};

use crate::{
    nuls_mars_rpc::{
        normalized_contract_address, normalized_hash, normalized_nuls_address,
        normalized_storage_slot, NulsMarsRpcAdapter,
    },
    RawChainSource,
};

/// Authenticated, loopback-only source backed by the general `nuls-api`.
///
/// It intentionally delegates connection handling and strict response
/// validation to a narrow loopback transport. It is private runtime wiring and
/// is never serialized into the browser-facing service contract.
#[derive(Clone)]
pub struct NulsApiHttpSource {
    native_rpc: NulsMarsRpcAdapter,
}

impl NulsApiHttpSource {
    pub fn new(api_base_url: &str, auth_token: Option<String>) -> NativeResult<Self> {
        Ok(Self {
            native_rpc: NulsMarsRpcAdapter::new(api_base_url, auth_token)?,
        })
    }

    pub fn with_timeout(mut self, timeout: Duration) -> NativeResult<Self> {
        self.native_rpc = self.native_rpc.with_timeout(timeout)?;
        Ok(self)
    }

    pub fn consensus_status(&self) -> NativeResult<ConsensusStatusView> {
        self.native_rpc.consensus_status()
    }

    pub fn privacy_shielded_total(&self) -> NativeResult<PrivacyShieldedTotalView> {
        self.native_rpc.privacy_shielded_total()
    }
}

impl RawChainSource for NulsApiHttpSource {
    fn chain_info(&self) -> NativeResult<ChainInfo> {
        self.native_rpc.get_json("/v1/chain")
    }

    fn block_by_height(&self, height: u64, include_transactions: bool) -> NativeResult<BlockView> {
        let mut block: BlockView = self.native_rpc.get_json(&format!(
            "/v1/blocks/{height}?transactions={include_transactions}"
        ))?;
        if block.header.height != height {
            return Err(nuls_api_bridge::NativeServiceError::internal(
                "private source returned a different block height",
            ));
        }
        if include_transactions {
            let positions = block
                .transactions
                .as_ref()
                .map(|transactions| {
                    transactions
                        .iter()
                        .enumerate()
                        .filter_map(|(position, transaction)| {
                            (transaction.transaction_type == 15
                                && transaction.contract_input.is_none())
                            .then_some(position)
                        })
                        .take(17)
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            if positions.len() > 16 {
                eprintln!("creation input enrichment deferred; per-block RPC budget reached");
            }
            for position in positions.into_iter().take(16) {
                match self.native_rpc.creation_input(&block, position) {
                    Ok(input) => {
                        block.transactions.as_mut().expect("selected body exists")[position]
                            .contract_input = Some(input)
                    }
                    Err(_) => {
                        // Optional projection must not stall canonical block
                        // ingestion. Keeping None also keeps historical asset
                        // proof false; the strict helper never invents input.
                        eprintln!("historical creation input unavailable; core body retained and asset proof remains incomplete");
                        break;
                    }
                }
            }
        }
        Ok(block)
    }

    fn receipt_by_hash(&self, hash: &str) -> NativeResult<ReceiptView> {
        self.native_rpc
            .get_json(&format!("/v1/receipts/{}", normalized_hash(hash)?))
    }

    fn account(&self, address: &str) -> NativeResult<AccountView> {
        let address = normalized_nuls_address(address)?;
        // Native account RPC includes the canonical nonce. The balance REST
        // endpoint omits it and must never be represented as nonce zero.
        self.native_rpc.account(&address)
    }

    fn contract_code(&self, address: &str) -> NativeResult<ContractCodeView> {
        self.native_rpc.get_json(&format!(
            "/v1/contracts/{}/code",
            normalized_contract_address(address)?
        ))
    }

    fn contract_storage(&self, address: &str, slot: &str) -> NativeResult<ContractStorageView> {
        self.native_rpc.get_json(&format!(
            "/v1/contracts/{}/storage/{}",
            normalized_contract_address(address)?,
            normalized_storage_slot(slot)?
        ))
    }

    fn svm_account_data(&self, address: &str) -> NativeResult<SvmAccountDataView> {
        self.native_rpc
            .svm_account_data(&normalized_contract_address(address)?)
    }

    fn evm_call(&self, to: &str, data: &str) -> NativeResult<String> {
        self.native_rpc.evm_call(to, data)
    }

    fn contract_simulate(
        &self,
        request: ContractSimulationRequest,
    ) -> NativeResult<ContractSimulationView> {
        self.native_rpc.contract_simulate(request)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    use std::{
        io::{Read, Write},
        net::TcpListener,
        thread,
    };

    fn historical_block() -> BlockView {
        let address = nuls_core::Address::from_public_key(
            nuls_core::ChainId::new(2).unwrap(),
            nuls_core::AddressType::Contract,
            nuls_core::CryptoSuite::PqHigh,
            b"original-creation",
        );
        serde_json::from_value(json!({
            "header":{"hash":"aa".repeat(64),"parent_hash":"00".repeat(64),"state_root":"bb".repeat(64),
                "merkle_root":"cc".repeat(64),"height":11,"time":1,"transaction_count":1},
            "body_available":true,"transaction_hashes":["dd".repeat(64)],
            "transactions":[{"hash":"dd".repeat(64),"transaction_type":15,"timestamp":1,"size_bytes":100,
                "block_hash":"aa".repeat(64),"block_height":11,"inputs":[],"outputs":[],
                "contract_address":address.to_string_address(),"vm_type":"svm"}]
        })).unwrap()
    }

    fn source_server(
        responses: Vec<(String, Value)>,
    ) -> (NulsApiHttpSource, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            for (path, body) in responses {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut bytes = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let length = stream.read(&mut chunk).unwrap();
                    assert!(length > 0);
                    bytes.extend_from_slice(&chunk[..length]);
                    assert!(bytes.len() < 32768);
                    if let Some(end) = bytes.windows(4).position(|v| v == b"\r\n\r\n") {
                        let headers = String::from_utf8_lossy(&bytes[..end]);
                        let length = headers
                            .lines()
                            .find_map(|line| {
                                line.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .and_then(|v| v.trim().parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        if bytes.len() >= end + 4 + length {
                            break;
                        }
                    }
                }
                let request = String::from_utf8(bytes).unwrap();
                assert!(request.starts_with(&path), "unexpected request path");
                assert!(request.contains("Authorization: Bearer private-token"));
                if path.starts_with("POST") {
                    assert!(request.contains("eth_getTransactionByHash"));
                }
                let body = body.to_string();
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
        });
        let source =
            NulsApiHttpSource::new(&format!("http://{address}"), Some("private-token".into()))
                .unwrap();
        (source, server)
    }

    fn creation_projection(block: &BlockView) -> Value {
        json!({"jsonrpc":"2.0","id":1,"result":{
            "hash":format!("0x{}","dd".repeat(64)),"blockHash":format!("0x{}","aa".repeat(64)),
            "blockNumber":"0xb","transactionIndex":"0x0","to":null,"nulsTo":null,
            "nulsContractAddress":block.transactions.as_ref().unwrap()[0].contract_address,
            "input":"0xaabbcc"}})
    }

    #[test]
    fn missing_creation_input_is_hydrated_from_the_original_bound_transaction_not_current_code() {
        let block = historical_block();
        let (source, server) = source_server(vec![
            ("GET /v1/blocks/11?transactions=true ".into(), json!(block)),
            ("POST /v1/evm/jsonrpc ".into(), creation_projection(&block)),
        ]);
        let mut expected = block;
        expected.transactions.as_mut().unwrap()[0].contract_input = Some("aabbcc".into());
        assert_eq!(source.block_by_height(11, true).unwrap(), expected);
        server.join().unwrap();
    }

    #[test]
    fn creation_projection_errors_fail_closed_without_returning_partial_input_or_latest_code() {
        let block = historical_block();
        let (source, server) = source_server(vec![
            ("GET /v1/blocks/11?transactions=true ".into(), json!(block)),
            (
                "POST /v1/evm/jsonrpc ".into(),
                json!({"jsonrpc":"2.0","id":1,"error":{"code":-32004,"message":"private diagnostic"}}),
            ),
        ]);
        assert_eq!(
            source.block_by_height(11, true).unwrap(),
            block,
            "unavailable optional projection retains the authoritative core body"
        );
        server.join().unwrap();
    }

    #[test]
    fn existing_creation_input_and_header_only_reads_do_not_add_rpc_calls() {
        let mut block = historical_block();
        block.transactions.as_mut().unwrap()[0].contract_input = Some("beef".into());
        let (source, server) = source_server(vec![(
            "GET /v1/blocks/11?transactions=true ".into(),
            json!(block),
        )]);
        assert_eq!(source.block_by_height(11, true).unwrap(), block);
        server.join().unwrap();
        block.transactions = None;
        block.body_available = false;
        let (source, server) = source_server(vec![(
            "GET /v1/blocks/11?transactions=false ".into(),
            json!(block),
        )]);
        assert_eq!(source.block_by_height(11, false).unwrap(), block);
        server.join().unwrap();
    }

    #[test]
    fn creation_enrichment_refuses_unbounded_rpc_fanout_and_wrong_requested_height() {
        let mut block = historical_block();
        let original = block.transactions.as_ref().unwrap()[0].clone();
        let transactions = (0..17)
            .map(|position| {
                let mut transaction = original.clone();
                transaction.hash = format!("{position:0128x}");
                transaction
            })
            .collect::<Vec<_>>();
        block.header.transaction_count = 17;
        block.transaction_hashes = transactions
            .iter()
            .map(|transaction| transaction.hash.clone())
            .collect();
        block.transactions = Some(transactions);
        let mut responses = vec![("GET /v1/blocks/11?transactions=true ".into(), json!(block))];
        for position in 0..16 {
            let mut response = creation_projection(&block);
            response["result"]["hash"] = json!(format!("0x{position:0128x}"));
            response["result"]["transactionIndex"] = json!(format!("0x{position:x}"));
            responses.push(("POST /v1/evm/jsonrpc ".into(), response));
        }
        let (source, server) = source_server(responses);
        let result = source.block_by_height(11, true).unwrap();
        let transactions = result.transactions.unwrap();
        assert!(transactions[..16]
            .iter()
            .all(|transaction| transaction.contract_input.is_some()));
        assert!(transactions[16].contract_input.is_none());
        server.join().unwrap();
        let (source, server) = source_server(vec![(
            "GET /v1/blocks/12?transactions=true ".into(),
            json!(historical_block()),
        )]);
        assert!(source.block_by_height(12, true).is_err());
        server.join().unwrap();
    }

    #[test]
    fn source_enforces_the_private_loopback_boundary() {
        assert!(NulsApiHttpSource::new("https://api.example.test", None).is_err());
        assert!(NulsApiHttpSource::new("http://192.0.2.2:18003", None).is_err());
        assert!(NulsApiHttpSource::new("http://127.0.0.1:18003", None).is_ok());
    }
}
