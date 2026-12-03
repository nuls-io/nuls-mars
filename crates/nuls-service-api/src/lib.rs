//! Browser-facing indexed data service for NULS Mars chains.
//!
//! This crate is deliberately distinct from `nuls-api` and RPC: it owns the
//! stable public API, chain-scoped read model, cursor semantics and data
//! availability. Raw `nuls-api`/RPC clients are private ingestion inputs.

#![recursion_limit = "256"]

use serde::Serialize;

pub mod asset_effects;
pub mod asset_runtime;
pub mod index;
pub mod ingestion;
pub mod manifest;
pub mod nuls_api_http;
mod nuls_mars_rpc;
pub mod postgres_assets;
pub mod postgres_index;
pub mod public_dto;
pub mod query_store;
mod response_flight;
pub mod runtime_status;
pub mod service_http;
pub mod snapshot_import;
pub mod snapshot_inspect;
pub mod state_store;

pub use index::{
    AccountAssetHolding, AssetHolderRecord, AssetRecord, CanonicalIndex, ChainIndexSummary,
    ContractRecord, ContractState, IndexFinality, IndexedAssetTransfer, IndexedBlock,
    IndexedTransaction, NftRecord, ServicePage,
};
pub use ingestion::{IngestionReport, IngestionSyncReport, IngestionWorker, RawChainSource};
pub use manifest::{
    load_chain_manifests, ChainCapabilities, ChainManifest, PublicChainDescriptor, TokenDeclaration,
};
pub use nuls_api_http::NulsApiHttpSource;
pub use postgres_index::PgQueryStore;
pub use public_dto::{
    public_account, public_account_asset, public_account_asset_page, public_account_page,
    public_asset, public_asset_holder, public_asset_holder_page, public_asset_page,
    public_asset_transfer, public_asset_transfer_page, public_block, public_block_page,
    public_consensus_status, public_contract_code, public_contract_page,
    public_contract_simulation, public_contract_storage, public_dashboard, public_nft,
    public_nft_page, public_privacy_shielded_total, public_svm_account_data, public_transaction,
    public_transaction_page, PublicAccountAssetDto, PublicAccountDto, PublicAssetDto,
    PublicAssetHolderDto, PublicAssetTransferDto, PublicBlockDto, PublicBlockTransactionDto,
    PublicCoinbaseOutputDto, PublicCoinbaseRewardDto, PublicConsensusStatusDto,
    PublicContractCodeDto, PublicContractRecordDto, PublicContractSimulationDto,
    PublicContractStorageDto, PublicDashboardDto, PublicDashboardProvenance, PublicMetricDto,
    PublicNftDto, PublicPage, PublicPrivacyShieldedTotalDto, PublicReceiptDto, PublicReceiptLogDto,
    PublicSearchResultDto, PublicSearchTargetDto, PublicSvmAccountDataDto,
    PublicTransactionCoinDto, PublicTransactionDto,
};
pub use query_store::{migrate_query_store, migration_plan, QueryStoreMigration};
pub use runtime_status::{ChainSyncStatus, PublicChainSyncStatus};
pub use service_http::{
    route_public_request, PublicHttpResponse, ServiceChainRegistration, ServiceDataMode,
    ServiceRuntime,
};
pub use state_store::{CanonicalStateStore, FileStateStore, PostgresSnapshotStore};

pub const SERVICE_NAME: &str = "nuls-service-api";
pub const API_VERSION: &str = "v1";
pub const PUBLIC_API_PREFIX: &str = "/api/v1";
pub const RAW_API_VERSION: &str = nuls_api_bridge::API_VERSION_V1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceConfig {
    pub listen: std::net::SocketAddr,
    pub chain_key: String,
}

impl ServiceConfig {
    pub fn new(listen: std::net::SocketAddr, chain_key: impl Into<String>) -> Result<Self, String> {
        let chain_key = chain_key.into();
        if !is_valid_chain_key(&chain_key) {
            return Err(
                "chain key must contain lowercase ASCII letters, digits, or hyphens".to_owned(),
            );
        }
        Ok(Self { listen, chain_key })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceHealth {
    pub service: &'static str,
    pub version: &'static str,
    pub status: &'static str,
    pub chain_key: String,
    pub data_mode: &'static str,
    pub chains: Vec<PublicChainSyncStatus>,
}

impl ServiceHealth {
    pub fn unconfigured(chain_key: impl Into<String>) -> Self {
        Self::with_data_mode(chain_key, "not_configured")
    }

    pub fn with_data_mode(chain_key: impl Into<String>, data_mode: &'static str) -> Self {
        Self::with_chain_sync(chain_key, data_mode, Vec::new())
    }

    pub fn with_chain_sync(
        chain_key: impl Into<String>,
        data_mode: &'static str,
        chains: Vec<PublicChainSyncStatus>,
    ) -> Self {
        Self {
            service: SERVICE_NAME,
            version: API_VERSION,
            status: if data_mode == "not_configured"
                || chains.iter().any(|chain| chain.state == "degraded")
            {
                "degraded"
            } else {
                "healthy"
            },
            chain_key: chain_key.into(),
            data_mode,
            chains,
        }
    }
}

pub fn openapi_json() -> String {
    serde_json::json!({
        "openapi": "3.1.0",
        "info": { "title": "NULS Service API", "version": API_VERSION },
        "paths": {
            "/api/v1/health": { "get": { "summary": "Service and index health" } },
            "/api/v1/ready": { "get": { "summary": "Readiness for browser data traffic" } },
            "/api/v1/openapi.json": { "get": { "summary": "Service API discovery" } },
            "/api/v1/chains": { "get": { "summary": "Registered chain capabilities" } },
            "/api/v1/chains/{chainKey}/dashboard": { "get": { "summary": "Explorer dashboard" } },
            "/api/v1/chains/{chainKey}/data-status": { "get": { "summary": "Index freshness and verified data coverage boundaries" } },
            "/api/v1/chains/{chainKey}/search": { "get": { "summary": "Exact entity lookup" } },
            "/api/v1/chains/{chainKey}/blocks": { "get": { "summary": "Canonical block history" } },
            "/api/v1/chains/{chainKey}/block/{heightOrHash}": { "get": { "summary": "Canonical block detail" } },
            "/api/v1/chains/{chainKey}/transactions": { "get": { "summary": "Canonical transaction and receipt history" } },
            "/api/v1/chains/{chainKey}/tx/{hash}": { "get": { "summary": "Canonical transaction detail" } },
            "/api/v1/chains/{chainKey}/accounts": { "get": { "summary": "Indexed account snapshots" } },
            "/api/v1/chains/{chainKey}/address/{address}": { "get": { "summary": "Indexed account detail" } },
            "/api/v1/chains/{chainKey}/address/{address}/transactions": { "get": { "summary": "Canonical account transaction history" } },
            "/api/v1/chains/{chainKey}/address/{address}/assets": { "get": { "summary": "Canonical account asset holdings" } },
            "/api/v1/chains/{chainKey}/address/{address}/asset-transfers": { "get": { "summary": "Canonical account token transfer history" } },
            "/api/v1/chains/{chainKey}/consensus": { "get": { "summary": "Current consensus status" } },
            "/api/v1/chains/{chainKey}/privacy/asset-total": { "get": { "summary": "ZK-validated shielded native asset total" } },
            "/api/v1/chains/{chainKey}/assets": { "get": { "summary": "Native and protocol asset data" } },
            "/api/v1/chains/{chainKey}/asset/{assetId}": { "get": { "summary": "Asset detail" } },
            "/api/v1/chains/{chainKey}/asset/{assetId}/transfers": { "get": { "summary": "Asset transfer history" } },
            "/api/v1/chains/{chainKey}/asset/{assetId}/holders": { "get": { "summary": "Asset holder balances" } },
            "/api/v1/chains/{chainKey}/tokens": { "get": { "summary": "Indexed multi-VM token data" } },
            "/api/v1/chains/{chainKey}/erc20s": { "get": { "summary": "Indexed ERC-20 transfers and contracts" } },
            "/api/v1/chains/{chainKey}/erc20/{assetId}": { "get": { "summary": "ERC-20 asset detail" } },
            "/api/v1/chains/{chainKey}/erc20/{assetId}/transfers": { "get": { "summary": "ERC-20 transfer history" } },
            "/api/v1/chains/{chainKey}/erc20/{assetId}/holders": { "get": { "summary": "ERC-20 holder balances" } },
            "/api/v1/chains/{chainKey}/nfts": { "get": { "summary": "Indexed NFT transfers and owners" } },
            "/api/v1/chains/{chainKey}/nft/{nftId}": { "get": { "summary": "NFT detail" } },
            "/api/v1/chains/{chainKey}/nft/{nftId}/transfers": { "get": { "summary": "NFT transfer history" } },
            "/api/v1/chains/{chainKey}/validators": { "x-nuls-service-status": "planned", "get": { "summary": "Validator data" } },
            "/api/v1/chains/{chainKey}/contract/{address}": { "get": { "summary": "VM-aware contract code" } },
            "/api/v1/chains/{chainKey}/contract/{address}/storage/{slot}": { "get": { "summary": "Contract storage slot" } },
            "/api/v1/chains/{chainKey}/contract/{address}/svm-account-data": { "get": { "summary": "SVM program account data" } },
            "/api/v1/chains/{chainKey}/contract/{address}/simulate": { "get": { "summary": "VM-aware contract simulation" } },
            "/api/v1/chains/{chainKey}/contract/{address}/transactions": { "get": { "summary": "Contract activity history" } },
            "/api/v1/chains/{chainKey}/contracts": { "get": { "summary": "Indexed contract records" } }
        }
    })
    .to_string()
}

pub fn is_valid_chain_key(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_contract_is_browser_facing_and_does_not_advertise_raw_rpc() {
        let document = openapi_json();
        assert!(document.contains("NULS Service API"));
        assert!(document.contains("/api/v1/chains/{chainKey}/transactions"));
        assert!(document.contains("/api/v1/chains/{chainKey}/contract/{address}/simulate"));
        assert!(document.contains("/api/v1/chains/{chainKey}/contract/{address}/svm-account-data"));
        assert!(document.contains("x-nuls-service-status"));
        assert!(!document.contains("jsonrpc"));
        assert!(!document.contains("nuls-api"));
        assert_eq!(RAW_API_VERSION, "v1");
    }

    #[test]
    fn config_rejects_non_canonical_chain_keys() {
        let listen = "127.0.0.1:19090".parse().unwrap();
        assert!(ServiceConfig::new(listen, "mars-testnet").is_ok());
        assert!(ServiceConfig::new(listen, "Mars Testnet").is_err());
    }
}
