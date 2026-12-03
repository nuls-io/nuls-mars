//! Versioned public HTTP contract over the canonical service read model.
//!
//! This module deliberately parses only a small, explicit GET surface. It is
//! independent of the TCP listener so every route and error can be verified
//! without a network socket. Raw `nuls-api` URLs, headers and error messages
//! are never included in its responses.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nuls_api_bridge::{
    ContractSimulationRequest, NativeErrorCode, NativeServiceError, PageRequest,
};
use nuls_core::AddressType;
use serde_json::{json, Value};

use crate::nuls_mars_rpc::{normalized_nuls_address, nuls_address_metadata};
use crate::{
    is_valid_chain_key, openapi_json, public_account, public_account_asset_page,
    public_account_page, public_asset, public_asset_holder_page, public_asset_page,
    public_asset_transfer_page, public_block, public_block_page, public_consensus_status,
    public_contract_code, public_contract_page, public_contract_simulation,
    public_contract_storage, public_dashboard, public_nft, public_nft_page,
    public_privacy_shielded_total, public_svm_account_data, public_transaction,
    public_transaction_page, CanonicalIndex, ChainManifest, ChainSyncStatus, PublicChainDescriptor,
    PublicSearchResultDto, PublicSearchTargetDto, RawChainSource, ServiceHealth, API_VERSION,
};

const DEFAULT_PAGE_LIMIT: u32 = 25;
const DASHBOARD_PAGE_LIMIT: u32 = 6;
const STATE_CACHE_TTL: Duration = Duration::from_secs(30);
const MAX_STATE_CACHE_KEYS: usize = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceDataMode {
    NotConfigured,
    MemoryIndexed,
    PostgresIndexed,
}

impl ServiceDataMode {
    const fn as_str(self) -> &'static str {
        match self {
            Self::NotConfigured => "not_configured",
            Self::MemoryIndexed => "memory_indexed",
            Self::PostgresIndexed => "postgres_indexed",
        }
    }
}

#[derive(Clone)]
pub struct ServiceRuntime {
    chains: BTreeMap<String, RuntimeChain>,
}

#[derive(Clone)]
pub struct ServiceChainRegistration {
    pub manifest: ChainManifest,
    pub index: Arc<CanonicalIndex>,
    pub data_mode: ServiceDataMode,
    pub sync_status: Arc<ChainSyncStatus>,
    /// Optional private cache-through source. It is configured only by the
    /// Rust runtime and never serialized into a public response.
    pub source: Option<crate::NulsApiHttpSource>,
}

#[derive(Clone)]
struct RuntimeChain {
    chain_key: String,
    expected_chain_id: u16,
    index: Arc<CanonicalIndex>,
    data_mode: ServiceDataMode,
    sync_status: Arc<ChainSyncStatus>,
    descriptor: PublicChainDescriptor,
    source: Option<crate::NulsApiHttpSource>,
    state_cache_times: Arc<Mutex<BTreeMap<String, Instant>>>,
    response_flights: Arc<crate::response_flight::ResponseFlights>,
}

impl ServiceRuntime {
    pub fn new(
        chain_key: impl Into<String>,
        index: Arc<CanonicalIndex>,
        data_mode: ServiceDataMode,
    ) -> Result<Self, String> {
        let chain_key = chain_key.into();
        if !is_valid_chain_key(&chain_key) {
            return Err("chain key is invalid".to_owned());
        }
        let descriptor = prototype_descriptor(&chain_key);
        let chain = RuntimeChain {
            chain_key: chain_key.clone(),
            expected_chain_id: 0,
            index,
            data_mode,
            sync_status: Arc::new(ChainSyncStatus::new(false)),
            descriptor,
            source: None,
            state_cache_times: Arc::new(Mutex::new(BTreeMap::new())),
            response_flights: Arc::new(crate::response_flight::ResponseFlights::default()),
        };
        Self::from_chains(vec![chain])
    }

    pub fn unconfigured(chain_key: impl Into<String>) -> Result<Self, String> {
        Self::new(
            chain_key,
            Arc::new(CanonicalIndex::default()),
            ServiceDataMode::NotConfigured,
        )
    }

    pub fn from_manifests(manifests: Vec<ChainManifest>) -> Result<Self, String> {
        let registrations = manifests
            .into_iter()
            .map(|manifest| ServiceChainRegistration {
                manifest,
                index: Arc::new(CanonicalIndex::default()),
                data_mode: ServiceDataMode::NotConfigured,
                sync_status: Arc::new(ChainSyncStatus::new(false)),
                source: None,
            })
            .collect();
        Self::from_registrations(registrations)
    }

    pub fn from_registrations(
        registrations: Vec<ServiceChainRegistration>,
    ) -> Result<Self, String> {
        let mut expected_chain_ids = std::collections::BTreeSet::new();
        for registration in &registrations {
            registration.manifest.validate()?;
            if !expected_chain_ids.insert(registration.manifest.identity.expected_chain_id) {
                return Err("chain manifest expected chain IDs must be unique".to_owned());
            }
        }
        let chains = registrations
            .into_iter()
            .map(|registration| {
                Ok(RuntimeChain {
                    chain_key: registration.manifest.key.clone(),
                    expected_chain_id: registration.manifest.identity.expected_chain_id,
                    index: registration.index,
                    data_mode: registration.data_mode,
                    sync_status: registration.sync_status,
                    descriptor: registration.manifest.public_descriptor(),
                    source: registration.source,
                    state_cache_times: Arc::new(Mutex::new(BTreeMap::new())),
                    response_flights: Arc::new(crate::response_flight::ResponseFlights::default()),
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        Self::from_chains(chains)
    }

    fn from_chains(chains: Vec<RuntimeChain>) -> Result<Self, String> {
        let mut registered = BTreeMap::new();
        for chain in chains {
            if registered.insert(chain.chain_key.clone(), chain).is_some() {
                return Err("chain keys must be unique".to_owned());
            }
        }
        if registered.is_empty() {
            return Err("at least one chain is required".to_owned());
        }
        Ok(Self { chains: registered })
    }

    fn chain(&self, key: &str) -> Option<&RuntimeChain> {
        self.chains.get(key)
    }

    fn health_chain_key(&self) -> &str {
        if self.chains.len() == 1 {
            self.chains
                .first_key_value()
                .map(|(key, _)| key.as_str())
                .expect("a non-empty runtime has one key")
        } else {
            "multi-chain"
        }
    }

    fn health_data_mode(&self) -> &'static str {
        if self
            .chains
            .values()
            .all(|chain| chain.data_mode() == ServiceDataMode::NotConfigured)
        {
            ServiceDataMode::NotConfigured.as_str()
        } else {
            if self
                .chains
                .values()
                .any(|chain| chain.data_mode() == ServiceDataMode::PostgresIndexed)
            {
                ServiceDataMode::PostgresIndexed.as_str()
            } else {
                ServiceDataMode::MemoryIndexed.as_str()
            }
        }
    }

    fn is_ready(&self) -> bool {
        self.chains.values().all(|chain| {
            if chain.sync_status.polling_enabled() {
                chain.data_mode() != ServiceDataMode::NotConfigured
                    && chain.sync_status.public().state == "healthy"
            } else {
                chain.data_mode() != ServiceDataMode::NotConfigured
            }
        })
    }

    fn health(&self) -> ServiceHealth {
        let mut health = ServiceHealth::with_chain_sync(
            self.health_chain_key(),
            self.health_data_mode(),
            self.chains
                .values()
                .map(|chain| chain.sync_status.public())
                .collect(),
        );
        if !self.is_ready() {
            health.status = "degraded";
        }
        health
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicHttpResponse {
    pub status: u16,
    pub body: String,
}

impl PublicHttpResponse {
    pub fn reason_phrase(&self) -> &'static str {
        match self.status {
            200 => "OK",
            400 => "Bad Request",
            404 => "Not Found",
            405 => "Method Not Allowed",
            409 => "Conflict",
            410 => "Gone",
            422 => "Unprocessable Content",
            429 => "Too Many Requests",
            500 => "Internal Server Error",
            503 => "Service Unavailable",
            _ => "Internal Server Error",
        }
    }
}

/// Routes a parsed request line. `target` must be the origin-form path from
/// HTTP, such as `/api/v1/chains/mars-testnet/blocks?limit=25`.
pub fn route_public_request(
    runtime: &ServiceRuntime,
    method: &str,
    target: &str,
) -> PublicHttpResponse {
    if method != "GET" {
        return response(
            405,
            json!({
                "error": {
                    "kind": "method_not_allowed",
                    "message": "Only GET is supported."
                }
            }),
        );
    }
    let Ok(request) = PublicRequest::parse(target) else {
        return public_error(NativeServiceError::invalid_params(
            "request target is invalid",
        ));
    };
    match request.path.as_str() {
        "/api/v1/health" => return response(200, json!(runtime.health())),
        "/api/v1/ready" => {
            return if runtime.is_ready() {
                response(200, json!(runtime.health()))
            } else {
                unsupported_readiness_response()
            }
        }
        "/api/v1/openapi.json" => {
            return match serde_json::from_str(&openapi_json()) {
                Ok(document) => response(200, document),
                Err(_) => public_error(NativeServiceError::internal("OpenAPI document is invalid")),
            }
        }
        "/api/v1/chains" => return response(200, envelope(chain_list(runtime))),
        _ => {}
    };
    if let Some(chain) = coalescing_chain(runtime, &request) {
        // Key includes the complete local sync observation. Failed/stale
        // sources and a new polling observation never join an older flight.
        let key = format!(
            "{}:{}",
            target,
            serde_json::to_string(&chain.sync_status.public()).unwrap_or_default()
        );
        match chain.response_flights.admit(key) {
            crate::response_flight::Admission::Leader(leader) => {
                let result = chain_response(runtime, &request);
                leader.complete(&result);
                return result;
            }
            crate::response_flight::Admission::Follower(waiter) => {
                let result = waiter.wait();
                return if chain.sync_status.public().state == "healthy" {
                    result.unwrap_or_else(query_admission_unavailable)
                } else {
                    query_admission_unavailable()
                };
            }
            crate::response_flight::Admission::Saturated => {
                return query_admission_unavailable();
            }
        }
    }
    chain_response(runtime, &request)
}

fn query_admission_unavailable() -> PublicHttpResponse {
    public_error(NativeServiceError {
        code: NativeErrorCode::Unavailable,
        message: "The query service is temporarily unavailable.".to_owned(),
        requested_height: None,
        available_from: None,
        retryable: true,
    })
}

// Only PG-backed latest overview/list reads; never account/RPC cache-through,
// simulation, cursor pages, arbitrary filters, readiness, or reconciliation.
fn coalescing_chain<'a>(
    runtime: &'a ServiceRuntime,
    request: &PublicRequest,
) -> Option<&'a RuntimeChain> {
    let parts = request
        .path
        .split('/')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>();
    if parts.len() != 5 || parts[..3] != ["api", "v1", "chains"] {
        return None;
    }
    let valid = match parts[4] {
        "dashboard" | "data-status" => request.require_no_query().is_ok(),
        "blocks" | "transactions" | "tokens" => request
            .page_request()
            .is_ok_and(|page| page.cursor.is_none()),
        _ => false,
    };
    if !valid {
        return None;
    }
    let chain = runtime.chain(parts[3])?;
    if chain.index.query_store().is_none() || chain.sync_status.public().state != "healthy" {
        return None;
    }
    Some(chain)
}

fn chain_response(runtime: &ServiceRuntime, request: &PublicRequest) -> PublicHttpResponse {
    let route_result = route_chain_resource(runtime, request);
    match route_result {
        Ok(data) => response(200, envelope(data)),
        Err(RouteError::Native(error)) => public_error(error),
        Err(RouteError::Unsupported(capability)) => unsupported_response(capability),
    }
}

fn route_chain_resource(
    runtime: &ServiceRuntime,
    request: &PublicRequest,
) -> Result<Value, RouteError> {
    let parts = request
        .path
        .split('/')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>();
    if parts.len() < 5 || parts[..3] != ["api", "v1", "chains"] {
        return Err(
            NativeServiceError::not_found("The requested public API route was not found.").into(),
        );
    }
    let chain_key = parts[3];
    let chain = runtime
        .chain(chain_key)
        .ok_or_else(|| NativeServiceError::not_found("The requested chain is not registered."))?;
    if parts.len() == 5 && parts[4] == "data-status" {
        request.require_no_query()?;
        let summary = chain.index.summary(chain_key)?;
        let store = chain.index.query_store();
        // HTTP reads only the bounded persisted observation. Never refresh or
        // call the private source while presenting coverage/availability.
        let report = store
            .map(|store| crate::asset_runtime::last_report(store, chain_key))
            .transpose()?
            .flatten();
        return Ok(data_status_payload(
            chain_key,
            chain.sync_status.public(),
            summary,
            store.is_some(),
            chain.supports("validators"),
            report.as_ref(),
        ));
    }
    if parts.len() == 5 && parts[4] == "asset-reconciliation" {
        request.require_no_query()?;
        let store = chain.index.query_store().ok_or_else(|| {
            NativeServiceError::not_found("persistent asset reconciliation is not configured")
        })?;
        let report = crate::asset_runtime::last_report(store, chain_key)?.ok_or_else(|| {
            NativeServiceError::not_found("asset reconciliation has not yet completed")
        })?;
        return serde_json::to_value(report).map_err(|_| {
            NativeServiceError::internal("asset reconciliation report unavailable").into()
        });
    }
    if let Some(capability) = resource_capability(parts[4]) {
        if !chain.supports(capability) {
            return Err(RouteError::Unsupported(capability));
        }
    }
    if chain.data_mode() == ServiceDataMode::NotConfigured
        && !chain.can_cache_through(parts[4], parts.len())
    {
        return Err(not_configured().into());
    }

    match (parts[4], parts.len()) {
        ("dashboard", 5) => {
            request.require_no_query()?;
            if let Some(store) = chain.index.query_store() {
                let (summary, blocks, transactions, finalities) = store
                    .dashboard_snapshot_with_finalities(
                        chain_key,
                        dashboard_page_request().limit,
                    )?;
                return Ok(json!(public_dashboard(
                    chain.descriptor.clone(),
                    chain.sync_status.public(),
                    summary,
                    blocks.items,
                    transactions.items,
                    |transaction| transaction
                        .transaction
                        .block_hash
                        .as_ref()
                        .and_then(|hash| finalities.get(hash))
                        .copied()
                )));
            }
            let block_page = if chain.supports("blocks") {
                chain
                    .index
                    .list_blocks(chain_key, &dashboard_page_request())?
            } else {
                crate::ServicePage {
                    items: Vec::new(),
                    next_cursor: None,
                }
            };
            let transaction_page = if chain.supports("transactions") {
                chain
                    .index
                    .list_transactions(chain_key, &dashboard_page_request())?
            } else {
                crate::ServicePage {
                    items: Vec::new(),
                    next_cursor: None,
                }
            };
            Ok(json!(public_dashboard(
                chain.descriptor.clone(),
                chain.sync_status.public(),
                chain.index.summary(chain_key)?,
                block_page.items,
                transaction_page.items,
                |transaction| transaction_finality(chain, transaction),
            )))
        }
        ("consensus", 5) => {
            request.require_no_query()?;
            Ok(json!(chain.resolve_consensus_status()?))
        }
        ("privacy", 6) if parts[5] == "asset-total" => {
            request.require_no_query()?;
            Ok(json!(chain.resolve_privacy_shielded_total()?))
        }
        ("search", 5) => Ok(json!(exact_search(chain, request)?)),
        ("blocks", 5) => Ok(json!(public_block_page(
            chain
                .index
                .list_blocks(chain_key, &request.page_request()?)?
        ))),
        ("block", 6) => {
            request.require_no_query()?;
            let value = parts[5];
            let block = value
                .parse::<u64>()
                .map(|height| chain.index.get_block_at_height(chain_key, height))
                .unwrap_or_else(|_| chain.index.get_block(chain_key, value))?;
            Ok(json!(public_block(block)))
        }
        ("transactions", 5) => {
            transaction_list_payload(chain, &request.page_request()?, None, None)
        }
        ("tx", 6) => {
            request.require_no_query()?;
            let transaction = chain.index.get_transaction(chain_key, parts[5])?;
            let finality = transaction_finality(chain, &transaction);
            Ok(json!(public_transaction(transaction, finality)))
        }
        ("address", 6) => {
            request.require_no_query()?;
            Ok(json!(public_account(
                chain_key,
                chain.resolve_account(parts[5])?
            )))
        }
        ("address", 7) if parts[6] == "transactions" => transaction_list_payload(
            chain,
            &request.page_request()?,
            Some(&chain.canonical_address(parts[5], None)?),
            None,
        ),
        ("address", 7) if parts[6] == "assets" => Ok(json!(public_account_asset_page(
            chain_key,
            chain.index.list_account_asset_holdings(
                chain_key,
                &chain.canonical_address(parts[5], None)?,
                &request.page_request()?,
            )?,
        ))),
        ("address", 7) if parts[6] == "asset-transfers" => Ok(json!(public_asset_transfer_page(
            chain_key,
            chain.index.list_account_asset_transfers(
                chain_key,
                &chain.canonical_address(parts[5], None)?,
                &request.page_request()?,
            )?,
        ))),
        ("accounts", 5) => Ok(json!(public_account_page(
            chain_key,
            chain
                .index
                .list_accounts(chain_key, &request.page_request()?)?
        ))),
        ("contracts", 5) => {
            let (page_request, vm_type) = request.contract_page_request()?;
            if let Some(vm_type) = vm_type.as_deref() {
                require_capability(chain, vm_capability(vm_type))?;
            }
            Ok(json!(public_contract_page(
                chain_key,
                chain.index.list_contracts_filtered(
                    chain_key,
                    &page_request,
                    vm_type.as_deref(),
                )?
            )))
        }
        ("assets", 5) => Ok(json!(public_asset_page(
            chain_key,
            chain
                .index
                .list_assets(chain_key, &request.page_request()?)?
        ))),
        ("asset", 6) => {
            request.require_no_query()?;
            Ok(json!(public_asset(
                chain_key,
                chain.index.get_asset(chain_key, parts[5])?
            )))
        }
        ("asset", 7) if parts[6] == "transfers" => Ok(json!(public_asset_transfer_page(
            chain_key,
            chain
                .index
                .list_asset_transfers(chain_key, parts[5], &request.page_request()?,)?,
        ))),
        ("asset", 7) if parts[6] == "holders" => Ok(json!(public_asset_holder_page(
            chain_key,
            chain
                .index
                .list_asset_holders(chain_key, parts[5], &request.page_request()?,)?,
        ))),
        ("tokens", 5) | ("erc20s", 5) => Ok(json!(public_asset_page(
            chain_key,
            chain
                .index
                .list_erc20s(chain_key, &request.page_request()?)?
        ))),
        ("erc20", 6) => {
            request.require_no_query()?;
            Ok(json!(public_asset(
                chain_key,
                chain
                    .index
                    .get_asset(chain_key, &erc20_asset_id(parts[5])?)?
            )))
        }
        ("erc20", 7) if parts[6] == "transfers" => Ok(json!(public_asset_transfer_page(
            chain_key,
            chain.index.list_asset_transfers(
                chain_key,
                &erc20_asset_id(parts[5])?,
                &request.page_request()?,
            )?,
        ))),
        ("erc20", 7) if parts[6] == "holders" => Ok(json!(public_asset_holder_page(
            chain_key,
            chain.index.list_asset_holders(
                chain_key,
                &erc20_asset_id(parts[5])?,
                &request.page_request()?,
            )?,
        ))),
        ("nfts", 5) => Ok(json!(public_nft_page(
            chain_key,
            chain.index.list_nfts(chain_key, &request.page_request()?)?
        ))),
        ("nft", 6) => {
            request.require_no_query()?;
            Ok(json!(public_nft(
                chain_key,
                chain.index.get_nft(chain_key, &nft_asset_id(parts[5])?)?
            )))
        }
        ("nft", 7) if parts[6] == "transfers" => Ok(json!(public_asset_transfer_page(
            chain_key,
            chain.index.list_nft_transfers(
                chain_key,
                &nft_asset_id(parts[5])?,
                &request.page_request()?,
            )?,
        ))),
        ("contract", 6) => {
            request.require_no_query()?;
            Ok(json!(public_contract_code(
                chain_key,
                chain.resolve_contract_code(parts[5])?
            )))
        }
        ("contract", 7) if parts[6] == "transactions" || parts[6] == "activity" => {
            transaction_list_payload(
                chain,
                &request.page_request()?,
                None,
                Some(&chain.canonical_address(parts[5], Some(AddressType::Contract))?),
            )
        }
        ("contract", 7) if parts[6] == "svm-account-data" => {
            request.require_no_query()?;
            require_capability(chain, "svm")?;
            Ok(json!(public_svm_account_data(
                chain_key,
                chain.resolve_svm_account_data(parts[5])?
            )))
        }
        ("contract", 7) if parts[6] == "simulate" => Ok(json!(public_contract_simulation(
            chain_key,
            chain.resolve_contract_simulation(
                parts[5],
                request.contract_simulation_request(parts[5])?,
            )?,
        ))),
        ("contract", 8) if parts[6] == "storage" => {
            request.require_no_query()?;
            Ok(json!(public_contract_storage(
                chain_key,
                chain.resolve_contract_storage(parts[5], parts[7])?
            )))
        }
        _ => Err(
            NativeServiceError::not_found("The requested public API route was not found.").into(),
        ),
    }
}

fn data_status_payload(
    chain_key: &str,
    sync: crate::PublicChainSyncStatus,
    summary: crate::ChainIndexSummary,
    durable_query: bool,
    validators: bool,
    report: Option<&crate::asset_runtime::AssetRuntimeReport>,
) -> Value {
    let reconciliation_state = match report {
        None if !durable_query => "not_configured",
        None => "not_observed",
        Some(report) if report.stale => "stale",
        Some(report) if !report.source_fence => "invalidated",
        Some(_) => "available",
    };
    json!({
        "chainKey": chain_key,
        "sync": sync,
        // Neither durable rows nor a successful current-state comparison is
        // evidence of an independent genesis-to-tip coverage audit.
        "fullHistoryVerified": false,
        "historyAudit": "not_verified",
        "genericVmStandardsVerified": false,
        "indexedBlocks": summary.canonical_block_count.to_string(),
        "indexedTransactions": summary.canonical_transaction_count.to_string(),
        "storage": {
            "mode": if durable_query { "durable_query_store" } else { "legacy_memory_index" },
            "durableQueries": durable_query,
            "canonicalReadSource": if durable_query { "postgresql_rows" } else { "in_memory_index" },
            "legacySnapshotRole": if durable_query { "not_required_for_queries" } else { "crash_recovery_only_if_configured; not a durable query store" }
        },
        "assetReconciliation": {
            "state": reconciliation_state,
            "source": if durable_query { "persisted_sql_last_report" } else { "not_configured" },
            "verificationScope": crate::asset_runtime::VERIFICATION_SCOPE,
            "verificationMeaning": "tip-fenced latest-state comparison; not a historical state pin or cryptographic proof",
            "proofVerified": false,
            "genericVmStandardsVerified": false,
            "sourceFence": report.map(|report| report.source_fence),
            "stale": report.map(|report| report.stale),
            "observedAtUnixSeconds": report.map(|report| report.observed_at.to_string()),
            "sourceHeight": report.map(|report| report.source_height.to_string()),
            "indexedHeight": report.and_then(|report| report.indexed_height.map(|height| height.to_string())),
            "indexedGeneration": report.map(|report| report.indexed_generation.to_string()),
            "assetsTruncated": report.map(|report| report.assets_truncated),
            "currentStateObservedAssets": report.map(|report| report.assets.iter().filter(|asset| asset.current_state_observed).count()),
            "vms": report.map(|report| &report.vms)
        },
        "dimensions": {
            "blocks": "canonical indexed history; genesis-to-tip coverage requires an independent audit",
            "transactions": "canonical indexed history; VM receipt/log completeness requires an independent audit",
            "accounts": "current RPC snapshots with 30s TTL; unanchored",
            "assetHolders": "observed transfer participants; not a complete account census",
            "evmTokens": "ERC-20 Transfer events and queried metadata; generic ERC-20 compliance unverified",
            "svmTokens": if durable_query { "code-bound allowlisted implementation effects and current runtime observations; generic SPL standards and historical coverage unverified" } else { "runtime token snapshots; generic SPL coverage unverified" },
            "moveTokens": if durable_query { "code-bound allowlisted implementation effects and current runtime observations; generic Move token standards and historical coverage unverified" } else { "deployment declarations; transfer indexing incomplete" },
            "wasmTokens": if durable_query { "code-bound allowlisted implementation effects and current runtime observations; generic WASM token standards and historical coverage unverified" } else { "deployment declarations; transfer indexing incomplete" },
            "nfts": "ERC-721 event identity and ownership; generic NFT standards and metadata coverage unverified",
            "validators": if validators { "enabled; coverage requires verification" } else { "unsupported by configured source" },
            "privacy": "native shielded pool snapshot; empty pool is explicit"
        }
    })
}

fn dashboard_page_request() -> PageRequest {
    PageRequest {
        limit: DASHBOARD_PAGE_LIMIT,
        cursor: None,
    }
}

fn exact_search(
    chain: &RuntimeChain,
    request: &PublicRequest,
) -> Result<PublicSearchResultDto, RouteError> {
    let query = request.required_query("q")?;
    let target = if query.bytes().all(|byte| byte.is_ascii_digit()) {
        require_capability(chain, "blocks")?;
        if chain.data_mode() == ServiceDataMode::NotConfigured {
            return Err(not_configured().into());
        }
        let block = chain.index.get_block_at_height(
            &chain.chain_key,
            query.parse::<u64>().map_err(|_| {
                NativeServiceError::invalid_params("block height is outside the supported range")
            })?,
        )?;
        PublicSearchResultDto {
            kind: "block height",
            target: PublicSearchTargetDto {
                entity: "block",
                id: block.block.header.height.to_string(),
            },
        }
    } else if is_hex_identifier(query, 32) || is_hex_identifier(query, 64) {
        require_capability(chain, "transactions")?;
        if chain.data_mode() == ServiceDataMode::NotConfigured {
            return Err(not_configured().into());
        }
        let transaction = chain.index.get_transaction(&chain.chain_key, query)?;
        PublicSearchResultDto {
            kind: "transaction hash",
            target: PublicSearchTargetDto {
                entity: "transaction",
                id: transaction.transaction.hash,
            },
        }
    } else if let Some((entity, asset_id)) = exact_asset_target(query) {
        require_capability(chain, if entity == "nft" { "nfts" } else { "assets" })?;
        if chain.data_mode() == ServiceDataMode::NotConfigured {
            return Err(not_configured().into());
        }
        if entity == "nft" {
            chain.index.get_nft(&chain.chain_key, &asset_id)?;
        } else {
            chain.index.get_asset(&chain.chain_key, &asset_id)?;
        }
        PublicSearchResultDto {
            kind: if entity == "nft" {
                "nft identifier"
            } else if entity == "token" {
                "token identifier"
            } else {
                "asset identifier"
            },
            target: PublicSearchTargetDto {
                entity,
                id: asset_id,
            },
        }
    } else if let Some((_, address_type)) = nuls_address_metadata(query) {
        if address_type == AddressType::Contract {
            require_capability(chain, "contracts")?;
            let contract = chain.resolve_contract_code(query)?;
            PublicSearchResultDto {
                kind: "contract address",
                target: PublicSearchTargetDto {
                    entity: "contract",
                    id: contract.address,
                },
            }
        } else {
            require_capability(chain, "accounts")?;
            let account = chain.resolve_account(query)?;
            PublicSearchResultDto {
                kind: "native address",
                target: PublicSearchTargetDto {
                    entity: "address",
                    id: account.address,
                },
            }
        }
    } else {
        return Err(NativeServiceError::invalid_params(
            "Enter a supported exact chain identifier.",
        )
        .into());
    };
    Ok(target)
}

fn exact_asset_target(query: &str) -> Option<(&'static str, String)> {
    if let Some(value) = query.strip_prefix("native:") {
        let parts = value.split(':').collect::<Vec<_>>();
        if parts.len() == 2
            && parts
                .iter()
                .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
        {
            return Some(("asset", query.to_owned()));
        }
    }
    if let Some((chain_id, asset_id)) = query.split_once('-') {
        if chain_id.bytes().all(|byte| byte.is_ascii_digit())
            && asset_id.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Some(("asset", format!("native:{chain_id}:{asset_id}")));
        }
    }
    if query.starts_with("vm-token:") || query.starts_with("erc20:") {
        return Some(("token", query.to_owned()));
    }
    if query.starts_with("nft:") {
        return Some(("nft", query.to_owned()));
    }
    None
}

fn require_capability(chain: &RuntimeChain, capability: &'static str) -> Result<(), RouteError> {
    if chain.supports(capability) {
        Ok(())
    } else {
        Err(RouteError::Unsupported(capability))
    }
}

fn is_hex_identifier(value: &str, bytes: usize) -> bool {
    let raw = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);
    raw.len() == bytes.saturating_mul(2) && raw.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[derive(Debug)]
enum RouteError {
    Native(NativeServiceError),
    Unsupported(&'static str),
}

impl From<NativeServiceError> for RouteError {
    fn from(error: NativeServiceError) -> Self {
        Self::Native(error)
    }
}

impl RuntimeChain {
    fn cache_is_fresh(&self, key: &str) -> bool {
        self.source.is_none()
            || self
                .state_cache_times
                .lock()
                .ok()
                .and_then(|times| times.get(key).copied())
                .is_some_and(|time| time.elapsed() < STATE_CACHE_TTL)
    }

    fn mark_cache_fresh(&self, key: String) {
        if let Ok(mut times) = self.state_cache_times.lock() {
            if times.len() >= MAX_STATE_CACHE_KEYS && !times.contains_key(&key) {
                if let Some(oldest) = times
                    .iter()
                    .min_by_key(|(_, time)| **time)
                    .map(|(key, _)| key.clone())
                {
                    times.remove(&oldest);
                }
            }
            times.insert(key, Instant::now());
        }
    }
    fn data_mode(&self) -> ServiceDataMode {
        if let Some(store) = self.index.query_store() {
            return if self.sync_status.public().state == "healthy"
                && store.publication_ready(&self.chain_key).unwrap_or(false)
            {
                ServiceDataMode::PostgresIndexed
            } else {
                ServiceDataMode::NotConfigured
            };
        }
        if self.data_mode == ServiceDataMode::MemoryIndexed {
            return ServiceDataMode::MemoryIndexed;
        }
        let poll_has_reconciled =
            self.sync_status.polling_enabled() && self.sync_status.public().state == "healthy";
        match self.index.summary(&self.chain_key) {
            Ok(summary) if poll_has_reconciled && summary.observed_height.is_some() => {
                ServiceDataMode::MemoryIndexed
            }
            _ => ServiceDataMode::NotConfigured,
        }
    }

    fn supports(&self, capability: &str) -> bool {
        match capability {
            "blocks" => self.descriptor.capabilities.blocks,
            "transactions" => self.descriptor.capabilities.transactions,
            "accounts" => self.descriptor.capabilities.accounts,
            "contracts" => self.descriptor.capabilities.contracts,
            "assets" => self.descriptor.capabilities.assets,
            "nfts" => self.descriptor.capabilities.nfts,
            "logs" => self.descriptor.capabilities.logs,
            "token_transfers" => self.descriptor.capabilities.token_transfers,
            "evm" => self.descriptor.capabilities.evm,
            "svm" => self.descriptor.capabilities.svm,
            "move" => self.descriptor.capabilities.r#move,
            "wasm" => self.descriptor.capabilities.wasm,
            "privacy" => self.descriptor.capabilities.privacy,
            "validators" => self.descriptor.capabilities.validators,
            _ => false,
        }
    }

    fn can_cache_through(&self, resource: &str, parts_len: usize) -> bool {
        self.source.is_some()
            && matches!(
                (resource, parts_len),
                ("address", 6)
                    | ("contract", 6)
                    | ("contract", 7)
                    | ("contract", 8)
                    | ("privacy", 6)
                    | ("search", 5)
            )
    }

    fn resolve_account(
        &self,
        address: &str,
    ) -> nuls_api_bridge::NativeResult<nuls_api_bridge::AccountView> {
        let address = self.canonical_address(address, None)?;
        let key = format!("account:{address}");
        match self
            .index
            .get_account(&self.chain_key, &address)
            .and_then(|account| {
                if self.cache_is_fresh(&key) {
                    Ok(account)
                } else {
                    Err(NativeServiceError::not_found("account snapshot expired"))
                }
            }) {
            Ok(account) => Ok(account),
            Err(error) if error.code == NativeErrorCode::NotFound => {
                let source = self.verified_source()?;
                let account = source.account(&address)?;
                self.index
                    .upsert_account(&self.chain_key, account.clone())?;
                self.mark_cache_fresh(key);
                Ok(account)
            }
            Err(error) => Err(error),
        }
    }

    fn resolve_contract_code(
        &self,
        address: &str,
    ) -> nuls_api_bridge::NativeResult<nuls_api_bridge::ContractCodeView> {
        let address = self.canonical_address(address, Some(AddressType::Contract))?;
        let key = format!("code:{address}");
        match self
            .index
            .get_contract_code(&self.chain_key, &address)
            .and_then(|code| {
                if self.cache_is_fresh(&key) {
                    Ok(code)
                } else {
                    Err(NativeServiceError::not_found("contract snapshot expired"))
                }
            }) {
            Ok(code) => Ok(code),
            Err(error) if error.code == NativeErrorCode::NotFound => {
                let source = self.verified_source()?;
                let code = source.contract_code(&address)?;
                self.index
                    .upsert_contract_code(&self.chain_key, code.clone())?;
                self.mark_cache_fresh(key);
                Ok(code)
            }
            Err(error) => Err(error),
        }
    }

    fn resolve_contract_storage(
        &self,
        address: &str,
        slot: &str,
    ) -> nuls_api_bridge::NativeResult<nuls_api_bridge::ContractStorageView> {
        let address = self.canonical_address(address, Some(AddressType::Contract))?;
        let key = format!("storage:{address}:{slot}");
        match self
            .index
            .get_contract_storage(&self.chain_key, &address, slot)
            .and_then(|storage| {
                if self.cache_is_fresh(&key) {
                    Ok(storage)
                } else {
                    Err(NativeServiceError::not_found("storage snapshot expired"))
                }
            }) {
            Ok(storage) => Ok(storage),
            Err(error) if error.code == NativeErrorCode::NotFound => {
                let source = self.verified_source()?;
                let storage = source.contract_storage(&address, slot)?;
                self.index
                    .upsert_contract_storage(&self.chain_key, storage.clone())?;
                self.mark_cache_fresh(key);
                Ok(storage)
            }
            Err(error) => Err(error),
        }
    }

    fn resolve_svm_account_data(
        &self,
        address: &str,
    ) -> nuls_api_bridge::NativeResult<nuls_api_bridge::SvmAccountDataView> {
        let address = self.canonical_address(address, Some(AddressType::Contract))?;
        self.verified_source()?.svm_account_data(&address)
    }

    fn resolve_contract_simulation(
        &self,
        address: &str,
        mut request: ContractSimulationRequest,
    ) -> nuls_api_bridge::NativeResult<nuls_api_bridge::ContractSimulationView> {
        let address = self.canonical_address(address, Some(AddressType::Contract))?;
        request.contract_address = address;
        request.validate()?;
        self.verified_source()?.contract_simulate(request)
    }

    fn resolve_consensus_status(
        &self,
    ) -> nuls_api_bridge::NativeResult<crate::PublicConsensusStatusDto> {
        let source = self.verified_source()?;
        Ok(public_consensus_status(
            &self.chain_key,
            source.consensus_status()?,
        ))
    }

    fn resolve_privacy_shielded_total(
        &self,
    ) -> nuls_api_bridge::NativeResult<crate::PublicPrivacyShieldedTotalDto> {
        let source = self.verified_source()?;
        Ok(public_privacy_shielded_total(
            &self.chain_key,
            source.privacy_shielded_total()?,
        ))
    }

    fn verified_source(&self) -> nuls_api_bridge::NativeResult<&crate::NulsApiHttpSource> {
        let source = self.source.as_ref().ok_or_else(not_configured)?;
        let chain_info = source.chain_info()?;
        if chain_info.api_version != crate::RAW_API_VERSION
            || chain_info.chain_id != self.expected_chain_id
        {
            return Err(NativeServiceError {
                code: NativeErrorCode::Unavailable,
                message: "private source identity is unavailable".to_owned(),
                requested_height: None,
                available_from: None,
                retryable: false,
            });
        }
        Ok(source)
    }

    fn canonical_address(
        &self,
        address: &str,
        expected_type: Option<AddressType>,
    ) -> nuls_api_bridge::NativeResult<String> {
        let address = normalized_nuls_address(address)?;
        let (chain_id, address_type) = nuls_address_metadata(&address).ok_or_else(|| {
            NativeServiceError::invalid_params(
                "address must be a checksummed 72-byte NULS V3 address",
            )
        })?;
        if self.expected_chain_id != 0 && chain_id != self.expected_chain_id {
            return Err(NativeServiceError::invalid_params(
                "address chain ID does not match the selected chain",
            ));
        }
        if let Some(expected_type) = expected_type {
            if address_type != expected_type {
                return Err(NativeServiceError::invalid_params(
                    "address type is not valid for this resource",
                ));
            }
        }
        Ok(address)
    }
}

fn resource_capability(resource: &str) -> Option<&'static str> {
    match resource {
        "blocks" | "block" => Some("blocks"),
        "transactions" | "tx" => Some("transactions"),
        "address" | "accounts" => Some("accounts"),
        "contract" | "contracts" => Some("contracts"),
        "asset" | "assets" | "erc20" | "erc20s" | "tokens" => Some("assets"),
        "nft" | "nfts" => Some("nfts"),
        "validator" | "validators" => Some("validators"),
        "privacy" => Some("privacy"),
        _ => None,
    }
}

fn erc20_asset_id(value: &str) -> Result<String, NativeServiceError> {
    if value.starts_with("vm-token:") {
        if value.split(':').count() >= 3 {
            return Ok(value.to_owned());
        }
        return Err(NativeServiceError::invalid_params(
            "VM token asset identifier is invalid",
        ));
    }
    let raw = value
        .strip_prefix("erc20:")
        .unwrap_or(value)
        .strip_prefix("0x")
        .unwrap_or_else(|| value.strip_prefix("erc20:0x").unwrap_or(value));
    if raw.len() != 40 || !raw.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(NativeServiceError::invalid_params(
            "ERC-20 asset identifier must contain a 20-byte contract address",
        ));
    }
    Ok(format!("erc20:0x{}", raw.to_ascii_lowercase()))
}

fn nft_asset_id(value: &str) -> Result<String, NativeServiceError> {
    if value.starts_with("nft:") {
        return Ok(value.to_owned());
    }
    let (contract, token_id) = value.rsplit_once(':').ok_or_else(|| {
        NativeServiceError::invalid_params("NFT identifier must contain contract and token ID")
    })?;
    let raw = contract.strip_prefix("0x").unwrap_or(contract);
    if raw.len() != 40 || !raw.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(NativeServiceError::invalid_params(
            "NFT identifier must contain a 20-byte contract address",
        ));
    }
    if token_id.is_empty() || !token_id.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(NativeServiceError::invalid_params(
            "NFT identifier token ID is invalid",
        ));
    }
    Ok(format!("nft:0x{}:{}", raw.to_ascii_lowercase(), token_id))
}

fn validate_vm_type_query(vm_type: &str) -> Result<(), NativeServiceError> {
    match vm_type {
        "evm" | "svm" | "move" | "wasm" => Ok(()),
        value
            if value.strip_prefix("custom:").is_some_and(|id| {
                !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_digit())
            }) =>
        {
            Ok(())
        }
        _ => Err(NativeServiceError::invalid_params(
            "vmType must be evm, svm, move, wasm, or custom:<id>",
        )),
    }
}

fn vm_capability(vm_type: &str) -> &'static str {
    match vm_type {
        "evm" => "evm",
        "svm" => "svm",
        "move" => "move",
        "wasm" => "wasm",
        _ => "contracts",
    }
}

fn chain_list(runtime: &ServiceRuntime) -> Value {
    Value::Array(
        runtime
            .chains
            .values()
            .map(|chain| {
                let mut value = serde_json::to_value(&chain.descriptor)
                    .expect("public chain descriptor is serializable");
                value["apiVersion"] = Value::String(API_VERSION.to_owned());
                value["dataMode"] = Value::String(chain.data_mode().as_str().to_owned());
                value["sync"] = serde_json::to_value(chain.sync_status.public())
                    .expect("public sync status is serializable");
                value
            })
            .collect(),
    )
}

fn prototype_descriptor(chain_key: &str) -> PublicChainDescriptor {
    PublicChainDescriptor {
        key: chain_key.to_owned(),
        name: chain_key.to_owned(),
        short_name: chain_key.to_owned(),
        chain_id: "unknown".to_owned(),
        currency: "NULS".to_owned(),
        schema_version: 1,
        adapter: "nuls-mars".to_owned(),
        finality_mode: "unknown".to_owned(),
        finality_depth: 0,
        capabilities: crate::ChainCapabilities {
            blocks: true,
            transactions: true,
            accounts: true,
            validators: false,
            consensus: true,
            contracts: true,
            assets: true,
            logs: false,
            token_transfers: false,
            nfts: true,
            evm: false,
            svm: false,
            r#move: false,
            wasm: false,
            privacy: false,
        },
    }
}

fn transaction_finality(
    chain: &RuntimeChain,
    transaction: &crate::IndexedTransaction,
) -> Option<crate::IndexFinality> {
    transaction
        .transaction
        .block_hash
        .as_deref()
        .and_then(|hash| chain.index.get_block(&transaction.chain_key, hash).ok())
        .map(|block| block.finality)
}

fn transaction_list_payload(
    chain: &RuntimeChain,
    request: &PageRequest,
    address: Option<&str>,
    contract: Option<&str>,
) -> Result<Value, RouteError> {
    if let Some(store) = chain.index.query_store() {
        let (page, finalities) =
            store.transaction_page_with_finalities(&chain.chain_key, request, address, contract)?;
        return Ok(json!(public_transaction_page(page, |transaction| {
            transaction
                .transaction
                .block_hash
                .as_ref()
                .and_then(|hash| finalities.get(hash))
                .copied()
        })));
    }
    let page = match (address, contract) {
        (Some(address), _) => {
            chain
                .index
                .list_account_transactions(&chain.chain_key, address, request)?
        }
        (_, Some(contract)) => {
            chain
                .index
                .list_contract_transactions(&chain.chain_key, contract, request)?
        }
        _ => chain.index.list_transactions(&chain.chain_key, request)?,
    };
    Ok(json!(public_transaction_page(page, |transaction| {
        transaction_finality(chain, transaction)
    })))
}

fn not_configured() -> NativeServiceError {
    NativeServiceError {
        code: NativeErrorCode::Unavailable,
        message: "No private ingestion source is configured for this chain.".to_owned(),
        requested_height: None,
        available_from: None,
        retryable: false,
    }
}

fn envelope(data: Value) -> Value {
    json!({ "data": data })
}

fn response(status: u16, body: Value) -> PublicHttpResponse {
    PublicHttpResponse {
        status,
        body: body.to_string(),
    }
}

fn public_error(error: NativeServiceError) -> PublicHttpResponse {
    let (status, kind) = match error.code {
        NativeErrorCode::InvalidParams => (400, "invalid_input"),
        NativeErrorCode::NotFound => (404, "not_found"),
        NativeErrorCode::HistoryPruned => (410, "history_pruned"),
        NativeErrorCode::Unavailable | NativeErrorCode::Unauthorized => {
            (503, "upstream_unavailable")
        }
        NativeErrorCode::Conflict => (409, "conflict"),
        NativeErrorCode::RateLimited => (429, "rate_limited"),
        NativeErrorCode::Internal => (500, "internal"),
    };
    let mut details = serde_json::Map::new();
    if let Some(available_from) = error.available_from {
        details.insert("earliestAvailable".to_owned(), json!(available_from));
    }
    if error.retryable {
        details.insert("retryable".to_owned(), Value::Bool(true));
    }
    response(
        status,
        json!({
            "error": {
                "kind": kind,
                "message": error.message,
                "details": details
            }
        }),
    )
}

fn unsupported_response(capability: &str) -> PublicHttpResponse {
    response(
        422,
        json!({
            "error": {
                "kind": "unsupported",
                "message": "This capability is not enabled for the selected chain.",
                "details": { "capability": capability }
            }
        }),
    )
}

fn unsupported_readiness_response() -> PublicHttpResponse {
    response(
        503,
        json!({
            "error": {
                "kind": "upstream_unavailable",
                "message": "All registered chains are not ready for browser data traffic.",
                "details": { "retryable": false }
            }
        }),
    )
}

struct PublicRequest {
    path: String,
    query: Vec<(String, String)>,
}

fn percent_decode(value: &str, plus_as_space: bool) -> Result<String, ()> {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' => {
                if index + 2 >= bytes.len() {
                    return Err(());
                }
                let high = hex_nibble(bytes[index + 1]).ok_or(())?;
                let low = hex_nibble(bytes[index + 2]).ok_or(())?;
                decoded.push((high << 4) | low);
                index += 3;
            }
            b'+' if plus_as_space => {
                decoded.push(b' ');
                index += 1;
            }
            byte => {
                decoded.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(decoded).map_err(|_| ())
}

fn hex_nibble(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

fn decode_path(value: &str) -> Result<String, ()> {
    // Decode path identifiers for standards-compliant clients, but do not
    // allow an escaped slash to change the route segment structure.
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return Err(());
            }
            let high = hex_nibble(bytes[index + 1]).ok_or(())?;
            let low = hex_nibble(bytes[index + 2]).ok_or(())?;
            let decoded = (high << 4) | low;
            if matches!(decoded, b'/' | b'?' | b'#' | b'\\' | 0..=31) {
                return Err(());
            }
            index += 3;
        } else {
            index += 1;
        }
    }
    percent_decode(value, false)
}

impl PublicRequest {
    fn parse(target: &str) -> Result<Self, ()> {
        if !target.starts_with('/') || target.len() > 4 * 1024 || target.contains(['\r', '\n', '#'])
        {
            return Err(());
        }
        let (raw_path, raw_query) = target.split_once('?').unwrap_or((target, ""));
        let path = decode_path(raw_path)?;
        if path.contains("//") {
            return Err(());
        }
        let query = if raw_query.is_empty() {
            Vec::new()
        } else {
            raw_query
                .split('&')
                .map(|pair| pair.split_once('=').ok_or(()))
                .collect::<Result<Vec<_>, _>>()?
                .into_iter()
                .map(|(key, value)| Ok((percent_decode(key, true)?, percent_decode(value, true)?)))
                .collect::<Result<Vec<_>, ()>>()?
        };
        Ok(Self { path, query })
    }

    fn page_request(&self) -> Result<PageRequest, NativeServiceError> {
        let mut limit = DEFAULT_PAGE_LIMIT;
        let mut cursor = None;
        for (key, value) in &self.query {
            match key.as_str() {
                "limit" if cursor.is_none() => {
                    limit = value.parse::<u32>().map_err(|_| {
                        NativeServiceError::invalid_params(
                            "limit must be an integer between 1 and 100",
                        )
                    })?;
                }
                "cursor" if cursor.is_none() => cursor = Some(value.clone()),
                _ => {
                    return Err(NativeServiceError::invalid_params(
                        "query parameter is unsupported or repeated",
                    ))
                }
            }
        }
        let request = PageRequest { limit, cursor };
        request.validate()?;
        Ok(request)
    }

    fn contract_page_request(&self) -> Result<(PageRequest, Option<String>), NativeServiceError> {
        let mut limit = DEFAULT_PAGE_LIMIT;
        let mut cursor = None;
        let mut vm_type = None;
        for (key, value) in &self.query {
            match key.as_str() {
                "limit" if cursor.is_none() => {
                    limit = value.parse::<u32>().map_err(|_| {
                        NativeServiceError::invalid_params(
                            "limit must be an integer between 1 and 100",
                        )
                    })?;
                }
                "cursor" if cursor.is_none() => cursor = Some(value.clone()),
                "vmType" if vm_type.is_none() => vm_type = Some(value.to_ascii_lowercase()),
                _ => {
                    return Err(NativeServiceError::invalid_params(
                        "query parameter is unsupported or repeated",
                    ))
                }
            }
        }
        let request = PageRequest { limit, cursor };
        request.validate()?;
        if let Some(vm_type) = vm_type.as_deref() {
            validate_vm_type_query(vm_type)?;
        }
        Ok((request, vm_type))
    }

    fn contract_simulation_request(
        &self,
        address: &str,
    ) -> Result<ContractSimulationRequest, NativeServiceError> {
        let mut input_hex = String::new();
        let mut caller_address = None;
        let mut gas_limit = 5_000_000;
        let mut input_seen = false;
        let mut caller_seen = false;
        let mut gas_seen = false;
        for (key, value) in &self.query {
            match key.as_str() {
                "input" if !input_seen => {
                    input_hex = value.clone();
                    input_seen = true;
                }
                "caller" if !caller_seen => {
                    caller_address = (!value.is_empty()).then(|| value.clone());
                    caller_seen = true;
                }
                "gasLimit" if !gas_seen => {
                    gas_limit = value.parse::<u64>().map_err(|_| {
                        NativeServiceError::invalid_params("gasLimit must be an integer")
                    })?;
                    gas_seen = true;
                }
                _ => {
                    return Err(NativeServiceError::invalid_params(
                        "simulation query supports input, caller and gasLimit only",
                    ))
                }
            }
        }
        let request = ContractSimulationRequest {
            contract_address: address.to_owned(),
            caller_address,
            input_hex,
            gas_limit,

            ..ContractSimulationRequest::default()
        };
        request.validate()?;
        Ok(request)
    }

    fn require_no_query(&self) -> Result<(), NativeServiceError> {
        if self.query.is_empty() {
            Ok(())
        } else {
            Err(NativeServiceError::invalid_params(
                "query parameters are not supported for this resource",
            ))
        }
    }

    fn required_query(&self, expected_key: &str) -> Result<&str, NativeServiceError> {
        let mut result = None;
        for (key, value) in &self.query {
            if key != expected_key || result.replace(value.as_str()).is_some() {
                return Err(NativeServiceError::invalid_params(
                    "query parameter is unsupported or repeated",
                ));
            }
        }
        result.filter(|value| !value.is_empty()).ok_or_else(|| {
            NativeServiceError::invalid_params("required query parameter is missing")
        })
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    use nuls_api_bridge::{
        AccountView, BlockHeaderView, BlockView, ContractCodeView, TransactionView,
    };
    use nuls_core::{Address, AddressType, ChainId, CryptoSuite};

    use super::*;
    use crate::{ChainManifest, IndexFinality};

    fn manifest(key: &str, chain_id: u16) -> ChainManifest {
        serde_json::from_value(json!({
            "schemaVersion": 1,
            "key": key,
            "adapter": "nuls-mars",
            "identity": {
                "expectedChainId": chain_id,
                "displayName": format!("{key} display"),
                "shortName": key,
                "nativeAsset": { "symbol": "NULS", "decimals": 12 }
            },
            "endpoints": { "apiBaseUrlEnv": "CHAIN_NULS_API_URL" },
            "finality": { "mode": "confirmations", "confirmations": 6 },
            "capabilities": {
                "blocks": true,
                "transactions": true,
                "accounts": true,
                "contracts": false
            }
        }))
        .unwrap()
    }

    fn test_address(chain_id: u16, address_type: AddressType, seed: &[u8]) -> String {
        Address::from_public_key(
            ChainId::new(chain_id).unwrap(),
            address_type,
            CryptoSuite::Ed25519,
            seed,
        )
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
    }

    fn account_address(chain_id: u16) -> String {
        test_address(chain_id, AddressType::External, b"nuls-service-api/account")
    }

    fn contract_address(chain_id: u16) -> String {
        test_address(
            chain_id,
            AddressType::Contract,
            b"nuls-service-api/contract",
        )
    }

    fn indexed_runtime() -> ServiceRuntime {
        let index = Arc::new(CanonicalIndex::default());
        let account_address = account_address(2);
        let contract_address = contract_address(2);
        let block = BlockView {
            header: BlockHeaderView {
                hash: "aa".to_owned(),
                parent_hash: "00".to_owned(),
                state_root: "00".repeat(32),
                merkle_root: "11".repeat(32),
                height: 7,
                time: 7,
                transaction_count: 1,
            },
            body_available: true,
            transaction_hashes: vec!["10".to_owned()],
            transactions: Some(vec![TransactionView {
                hash: "10".to_owned(),
                transaction_type: 1,
                timestamp: 7,
                size_bytes: 42,
                block_hash: None,
                block_height: None,
                coinbase: Some(nuls_api_bridge::CoinbaseRewardView {
                    height: 7,
                    unlock_height: 1_007,
                    total_amount: "158548188310".to_owned(),
                    outputs: vec![nuls_api_bridge::CoinbaseOutputView {
                        address: account_address.clone(),
                        amount: "158548188310".to_owned(),
                    }],
                }),
                inputs: Vec::new(),
                outputs: vec![nuls_api_bridge::TransactionCoinView {
                    address: account_address.clone(),
                    amount: "158548188310".to_owned(),
                }],
                contract_address: None,
                vm_type: None,
                contract_input: None,
            }]),
        };
        index
            .insert_block("mars-testnet", block, IndexFinality::Safe)
            .unwrap();
        index
            .upsert_account(
                "mars-testnet",
                AccountView {
                    address: account_address,
                    available: "1".to_owned(),
                    frozen: "0".to_owned(),
                    locked_coinbase: "158548188310".to_owned(),
                    total: "158548188311".to_owned(),
                    nonce: 0,
                },
            )
            .unwrap();
        index
            .upsert_contract_code(
                "mars-testnet",
                ContractCodeView {
                    address: contract_address,
                    code_hex: "6000".to_owned(),
                    vm_type: Some("evm".to_owned()),
                },
            )
            .unwrap();
        index
            .upsert_native_asset("mars-testnet", 2, "NULS", 12)
            .unwrap();
        ServiceRuntime::new("mars-testnet", index, ServiceDataMode::MemoryIndexed).unwrap()
    }

    #[test]
    fn data_status_distinguishes_legacy_memory_without_querying_the_private_source() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let private_origin = format!("http://{}", listener.local_addr().unwrap());
        let mut runtime = indexed_runtime();
        runtime.chains.get_mut("mars-testnet").unwrap().source =
            Some(crate::NulsApiHttpSource::new(&private_origin, None).unwrap());
        let response =
            route_public_request(&runtime, "GET", "/api/v1/chains/mars-testnet/data-status");
        assert_eq!(response.status, 200);
        let body: Value = serde_json::from_str(&response.body).unwrap();
        let data = &body["data"];
        assert_eq!(data["fullHistoryVerified"], false);
        assert_eq!(data["historyAudit"], "not_verified");
        assert_eq!(data["storage"]["mode"], "legacy_memory_index");
        assert_eq!(data["storage"]["durableQueries"], false);
        assert!(data["storage"]["legacySnapshotRole"]
            .as_str()
            .unwrap()
            .contains("if_configured"));
        assert_eq!(data["assetReconciliation"]["state"], "not_configured");
        assert!(data["assetReconciliation"]["sourceHeight"].is_null());
        assert_eq!(data["assetReconciliation"]["proofVerified"], false);
        assert!(!response.body.contains(&private_origin));
        assert!(
            matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
        );
    }

    #[test]
    fn data_status_without_an_index_never_invents_a_reconciliation_or_complete_history() {
        let runtime = ServiceRuntime::unconfigured("mars-testnet").unwrap();
        let response =
            route_public_request(&runtime, "GET", "/api/v1/chains/mars-testnet/data-status");
        assert_eq!(response.status, 200);
        let body: Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(body["data"]["indexedBlocks"], "0");
        assert_eq!(body["data"]["indexedTransactions"], "0");
        assert_eq!(body["data"]["fullHistoryVerified"], false);
        assert!(body["data"]["assetReconciliation"]["observedAtUnixSeconds"].is_null());
        assert_eq!(
            route_public_request(
                &runtime,
                "GET",
                "/api/v1/chains/mars-testnet/data-status?refresh=true",
            )
            .status,
            400,
        );
    }

    fn durable_data_status(report: Option<&crate::asset_runtime::AssetRuntimeReport>) -> Value {
        data_status_payload(
            "mars-testnet",
            ChainSyncStatus::new(false).public(),
            crate::ChainIndexSummary {
                observed_height: Some(u64::MAX),
                safe_height: None,
                finalized_height: None,
                canonical_block_count: 2,
                canonical_transaction_count: 3,
            },
            true,
            false,
            report,
        )
    }

    fn stored_runtime_report() -> crate::asset_runtime::AssetRuntimeReport {
        serde_json::from_value(json!({
            "chainKey": "mars-testnet",
            "sourceHeight": u64::MAX.to_string(),
            "indexedHeight": u64::MAX.to_string(),
            "indexedGeneration": i64::MAX,
            "blockHash": "aa".repeat(32),
            "verificationScope": crate::asset_runtime::VERIFICATION_SCOPE,
            "observedAt": 1_700_000_000_u64,
            "sourceFence": true,
            "stale": false,
            "assetsTruncated": true,
            "vms": { "svm": { "verified": true, "comparedAssets": 1, "mismatchCount": 0 } },
            "assets": [],
            "unsupported": ["private_source_detail_must_not_be_in_summary"]
        }))
        .unwrap()
    }

    #[test]
    fn durable_data_status_reports_adapters_not_generic_standards_or_completed_audits() {
        let data = durable_data_status(None);
        assert_eq!(data["storage"]["mode"], "durable_query_store");
        assert_eq!(data["storage"]["durableQueries"], true);
        assert_eq!(data["storage"]["canonicalReadSource"], "postgresql_rows");
        assert_eq!(data["assetReconciliation"]["state"], "not_observed");
        assert_eq!(
            data["assetReconciliation"]["source"],
            "persisted_sql_last_report"
        );
        assert!(data["assetReconciliation"]["vms"].is_null());
        for dimension in ["svmTokens", "moveTokens", "wasmTokens"] {
            let description = data["dimensions"][dimension].as_str().unwrap();
            assert!(description.contains("code-bound allowlisted implementation effects"));
            assert!(description.contains("unverified"));
        }
        assert_eq!(data["fullHistoryVerified"], false);
        assert_eq!(data["genericVmStandardsVerified"], false);
    }

    #[test]
    fn persisted_runtime_summary_is_exact_tip_fenced_not_a_crypto_or_full_history_proof() {
        let mut report = stored_runtime_report();
        let data = durable_data_status(Some(&report));
        let summary = &data["assetReconciliation"];
        assert_eq!(summary["state"], "available");
        assert_eq!(summary["verificationScope"], "current_state_tip_fenced");
        assert_eq!(summary["sourceHeight"], u64::MAX.to_string());
        assert_eq!(summary["indexedHeight"], u64::MAX.to_string());
        assert_eq!(summary["indexedGeneration"], i64::MAX.to_string());
        assert_eq!(summary["observedAtUnixSeconds"], "1700000000");
        assert_eq!(summary["assetsTruncated"], true);
        assert_eq!(summary["vms"]["svm"]["verified"], true);
        assert_eq!(summary["proofVerified"], false);
        assert_eq!(data["fullHistoryVerified"], false);
        assert_eq!(data["genericVmStandardsVerified"], false);
        assert!(!data.to_string().contains("private_source_detail"));

        // last_report invalidates the VM result before it reaches this mapper.
        report.vms.get_mut("svm").unwrap().verified = false;
        report.source_fence = false;
        assert_eq!(
            durable_data_status(Some(&report))["assetReconciliation"]["state"],
            "invalidated"
        );
        report.stale = true;
        let stale = durable_data_status(Some(&report));
        assert_eq!(stale["assetReconciliation"]["state"], "stale");
        assert_eq!(
            stale["assetReconciliation"]["vms"]["svm"]["verified"],
            false
        );
        assert_eq!(stale["fullHistoryVerified"], false);
    }

    #[test]
    fn unconfigured_routes_are_explicit_and_do_not_fabricate_empty_chain_data() {
        let runtime = ServiceRuntime::unconfigured("mars-testnet").unwrap();
        let response = route_public_request(&runtime, "GET", "/api/v1/chains/mars-testnet/blocks");
        assert_eq!(response.status, 503);
        assert!(response.body.contains("upstream_unavailable"));
        assert!(!response.body.contains("127.0.0.1"));
        let health = route_public_request(&runtime, "GET", "/api/v1/health");
        assert_eq!(health.status, 200);
        assert!(health.body.contains("not_configured"));
        assert!(health.body.contains("degraded"));
        assert!(health.body.contains("not_polling"));
        assert!(health.body.contains("pollingEnabled"));
        assert!(!health.body.contains("\"data\""));
        let ready = route_public_request(&runtime, "GET", "/api/v1/ready");
        assert_eq!(ready.status, 503);
        let chains = route_public_request(&runtime, "GET", "/api/v1/chains");
        assert_eq!(chains.status, 200);
        assert!(chains.body.starts_with("{\"data\":["));
    }

    #[test]
    fn recovered_snapshot_is_not_public_until_the_current_poller_reconciles_it() {
        let index = Arc::new(CanonicalIndex::default());
        index
            .insert_block(
                "mars-testnet",
                BlockView {
                    header: BlockHeaderView {
                        hash: "aa".to_owned(),
                        parent_hash: "00".to_owned(),
                        state_root: "00".repeat(32),
                        merkle_root: "11".repeat(32),
                        height: 1,
                        time: 1,
                        transaction_count: 0,
                    },
                    body_available: true,
                    transaction_hashes: Vec::new(),
                    transactions: Some(Vec::new()),
                },
                IndexFinality::Observed,
            )
            .unwrap();
        let runtime = ServiceRuntime::from_registrations(vec![ServiceChainRegistration {
            manifest: manifest("mars-testnet", 2),
            index,
            // A restored crash-recovery snapshot must keep this value until a
            // successful poll in this process has revalidated its source.
            data_mode: ServiceDataMode::NotConfigured,
            sync_status: Arc::new(ChainSyncStatus::new(true)),
            source: None,
        }])
        .unwrap();

        for target in [
            "/api/v1/chains/mars-testnet/blocks",
            "/api/v1/chains/mars-testnet/dashboard",
            "/api/v1/chains/mars-testnet/search?q=1",
            "/api/v1/ready",
        ] {
            let response = route_public_request(&runtime, "GET", target);
            assert_eq!(response.status, 503, "{target}");
        }
    }

    #[test]
    fn indexed_routes_are_chain_scoped_keyset_backed_and_browser_enveloped() {
        let runtime = indexed_runtime();
        let account_address = account_address(2);
        let blocks = route_public_request(
            &runtime,
            "GET",
            "/api/v1/chains/mars-testnet/blocks?limit=1",
        );
        assert_eq!(blocks.status, 200);
        assert!(blocks.body.contains("\"data\""));
        assert!(blocks.body.contains("\"height\":\"7\""));
        assert!(blocks.body.contains("\"provenance\""));
        assert!(blocks.body.contains("\"coinbase\""));
        assert!(blocks.body.contains("\"unlockHeight\":\"1007\""));
        assert!(!blocks.body.contains("\"block\":{\"header\""));
        let block = route_public_request(&runtime, "GET", "/api/v1/chains/mars-testnet/block/7");
        assert_eq!(block.status, 200);
        assert!(block.body.contains("0xaa"));
        let encoded_asset = route_public_request(
            &runtime,
            "GET",
            "/api/v1/chains/mars-testnet/asset/native%3A2%3A0",
        );
        assert_eq!(encoded_asset.status, 200);
        assert!(encoded_asset.body.contains("native:2:0"));
        let transaction =
            route_public_request(&runtime, "GET", "/api/v1/chains/mars-testnet/tx/10");
        assert_eq!(transaction.status, 200);
        assert!(transaction
            .body
            .contains("\"totalAmount\":\"158548188310\""));
        let dashboard =
            route_public_request(&runtime, "GET", "/api/v1/chains/mars-testnet/dashboard");
        assert_eq!(dashboard.status, 200);
        assert!(dashboard.body.contains("Observed height"));
        assert!(dashboard.body.contains("Indexed transactions"));
        assert!(dashboard.body.contains("latestBlocks"));
        assert!(dashboard.body.contains("\"sync\""));
        let block_search =
            route_public_request(&runtime, "GET", "/api/v1/chains/mars-testnet/search?q=7");
        assert_eq!(block_search.status, 200);
        assert!(block_search.body.contains("block height"));
        let asset_search =
            route_public_request(&runtime, "GET", "/api/v1/chains/mars-testnet/search?q=2-0");
        assert_eq!(asset_search.status, 200);
        assert!(asset_search.body.contains("asset identifier"));
        assert!(asset_search.body.contains("native:2:0"));
        let transaction_search =
            route_public_request(&runtime, "GET", "/api/v1/chains/mars-testnet/search?q=0x10");
        assert_eq!(transaction_search.status, 400);
        let account_search = route_public_request(
            &runtime,
            "GET",
            &format!("/api/v1/chains/mars-testnet/search?q={account_address}"),
        );
        assert_eq!(account_search.status, 200);
        assert!(account_search.body.contains("native address"));
        let accounts =
            route_public_request(&runtime, "GET", "/api/v1/chains/mars-testnet/accounts");
        assert_eq!(accounts.status, 200);
        assert!(accounts.body.contains(&account_address));
        assert!(accounts
            .body
            .contains("\"lockedCoinbase\":\"158548188310\""));
        assert!(accounts.body.contains("unanchored"));
        let wrong_chain =
            route_public_request(&runtime, "GET", "/api/v1/chains/mars-devnet/blocks");
        assert_eq!(wrong_chain.status, 404);
        let ready = route_public_request(&runtime, "GET", "/api/v1/ready");
        assert_eq!(ready.status, 200);
    }

    #[test]
    fn invalid_or_unsupported_requests_have_safe_public_errors() {
        let runtime = indexed_runtime();
        let invalid = route_public_request(
            &runtime,
            "GET",
            "/api/v1/chains/mars-testnet/blocks?limit=0",
        );
        assert_eq!(invalid.status, 400);
        assert!(invalid.body.contains("invalid_input"));
        let method = route_public_request(&runtime, "POST", "/api/v1/chains/mars-testnet/blocks");
        assert_eq!(method.status, 405);
        let route = route_public_request(&runtime, "GET", "/api/v1/chains/mars-testnet/validators");
        assert_eq!(route.status, 422);
        assert!(route.body.contains("unsupported"));
        let unsupported_vm = route_public_request(
            &runtime,
            "GET",
            "/api/v1/chains/mars-testnet/contracts?vmType=move",
        );
        assert_eq!(unsupported_vm.status, 422);
        let invalid_vm = route_public_request(
            &runtime,
            "GET",
            "/api/v1/chains/mars-testnet/contracts?vmType=unknown",
        );
        assert_eq!(invalid_vm.status, 400);
    }

    #[test]
    fn public_requests_decode_asset_path_keys_and_query_values() {
        let request = PublicRequest::parse(
            "/api/v1/chains/mars-testnet/asset/native%3A2%3A0?cursor=next%3Apage",
        )
        .unwrap();
        assert_eq!(request.path, "/api/v1/chains/mars-testnet/asset/native:2:0");
        assert_eq!(
            request.query,
            vec![("cursor".to_owned(), "next:page".to_owned())]
        );

        assert!(PublicRequest::parse("/api/v1/chains/mars-testnet/asset/native%2F2%3A0").is_err());
    }

    #[test]
    fn manifest_runtime_keeps_each_chain_registered_and_scoped() {
        let runtime = ServiceRuntime::from_manifests(vec![
            manifest("mars-testnet", 2),
            manifest("partner-mars", 7011),
        ])
        .unwrap();
        let chains = route_public_request(&runtime, "GET", "/api/v1/chains");
        assert_eq!(chains.status, 200);
        assert!(chains.body.contains("mars-testnet"));
        assert!(chains.body.contains("partner-mars"));
        assert!(chains.body.contains("\"sync\""));
        assert!(!chains.body.contains("CHAIN_NULS_API_URL"));
        let registered =
            route_public_request(&runtime, "GET", "/api/v1/chains/partner-mars/blocks");
        assert_eq!(registered.status, 503);
        let unsupported = route_public_request(
            &runtime,
            "GET",
            &format!(
                "/api/v1/chains/partner-mars/contract/{}",
                contract_address(7011)
            ),
        );
        assert_eq!(unsupported.status, 422);
        assert!(unsupported.body.contains("unsupported"));
        let unknown =
            route_public_request(&runtime, "GET", "/api/v1/chains/unregistered-mars/blocks");
        assert_eq!(unknown.status, 404);
    }

    #[test]
    fn runtime_becomes_ready_after_a_poller_populates_an_initially_unconfigured_index() {
        let index = Arc::new(CanonicalIndex::default());
        let status = Arc::new(ChainSyncStatus::new(true));
        let runtime = ServiceRuntime::from_registrations(vec![ServiceChainRegistration {
            manifest: manifest("mars-testnet", 2),
            index: Arc::clone(&index),
            data_mode: ServiceDataMode::NotConfigured,
            sync_status: Arc::clone(&status),
            source: None,
        }])
        .unwrap();
        let before = route_public_request(&runtime, "GET", "/api/v1/ready");
        assert_eq!(before.status, 503);

        let block = BlockView {
            header: BlockHeaderView {
                hash: "aa".to_owned(),
                parent_hash: "00".to_owned(),
                state_root: "00".repeat(32),
                merkle_root: "11".repeat(32),
                height: 1,
                time: 1,
                transaction_count: 0,
            },
            body_available: true,
            transaction_hashes: Vec::new(),
            transactions: Some(Vec::new()),
        };
        index
            .insert_block("mars-testnet", block, IndexFinality::Observed)
            .unwrap();

        let still_starting = route_public_request(&runtime, "GET", "/api/v1/ready");
        assert_eq!(still_starting.status, 503);
        status.record_success(1, "aa", Some(1));
        let ready = route_public_request(&runtime, "GET", "/api/v1/ready");
        assert_eq!(ready.status, 200);
        let chains = route_public_request(&runtime, "GET", "/api/v1/chains");
        assert!(chains.body.contains("memory_indexed"));
    }

    #[test]
    fn health_is_degraded_when_a_polling_chain_reports_a_failure() {
        let status = Arc::new(ChainSyncStatus::new(true));
        status.record_failure();
        let runtime = ServiceRuntime::from_registrations(vec![ServiceChainRegistration {
            manifest: manifest("mars-testnet", 2),
            index: Arc::new(CanonicalIndex::default()),
            data_mode: ServiceDataMode::NotConfigured,
            sync_status: status,
            source: None,
        }])
        .unwrap();
        let health = route_public_request(&runtime, "GET", "/api/v1/health");
        assert_eq!(health.status, 200);
        assert!(health.body.contains("\"status\":\"degraded\""));
        assert!(health.body.contains("\"consecutiveFailures\":\"1\""));
        assert!(!health.body.contains("private nuls-api"));
    }

    #[test]
    fn exact_account_reads_can_cache_through_a_verified_private_source() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let listener_address = listener.local_addr().unwrap();
        let account_address = account_address(2);
        let expected_account_path = "/v1/native/jsonrpc".to_owned();
        let returned_account_address = account_address.clone();
        let server = thread::spawn(move || {
            for expected_path in ["/v1/chain".to_owned(), expected_account_path] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = [0_u8; 2048];
                let length = stream.read(&mut request).unwrap();
                let request = std::str::from_utf8(&request[..length]).unwrap();
                let method = if expected_path == "/v1/chain" {
                    "GET"
                } else {
                    "POST"
                };
                assert!(request.starts_with(&format!("{method} {expected_path} HTTP/1.1")));
                let body = if expected_path == "/v1/chain" {
                    json!({
                        "api_version": crate::RAW_API_VERSION,
                        "chain_id": 2,
                        "best_height": 0,
                        "best_hash": "00",
                        "consensus_confirmed_height": 0,
                        "network_confirmed_height": 0,
                        "execution_light": false
                    })
                } else {
                    assert!(request.contains("nuls_v1_account"));
                    json!({
                      "jsonrpc": "2.0", "id": 1, "result": {
                        "address": returned_account_address.clone(),
                        "available": "7",
                        "frozen": "0",
                        "total": "7",
                        "nonce": 1
                      }
                    })
                }
                .to_string();
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(response.as_bytes()).unwrap();
            }
        });
        let index = Arc::new(CanonicalIndex::default());
        let runtime = ServiceRuntime::from_registrations(vec![ServiceChainRegistration {
            manifest: manifest("mars-testnet", 2),
            index: Arc::clone(&index),
            data_mode: ServiceDataMode::NotConfigured,
            sync_status: Arc::new(ChainSyncStatus::new(false)),
            source: Some(
                crate::NulsApiHttpSource::new(&format!("http://{listener_address}"), None).unwrap(),
            ),
        }])
        .unwrap();

        let response = route_public_request(
            &runtime,
            "GET",
            &format!("/api/v1/chains/mars-testnet/address/{account_address}"),
        );
        assert_eq!(response.status, 200);
        assert!(response.body.contains("unanchored"));
        assert!(response.body.contains("\"nonce\":\"1\""));
        assert_eq!(
            index
                .get_account("mars-testnet", &account_address)
                .unwrap()
                .total,
            "7"
        );
        let search = route_public_request(
            &runtime,
            "GET",
            &format!("/api/v1/chains/mars-testnet/search?q={account_address}"),
        );
        assert_eq!(search.status, 200);
        assert!(search.body.contains("native address"));
        server.join().unwrap();
    }
}
