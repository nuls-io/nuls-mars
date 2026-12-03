//! Private, bounded current-state reconciliation. HTTP reads only `last_report`.
//!
//! A stable source tip is a fence around latest-state reads, NOT a historical
//! state pin or a cryptographic proof. Registry code evidence, event-derived
//! balances, and current observations are distinct. Normal observation/HTTP
//! paths never change effects, balances, holder counters, or event supply.
//! The explicit one-shot historical replay uses the transactional asset
//! projector for attested custom effects only; it never clears coverage flags.
//!
//! Main calls `refresh_if_due` from its background ingestion/polling worker.
//! There are no detached threads, new connections, credentials, deployment
//! actions, persistent DDL, or unbounded holder/history hydration here.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nuls_api_bridge::{
    ChainInfo, ContractCodeView, ContractSimulationRequest, NativeErrorCode, NativeResult,
    NativeServiceError, TransactionView,
};
use nuls_core::{Address, AddressType};
use postgres::GenericClient;
use serde::{Deserialize, Serialize};

use crate::asset_effects::{
    self, AssetEffectsConfig, AssetImplementation, CodeEvidence, DeploymentIdentity,
    ImplementationCapabilities, PrivateRuntimeProbe, RuntimeProbeOperation,
};
use crate::{PgQueryStore, RawChainSource, TokenDeclaration};

pub const REFRESH_SECONDS: u64 = 60;
pub const MAX_REPORT_AGE_SECONDS: u64 = 300;
pub const MAX_ASSETS: usize = 16;
pub const MAX_HOLDERS: usize = 64;
pub const VERIFICATION_SCOPE: &str = "current_state_tip_fenced";
const REPORT_KEY: &str = "__current_state_tip_fenced__";
const MAX_CODE_BYTES: usize = 1024 * 1024;
const MAX_REPORT_BYTES: usize = 1024 * 1024;
const MAX_CREATION_BYTES: usize = 3 * 1024 * 1024;
const HISTORY_PAGE_BLOCKS: usize = 32;
const HISTORY_PASS_BLOCKS: usize = 512;
const HISTORY_RECORD_BYTES: usize = 32 * 1024 * 1024;
const CATALOG_CANDIDATES: u32 = 32;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AssetValue {
    pub field: String,
    pub address: Option<String>,
    /// None is unknown/unobserved, never a fabricated zero.
    pub indexed: Option<String>,
    pub runtime: Option<String>,
    pub matches: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AssetRuntimeEvidence {
    pub asset_id: Option<String>,
    pub vm_type: String,
    pub contract: String,
    pub execution_address: Option<String>,
    pub implementation_id: Option<String>,
    pub standard: String,
    pub standard_compliance_verified: bool,
    pub historical_code_verified: bool,
    pub historical_coverage_complete: bool,
    pub receipt_coverage_complete: bool,
    pub holder_window_complete: bool,
    pub current_state_observed: bool,
    pub verified: bool,
    pub partial: bool,
    pub compared_holders: usize,
    pub mismatch_count: usize,
    /// Legacy Move has no runtime totalSupply: its sum is explicitly observed.
    pub runtime_supply_kind: Option<String>,
    pub capabilities: Option<ImplementationCapabilities>,
    pub unsupported: Vec<String>,
    pub values: Vec<AssetValue>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VmRuntimeVerification {
    pub verified: bool,
    pub compared_assets: usize,
    pub mismatch_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AssetRuntimeReport {
    pub chain_key: String,
    #[serde(with = "height_string")]
    pub source_height: u64,
    #[serde(with = "optional_height_string")]
    pub indexed_height: Option<u64>,
    #[serde(default)]
    pub indexed_generation: i64,
    pub block_hash: String,
    pub verification_scope: String,
    /// Unix seconds; SQL observed_at independently controls freshness.
    pub observed_at: u64,
    pub source_fence: bool,
    pub stale: bool,
    pub assets_truncated: bool,
    pub vms: BTreeMap<String, VmRuntimeVerification>,
    pub assets: Vec<AssetRuntimeEvidence>,
    pub unsupported: Vec<String>,
}

pub type RuntimeVerificationReport = AssetRuntimeReport;

mod height_string {
    use serde::{Deserialize, Deserializer, Serializer};
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Height {
        String(String),
        Number(u64),
    }
    pub fn serialize<S: Serializer>(height: &u64, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&height.to_string())
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        match Height::deserialize(deserializer)? {
            Height::Number(n) => Ok(n),
            Height::String(s) => s.parse().map_err(serde::de::Error::custom),
        }
    }
}
mod optional_height_string {
    use serde::{Deserialize, Deserializer, Serializer};
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Height {
        String(String),
        Number(u64),
    }
    pub fn serialize<S: Serializer>(
        height: &Option<u64>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match height {
            Some(height) => serializer.serialize_some(&height.to_string()),
            None => serializer.serialize_none(),
        }
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<u64>, D::Error> {
        Option::<Height>::deserialize(deserializer)?
            .map(|h| match h {
                Height::Number(n) => Ok(n),
                Height::String(s) => s.parse().map_err(serde::de::Error::custom),
            })
            .transpose()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Head {
    chain_id: u16,
    height: Option<u64>,
    hash: Option<String>,
    generation: i64,
    branch_generation: i64,
    ready: bool,
    from_genesis: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Creation {
    projected: TransactionView,
    block_hash: String,
    height: u64,
    no_delete: bool,
    position: usize,
}

/// Reconciliation identity only. Catalog candidates are not configuration
/// declarations and never carry a supplied balance, supply or holder map.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RuntimeAssetScope {
    vm_type: String,
    contract: String,
}

impl From<&TokenDeclaration> for RuntimeAssetScope {
    fn from(value: &TokenDeclaration) -> Self {
        Self {
            vm_type: value.vm_type.clone(),
            contract: value.contract.clone(),
        }
    }
}

impl From<&RuntimeAssetScope> for RuntimeAssetScope {
    fn from(value: &RuntimeAssetScope) -> Self {
        value.clone()
    }
}

struct CatalogRuntimeAsset {
    asset_id: String,
    contract: String,
    code_sha256: String,
}

struct RuntimeScopeWindow {
    assets: Vec<RuntimeAssetScope>,
    truncated: bool,
}

fn select_runtime_scopes(
    declarations: &[TokenDeclaration],
    catalog: &[CatalogRuntimeAsset],
) -> NativeResult<RuntimeScopeWindow> {
    let mut assets = Vec::new();
    let mut seen = BTreeSet::new();
    let mut truncated = declarations.len() > MAX_ASSETS || catalog.len() > MAX_ASSETS;
    for declaration in declarations.iter().take(MAX_ASSETS + 1) {
        let scope = RuntimeAssetScope::from(declaration);
        let canonical = crate::nuls_mars_rpc::normalized_contract_address(&scope.contract)?;
        if seen.insert((scope.vm_type.clone(), canonical)) {
            if assets.len() < MAX_ASSETS {
                assets.push(scope);
            } else {
                truncated = true;
            }
        }
    }
    for candidate in catalog.iter().take(MAX_ASSETS + 1) {
        // A cached fingerprint is only a discovery hint. Reconciliation below
        // still fetches original creation and deployed code, checks the exact
        // allowlist and persists no binding until both canonical fences pass.
        if candidate.code_sha256 != asset_effects::SVM_FIXTURE_SHA256 {
            continue;
        }
        let canonical = crate::nuls_mars_rpc::normalized_contract_address(&candidate.contract)?;
        if candidate.asset_id != format!("vm-token:svm:{canonical}") {
            continue;
        }
        if seen.insert(("svm".into(), canonical.clone())) {
            if assets.len() < MAX_ASSETS {
                assets.push(RuntimeAssetScope {
                    vm_type: "svm".into(),
                    contract: canonical,
                });
            } else {
                truncated = true;
            }
        }
    }
    Ok(RuntimeScopeWindow { assets, truncated })
}

fn runtime_scope_window_in(
    tx: &mut postgres::Transaction<'_>,
    namespace: &str,
    chain: &str,
    declarations: &[TokenDeclaration],
) -> NativeResult<RuntimeScopeWindow> {
    // One bounded keyset page of existing catalog rows. Neither contract
    // discovery nor adding metadata/ledger records is authorized by this read.
    let rows=tx.query("SELECT asset_id,
        CASE WHEN octet_length(contract)<=160 THEN contract ELSE '' END,
        CASE WHEN metadata_payload::jsonb->>'vm_type'='svm'
            THEN left(COALESCE(metadata_payload::jsonb->'catalog_metadata_evidence'->>'codeSha256',''),65)
            ELSE '' END
        FROM (SELECT asset_id,contract,metadata_payload FROM explorer.nuls_service_api_assets
            WHERE deployment_namespace=$1 AND chain_key=$2 AND kind='erc20'
            AND asset_id>$3 AND asset_id<$4 ORDER BY asset_id LIMIT 17) page
        ORDER BY asset_id",&[&namespace,&chain,&"vm-token:svm:",&"vm-token:svm;"]).map_err(db_error)?;
    let catalog = rows
        .iter()
        .map(|row| CatalogRuntimeAsset {
            asset_id: row.get(0),
            contract: row.get(1),
            code_sha256: row.get(2),
        })
        .collect::<Vec<_>>();
    select_runtime_scopes(declarations, &catalog)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RegistryPayload {
    version: u8,
    creation: TransactionView,
    identity: DeploymentIdentity,
    capabilities: ImplementationCapabilities,
    creation_bytecode_sha256: Option<String>,
    current_only: bool,
}

struct Binding {
    payload: RegistryPayload,
    code: ContractCodeView,
    code_sha256: String,
    implementation: AssetImplementation,
    historical: bool,
    first_height: u64,
    last_height: u64,
}

#[derive(Debug, Clone)]
struct Holder {
    address: String,
    amount: String,
}

#[derive(Debug, Clone)]
struct Ledger {
    asset_id: String,
    supply: String,
    holders: Vec<Holder>,
    owners: BTreeMap<String, Address>,
    window_complete: bool,
    coverage_complete: bool,
    receipts_complete: bool,
    deficit: bool,
    effect_count: String,
}

struct RpcBudget {
    calls: usize,
    started: Instant,
}
impl RpcBudget {
    fn new() -> Self {
        Self {
            calls: 0,
            started: Instant::now(),
        }
    }
    fn query<T>(&mut self, query: impl FnOnce() -> NativeResult<T>) -> NativeResult<T> {
        if self.calls >= 512 || self.started.elapsed() > Duration::from_secs(45) {
            return Err(invalid("bounded runtime RPC budget exhausted"));
        }
        self.calls += 1;
        query()
    }
}

fn invalid(message: &str) -> NativeServiceError {
    NativeServiceError::invalid_params(message)
}
fn unavailable() -> NativeServiceError {
    NativeServiceError {
        code: NativeErrorCode::Unavailable,
        message: "asset runtime observation unavailable".into(),
        requested_height: None,
        available_from: None,
        retryable: true,
    }
}
fn db_error(_: postgres::Error) -> NativeServiceError {
    unavailable()
}
fn json<T: Serialize>(value: &T) -> NativeResult<String> {
    serde_json::to_string(value).map_err(|_| unavailable())
}
fn parse<T: serde::de::DeserializeOwned>(value: &str) -> NativeResult<T> {
    serde_json::from_str(value).map_err(|_| unavailable())
}
fn now() -> NativeResult<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| unavailable())
}
fn check_chain(chain: &str) -> NativeResult<()> {
    if !crate::is_valid_chain_key(chain) {
        return Err(invalid("asset runtime chain is invalid"));
    }
    Ok(())
}
fn same_hex(left: &str, right: &str) -> bool {
    left.trim_start_matches("0x")
        .eq_ignore_ascii_case(right.trim_start_matches("0x"))
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn bytes(value: &str, limit: usize) -> NativeResult<Vec<u8>> {
    let raw = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);
    if raw.len() > limit.saturating_mul(2)
        || !raw.len().is_multiple_of(2)
        || !raw.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(invalid("asset runtime hex outside bound"));
    }
    (0..raw.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&raw[i..i + 2], 16)
                .map_err(|_| invalid("asset runtime hex is invalid"))
        })
        .collect()
}
fn address(value: &str) -> NativeResult<Address> {
    if value.len() > 160 {
        return Err(invalid("asset runtime address exceeds bound"));
    }
    if value.starts_with(Address::MAINNET_PREFIX) || value.starts_with(Address::TESTNET_PREFIX) {
        Address::from_string_address(value).map_err(|_| invalid("asset runtime address is invalid"))
    } else {
        Address::try_from_slice(&bytes(value, 72)?)
            .map_err(|_| invalid("full execution/owner address missing"))
    }
}
fn decimal(value: &str) -> NativeResult<String> {
    if value.is_empty() || value.len() > 80 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid("runtime amount is not an exact unsigned integer"));
    }
    let stripped = value.trim_start_matches('0');
    Ok(if stripped.is_empty() { "0" } else { stripped }.into())
}
fn sum(left: &str, right: &str) -> NativeResult<String> {
    let left = decimal(left)?;
    let right = decimal(right)?;
    let mut digits = Vec::new();
    let mut carry = 0u8;
    for i in 0..left.len().max(right.len()) {
        let l = left.as_bytes().iter().rev().nth(i).map_or(0, |b| b - b'0');
        let r = right.as_bytes().iter().rev().nth(i).map_or(0, |b| b - b'0');
        let n = l + r + carry;
        digits.push(b'0' + n % 10);
        carry = n / 10;
    }
    if carry > 0 {
        digits.push(b'0' + carry);
    }
    digits.reverse();
    decimal(std::str::from_utf8(&digits).map_err(|_| unavailable())?)
}
fn uint256(output: &str) -> NativeResult<String> {
    let output = bytes(output, 32)?;
    if output.len() != 32 {
        return Err(invalid("EVM uint256 output must be 32 bytes"));
    }
    let mut digits = vec![0u8];
    for byte in output {
        let mut carry = u16::from(byte);
        for d in &mut digits {
            carry += u16::from(*d) * 256;
            *d = (carry % 10) as u8;
            carry /= 10;
        }
        while carry > 0 {
            digits.push((carry % 10) as u8);
            carry /= 10;
        }
    }
    Ok(digits
        .into_iter()
        .rev()
        .map(|d| char::from(b'0' + d))
        .collect())
}
fn evm_owner_input(owner: &str) -> NativeResult<String> {
    let owner = bytes(owner, 20)?;
    if owner.len() != 20 {
        return Err(invalid("EVM holder must be an exact 20-byte alias"));
    }
    Ok(format!("0x70a08231{}{}", "00".repeat(12), hex(&owner)))
}
fn implementation(vm: &str, fingerprint: &str) -> Option<AssetImplementation> {
    match (vm, fingerprint) {
        ("evm", asset_effects::EVM_FIXTURE_SHA256) => Some(AssetImplementation::MarsEvmTestTokenV1),
        ("svm", asset_effects::SVM_FIXTURE_SHA256) => Some(AssetImplementation::NulsSvmTokenV1),
        ("move", asset_effects::MOVE_FIXTURE_SHA256) => {
            Some(AssetImplementation::MoveBalanceFixtureV1)
        }
        ("wasm", asset_effects::WASM_FIXTURE_SHA256) => Some(AssetImplementation::Nrc20WasmV2),
        // New acceptance programs require a separate reviewed recognizer.
        _ => None,
    }
}
fn standard(vm: &str) -> &'static str {
    match vm {
        "evm" => "ERC-20",
        "svm" => "NULS SVM Token",
        "move" => "Move balance-resource fixture",
        "wasm" => "NULS WASM Token v2",
        _ => "Unsupported VM",
    }
}
fn unsupported(evidence: &mut AssetRuntimeEvidence, reason: &str) {
    if evidence.unsupported.len() < 24 && !evidence.unsupported.iter().any(|s| s == reason) {
        evidence.unsupported.push(reason.into());
    }
    evidence.verified = false;
    evidence.partial = true;
}
fn blank(declaration: impl Into<RuntimeAssetScope>) -> AssetRuntimeEvidence {
    let declaration = declaration.into();
    AssetRuntimeEvidence {
        asset_id: None,
        vm_type: declaration.vm_type.clone(),
        contract: declaration.contract.clone(),
        execution_address: None,
        implementation_id: None,
        standard: standard(&declaration.vm_type).into(),
        standard_compliance_verified: false,
        historical_code_verified: false,
        historical_coverage_complete: false,
        receipt_coverage_complete: false,
        holder_window_complete: false,
        current_state_observed: false,
        verified: false,
        partial: true,
        compared_holders: 0,
        mismatch_count: 0,
        runtime_supply_kind: None,
        capabilities: None,
        unsupported: Vec::new(),
        values: Vec::new(),
    }
}

fn read_head(
    tx: &mut postgres::Transaction<'_>,
    namespace: &str,
    chain: &str,
) -> NativeResult<Head> {
    let row=tx.query_opt("SELECT c.expected_chain_id,s.canonical_head_height::text,s.canonical_head_hash,
        s.publication_generation,s.publication_state,s.earliest_indexed_height::text,s.canonical_block_count::text,s.branch_generation
        FROM explorer.nuls_service_api_chains c JOIN explorer.nuls_service_api_chain_sync_state s
        USING(deployment_namespace,chain_key) WHERE c.deployment_namespace=$1 AND c.chain_key=$2",
        &[&namespace,&chain]).map_err(db_error)?.ok_or_else(||invalid("runtime chain is not registered"))?;
    let height = row
        .get::<_, Option<String>>(1)
        .map(|h| h.parse::<u64>().map_err(|_| unavailable()))
        .transpose()?;
    let count: String = row.get(6);
    Ok(Head {
        chain_id: u16::try_from(row.get::<_, i32>(0)).map_err(|_| unavailable())?,
        height,
        hash: row.get(2),
        generation: row.get(3),
        branch_generation: row.get(7),
        ready: row.get::<_, String>(4) == "ready",
        from_genesis: row.get::<_, Option<String>>(5).as_deref() == Some("1")
            && height.is_some_and(|h| count == h.to_string()),
    })
}
fn aligned(head: &Head, source: &ChainInfo) -> bool {
    source.api_version == crate::RAW_API_VERSION
        && source.chain_id == head.chain_id
        && source.best_height > 0
        && bytes(&source.best_hash, 64).is_ok_and(|b| b.len() == 64)
        && head.ready
        && head.height == Some(source.best_height)
        && head
            .hash
            .as_deref()
            .is_some_and(|hash| same_hex(hash, &source.best_hash))
}
fn fenced(before: &ChainInfo, after: &ChainInfo) -> bool {
    before.api_version == after.api_version
        && before.chain_id == after.chain_id
        && before.best_height == after.best_height
        && before.best_height > 0
        && bytes(&before.best_hash, 64).is_ok_and(|b| b.len() == 64)
        && bytes(&after.best_hash, 64).is_ok_and(|b| b.len() == 64)
        && same_hex(&before.best_hash, &after.best_hash)
}

fn creation(store: &PgQueryStore, chain: &str, canonical: &str) -> NativeResult<Option<Creation>> {
    store.with_read(|tx| creation_in(tx, store.namespace(), chain, canonical, u64::MAX))
}

fn creation_in(
    tx: &mut postgres::Transaction<'_>,
    namespace: &str,
    chain: &str,
    canonical: &str,
    through: u64,
) -> NativeResult<Option<Creation>> {
    let aliases = vec![canonical.into(), format!("0x{canonical}")];
    let rows=tx.query("SELECT i.transaction_payload,i.block_hash,b.height::text,i.transaction_index
            FROM explorer.nuls_service_api_transaction_inclusions i JOIN explorer.nuls_service_api_blocks b
            ON b.deployment_namespace=i.deployment_namespace AND b.chain_key=i.chain_key AND b.hash=i.block_hash
            WHERE i.deployment_namespace=$1 AND i.chain_key=$2 AND i.contract_address=ANY($3)
            AND i.canonical AND b.canonical AND i.transaction_type=15 AND i.block_height=b.height AND i.block_height<=$4::text::numeric
            ORDER BY i.block_height,i.transaction_index LIMIT 2",&[&namespace,&chain,&aliases,&through.to_string()]).map_err(db_error)?;
    if rows.len() != 1 {
        return Ok(None);
    }
    let Some(payload) = rows[0].get::<_, Option<String>>(0) else {
        return Ok(None);
    };
    if payload.len() > MAX_CREATION_BYTES {
        return Ok(None);
    }
    let mut projected: TransactionView = parse(&payload)?;
    let hash: String = rows[0].get(1);
    let height = rows[0]
        .get::<_, String>(2)
        .parse()
        .map_err(|_| unavailable())?;
    if projected.transaction_type != 15
        || projected.block_height.is_some_and(|h| h != height)
        || projected
            .block_hash
            .as_deref()
            .is_some_and(|h| !same_hex(h, &hash))
    {
        return Ok(None);
    }
    projected.block_height = Some(height);
    projected.block_hash = Some(hash.clone());
    let no_delete: bool=tx.query_one("SELECT NOT EXISTS(SELECT 1 FROM explorer.nuls_service_api_transaction_inclusions
            WHERE deployment_namespace=$1 AND chain_key=$2 AND contract_address=ANY($3) AND canonical
            AND transaction_type=17 AND block_height>=$4::text::numeric AND block_height<=$5::text::numeric)",
            &[&namespace,&chain,&aliases,&height.to_string(),&through.to_string()]).map_err(db_error)?.get(0);
    let position = usize::try_from(rows[0].get::<_, i32>(3)).map_err(|_| unavailable())?;
    Ok(Some(Creation {
        projected,
        block_hash: hash,
        height,
        no_delete,
        position,
    }))
}

fn original_creation<S: RawChainSource + ?Sized>(
    source: &S,
    stored: &Creation,
) -> NativeResult<TransactionView> {
    let block = source.block_by_height(stored.height, true)?;
    if block.header.height != stored.height
        || !same_hex(&block.header.hash, &stored.block_hash)
        || !block.body_available
        || block.header.transaction_count > 8192
    {
        return Err(invalid(
            "canonical creation source block is unavailable or mismatched",
        ));
    }
    let transactions = block
        .transactions
        .ok_or_else(|| invalid("canonical creation body unavailable"))?;
    if transactions.len() > 8192
        || transactions.len() != block.header.transaction_count as usize
        || block.transaction_hashes.len() != transactions.len()
        || transactions
            .iter()
            .zip(&block.transaction_hashes)
            .any(|(t, h)| !same_hex(&t.hash, h))
    {
        return Err(invalid("canonical creation body exceeds bound"));
    }
    let mut matches = transactions
        .into_iter()
        .filter(|t| same_hex(&t.hash, &stored.projected.hash));
    let mut original = matches
        .next()
        .ok_or_else(|| invalid("original creation execution binding missing"))?;
    if matches.next().is_some()
        || transactions_position(&block.transaction_hashes, &stored.projected.hash)
            != Some(stored.position)
        || original.transaction_type != 15
        || original.vm_type != stored.projected.vm_type
        || original.block_height.is_some_and(|h| h != stored.height)
        || original
            .block_hash
            .as_deref()
            .is_some_and(|h| !same_hex(h, &stored.block_hash))
    {
        return Err(invalid("original creation execution binding is ambiguous"));
    }
    let target = address(
        original
            .contract_address
            .as_deref()
            .ok_or_else(|| invalid("full original execution address missing"))?,
    )?;
    if target.address_type() != AddressType::Contract {
        return Err(invalid("original execution target is not a contract"));
    }
    original.contract_address = Some(hex(target.as_bytes()));
    original.hash = stored.projected.hash.clone();
    original.block_hash = Some(stored.block_hash.clone());
    original.block_height = Some(stored.height);
    Ok(original)
}

fn transactions_position(hashes: &[String], expected: &str) -> Option<usize> {
    hashes.iter().position(|hash| same_hex(hash, expected))
}

fn hydrate_stored_creation(
    store: &PgQueryStore,
    chain: &str,
    stored: &mut Creation,
    original: &TransactionView,
) -> NativeResult<()> {
    if stored.projected.contract_input.is_none() && original.contract_input.is_some() {
        store.hydrate_creation_input(
            chain,
            stored.height,
            &stored.block_hash,
            stored.position,
            original,
        )?;
        // This copy is allowed only after the monotonic SQL repair commits.
        // It establishes no asset proof until creation_code_verified also
        // matches the original bytecode and absence of deletion below.
        stored.projected.contract_input = original.contract_input.clone();
    }
    Ok(())
}

/// A type-15 source AND canonical persisted projection must retain identical
/// creation bytes. Existing bridge builds omit them, therefore remain false.
/// No latest-code, declaration, call-input or metadata-only shortcut exists.
fn creation_code_verified(stored: &Creation, original: &TransactionView, code: &[u8]) -> bool {
    if !stored.no_delete || original.transaction_type != 15 || code.is_empty() {
        return false;
    }
    match (
        stored.projected.contract_input.as_deref(),
        original.contract_input.as_deref(),
    ) {
        (Some(indexed), Some(raw)) => {
            bytes(indexed, MAX_CODE_BYTES).ok().as_deref() == Some(code)
                && bytes(raw, MAX_CODE_BYTES).ok().as_deref() == Some(code)
        }
        _ => false,
    }
}

fn build_binding(
    stored: &Creation,
    original: TransactionView,
    code: ContractCodeView,
    height: u64,
    impl_kind: AssetImplementation,
) -> NativeResult<Binding> {
    let code_bytes = bytes(&code.code_hex, MAX_CODE_BYTES)?;
    let fingerprint = asset_effects::code_sha256(&code_bytes);
    let historical = creation_code_verified(stored, &original, &code_bytes);
    let first = if historical { stored.height } else { height };
    let mut config = AssetEffectsConfig::with_audited_fixtures();
    let identity = config
        .register_deployment(
            &code,
            &original,
            CodeEvidence {
                first_height: first,
                last_height: height,
                historical_code_verified: historical,
            },
        )
        .map_err(|_| invalid("code and original canonical deployment disagree"))?;
    let mut compact = original;
    compact.contract_input = None;
    compact.inputs.clear();
    compact.outputs.clear();
    compact.coinbase = None;
    Ok(Binding {
        payload: RegistryPayload {
            version: 1,
            creation: compact,
            identity,
            capabilities: impl_kind.capabilities(),
            creation_bytecode_sha256: historical.then(|| fingerprint.clone()),
            current_only: !historical,
        },
        code,
        code_sha256: fingerprint,
        implementation: impl_kind,
        historical,
        first_height: first,
        last_height: height,
    })
}

/// Serving commit hook: reconstruct only bounded, code-bound canonical
/// registrations from M2. No RPC, network connection, or holder-map hydration.
/// Current-only rows retain false historical evidence: extraction rejects them.
pub fn load_registry(store: &PgQueryStore, chain: &str) -> NativeResult<AssetEffectsConfig> {
    check_chain(chain)?;
    store.with_read(|tx| load_registry_in(tx, store.namespace(), chain))
}

/// Same bounded scalar registry validation, using the caller's existing
/// client/transaction. Core commit/import paths can see their own uncommitted
/// canonical facts without acquiring a reader session or starting another
/// transaction. This helper performs no RPC, writes, commits, or pool access.
pub fn load_registry_in(
    tx: &mut impl GenericClient,
    namespace: &str,
    chain: &str,
) -> NativeResult<AssetEffectsConfig> {
    check_chain(chain)?;
    let rows=tx.query("SELECT r.asset_id,r.execution_address,r.vm_type,r.code_sha256,r.first_height::text,
            r.last_height::text,r.historical_code_verified,r.capabilities_payload,c.code_payload
            FROM explorer.nuls_service_api_asset_implementations r
            LEFT JOIN explorer.nuls_service_api_contract_code c ON c.deployment_namespace=r.deployment_namespace
            AND c.chain_key=r.chain_key AND c.address=r.canonical_address
            WHERE r.deployment_namespace=$1 AND r.chain_key=$2 ORDER BY r.asset_id LIMIT 17",
            &[&namespace,&chain]).map_err(db_error)?;
    if rows.len() > MAX_ASSETS {
        return Err(invalid("asset registry exceeds bounded declaration scope"));
    }
    let mut config = AssetEffectsConfig::with_audited_fixtures();
    let mut seen = BTreeSet::new();
    for row in rows {
        let payload: RegistryPayload = parse(&row.get::<_, String>(7))?;
        if payload.version != 1 {
            return Err(invalid("unsupported asset registry binding version"));
        }
        let execution: String = row.get(1);
        if payload.creation.contract_address.as_deref() != Some(execution.as_str())
            || payload.identity.execution_address != execution
        {
            return Err(invalid("asset registry lost original execution address"));
        }
        let code_payload = row
            .get::<_, Option<String>>(8)
            .ok_or_else(|| invalid("asset registry current code missing"))?;
        if code_payload.len() > MAX_CREATION_BYTES {
            return Err(invalid("asset registry code exceeds bound"));
        }
        let code: ContractCodeView = parse(&code_payload)?;
        let fingerprint = row.get::<_, String>(3);
        if asset_effects::code_sha256(&bytes(&code.code_hex, MAX_CODE_BYTES)?) != fingerprint
            || code.vm_type.as_deref() != Some(row.get::<_, String>(2).as_str())
        {
            return Err(invalid("asset registry cached code fingerprint changed"));
        }
        if implementation(code.vm_type.as_deref().unwrap_or_default(), &fingerprint).is_none() {
            // Generic EVM event discovery needs no code-input registry.
            // Never auto-allow arbitrary code from a token declaration.
            if code.vm_type.as_deref() == Some("evm") {
                continue;
            }
            return Err(invalid(
                "asset registry code fingerprint is not allowlisted",
            ));
        }
        let canonical: bool=tx.query_one("SELECT EXISTS(SELECT 1 FROM explorer.nuls_service_api_transaction_inclusions i
                JOIN explorer.nuls_service_api_blocks b ON b.deployment_namespace=i.deployment_namespace AND b.chain_key=i.chain_key AND b.hash=i.block_hash
                WHERE i.deployment_namespace=$1 AND i.chain_key=$2 AND i.transaction_hash=$3 AND i.block_hash=$4
                AND i.transaction_type=15 AND i.canonical AND b.canonical)",
                &[&namespace,&chain,&payload.creation.hash,&payload.creation.block_hash]).map_err(db_error)?.get(0);
        if !canonical {
            return Err(invalid("asset registry creation is no longer canonical"));
        }
        if !seen.insert(execution) {
            return Err(invalid(
                "asset registry contains ambiguous execution bindings",
            ));
        }
        let historical: bool = row.get(6);
        if historical
            && (payload.current_only
                || payload.creation_bytecode_sha256.as_deref() != Some(fingerprint.as_str()))
        {
            return Err(invalid(
                "asset registry historical flag lacks creation-bytecode evidence",
            ));
        }
        let first = row.get::<_, String>(4).parse().map_err(|_| unavailable())?;
        let last = row
            .get::<_, Option<String>>(5)
            .map(|h| h.parse().map_err(|_| unavailable()))
            .transpose()?
            .unwrap_or(first);
        config
            .register_deployment(
                &code,
                &payload.creation,
                CodeEvidence {
                    first_height: first,
                    last_height: last,
                    historical_code_verified: historical,
                },
            )
            .map_err(|_| invalid("asset registry code/deployment binding is invalid"))?;
    }
    Ok(config)
}

fn read_ledger(
    store: &PgQueryStore,
    chain: &str,
    binding: &Binding,
    canonical: &str,
    head: &Head,
) -> NativeResult<Option<Ledger>> {
    let identity = &binding.payload.identity;
    let vm = binding.implementation.vm_type();
    let execution = &identity.execution_address;
    let aliases = vec![
        canonical.into(),
        format!("0x{canonical}"),
        execution.clone(),
        format!("0x{execution}"),
    ];
    let ids = if vm == "evm" {
        vec![format!(
            "erc20:{}",
            asset_effects::evm_address_alias(&address(execution)?)
        )]
    } else {
        vec![
            identity.asset_id.clone(),
            format!("vm-token:{vm}:{canonical}"),
            format!("vm-token:{vm}:0x{canonical}"),
        ]
    };
    store.with_read(|tx| {
        if read_head(tx,store.namespace(),chain)?!=*head {return Err(unavailable());}
        let assets=tx.query("SELECT asset_id,supply::text,coverage_partial,effect_count::text
            FROM explorer.nuls_service_api_assets WHERE deployment_namespace=$1 AND chain_key=$2
            AND asset_id=ANY($3) AND kind<>'nft' ORDER BY asset_id LIMIT 4",&[&store.namespace(),&chain,&ids]).map_err(db_error)?;
        let chosen=assets.iter().find(|r|r.get::<_,String>(0)==identity.asset_id)
            .or_else(||if assets.len()==1 {assets.first()} else {None});
        let Some(asset)=chosen else {return Ok(None);};
        let id: String=asset.get(0);let partial: bool=asset.get(2);
        let mut rows=tx.query("SELECT address,amount::text FROM explorer.nuls_service_api_asset_balances
            WHERE deployment_namespace=$1 AND chain_key=$2 AND asset_id=$3 AND amount>0
            ORDER BY address LIMIT 65",&[&store.namespace(),&chain,&id]).map_err(db_error)?;
        let window_complete=rows.len()<=MAX_HOLDERS;rows.truncate(MAX_HOLDERS);
        let holders=rows.into_iter().map(|r|Holder {address:r.get(0),amount:r.get(1)}).collect::<Vec<_>>();
        let flags=tx.query_one("SELECT
            EXISTS(SELECT 1 FROM explorer.nuls_service_api_asset_balances WHERE deployment_namespace=$1 AND chain_key=$2 AND asset_id=$3 AND amount<0),
            EXISTS(SELECT 1 FROM explorer.nuls_service_api_asset_balances WHERE deployment_namespace=$1 AND chain_key=$2 AND asset_id=$3 AND incomplete),
            EXISTS(SELECT 1 FROM explorer.nuls_service_api_asset_effects WHERE deployment_namespace=$1 AND chain_key=$2 AND asset_id=$3 AND canonical AND NOT applied)",
            &[&store.namespace(),&chain,&id]).map_err(db_error)?;
        let receipt_gap: bool=tx.query_one("SELECT EXISTS(SELECT 1 FROM explorer.nuls_service_api_transaction_inclusions i
            LEFT JOIN explorer.nuls_service_api_receipts r USING(deployment_namespace,chain_key,block_hash,transaction_hash)
            WHERE i.deployment_namespace=$1 AND i.chain_key=$2 AND i.contract_address=ANY($3) AND i.canonical
            AND i.block_height>=$4::text::numeric AND i.transaction_type IN(15,16,17)
            AND (i.availability<>'available' OR i.transaction_payload IS NULL OR r.transaction_hash IS NULL
              OR r.availability<>'available' OR r.receipt_payload IS NULL))",
            &[&store.namespace(),&chain,&aliases,&identity.creation_height.to_string()]).map_err(db_error)?.get(0);
        let mut owners=BTreeMap::new();let mut mint_bound=true;
        if vm=="move" {
            let rows=tx.query("SELECT e.to_address,i.transaction_payload FROM explorer.nuls_service_api_asset_effects e
                JOIN explorer.nuls_service_api_transaction_inclusions i USING(deployment_namespace,chain_key,block_hash,transaction_hash)
                WHERE e.deployment_namespace=$1 AND e.chain_key=$2 AND e.asset_id=$3 AND e.canonical
                AND i.canonical AND e.kind='mint' AND e.source='verifiedfixture'
                ORDER BY e.height,e.transaction_index,e.effect_index LIMIT 65",&[&store.namespace(),&chain,&id]).map_err(db_error)?;
            mint_bound=rows.len()<=MAX_HOLDERS;
            for row in rows.into_iter().take(MAX_HOLDERS) {
                let Some(payload)=row.get::<_,Option<String>>(1) else {continue;};
                if payload.len()>MAX_CREATION_BYTES {continue;}
                let transaction: TransactionView=parse(&payload)?;
                let Some(sender)=transaction.inputs.first() else {continue;};
                let Ok(owner)=address(&sender.address) else {continue;};
                let key=format!("move:0x{}",hex(&asset_effects::move_owner_address(&owner)));
                if row.get::<_,Option<String>>(0).as_deref()==Some(key.as_str()) {owners.insert(key,owner);}
            }
        }
        Ok(Some(Ledger {asset_id:id,supply:asset.get(1),holders,owners,window_complete:window_complete&&mint_bound,
            coverage_complete:!partial&&!flags.get::<_,bool>(1)&&!flags.get::<_,bool>(2)&&head.from_genesis,
            receipts_complete:!receipt_gap,deficit:flags.get(0),effect_count:asset.get(3)}))
    })
}

fn current_probe(
    binding: &Binding,
    height: u64,
    operation: RuntimeProbeOperation,
    owner: Option<&Address>,
) -> NativeResult<PrivateRuntimeProbe> {
    let mut config = AssetEffectsConfig::with_audited_fixtures();
    config
        .register_deployment(
            &binding.code,
            &binding.payload.creation,
            CodeEvidence {
                first_height: binding.first_height,
                last_height: binding.last_height,
                historical_code_verified: binding.historical,
            },
        )
        .map_err(|_| invalid("current probe deployment binding invalid"))?;
    if binding.historical {
        return config
            .runtime_probe(&binding.payload.identity.asset_id, height, operation, owner)
            .map_err(|_| invalid("verified implementation does not support this query"));
    }
    // A false historical flag must NOT be changed to true just to unlock a
    // probe. These explicit current-only encoders use the same reviewed ABI.
    let input = match (binding.implementation, operation) {
        (AssetImplementation::NulsSvmTokenV1, RuntimeProbeOperation::AccountSnapshot) => Vec::new(),
        (AssetImplementation::MoveBalanceFixtureV1, RuntimeProbeOperation::Balance) => {
            asset_effects::move_balance_probe_input(
                owner.ok_or_else(|| invalid("full Move caller missing"))?,
            )
        }
        (AssetImplementation::Nrc20WasmV2, RuntimeProbeOperation::Balance) => {
            asset_effects::wasm_balance_probe_input(
                owner.ok_or_else(|| invalid("full WASM owner missing"))?,
            )
        }
        (AssetImplementation::Nrc20WasmV2, RuntimeProbeOperation::Supply) => {
            asset_effects::wasm_supply_probe_input()
        }
        (
            AssetImplementation::MarsEvmTestTokenV1 | AssetImplementation::Erc20TransferLog,
            RuntimeProbeOperation::Supply,
        ) => asset_effects::evm_supply_probe_input(),
        _ => {
            return Err(invalid(
                "current implementation does not support this query",
            ))
        }
    };
    if let Some(owner) = owner {
        if owner.chain_id() != address(&binding.payload.identity.execution_address)?.chain_id() {
            return Err(invalid(
                "runtime owner and execution contract are on different chains",
            ));
        }
    }
    Ok(PrivateRuntimeProbe {
        asset_id: binding.payload.identity.asset_id.clone(),
        published_address: binding.payload.identity.published_address.clone(),
        contract_address: binding.payload.identity.execution_address.clone(),
        caller_address: owner.map(|o| hex(o.as_bytes())),
        input_hex: hex(&input),
        gas_limit: 1_000_000,
        method: if binding.implementation.vm_type() == "evm" {
            "eth_call"
        } else if operation == RuntimeProbeOperation::AccountSnapshot {
            "nuls_v1_svmAccountData"
        } else {
            "nuls_v1_contractSimulate"
        }
        .into(),
        evm_contract_alias: (binding.implementation.vm_type() == "evm").then(|| {
            asset_effects::evm_address_alias(
                &address(&binding.payload.identity.execution_address).expect("validated binding"),
            )
        }),
        code_sha256: binding.code_sha256.clone(),
        creation_transaction_hash: binding.payload.identity.creation_transaction_hash.clone(),
        requested_code_height: height,
        state_is_latest_unanchored: true,
    })
}

fn simulate<S: RawChainSource + ?Sized>(
    source: &S,
    budget: &mut RpcBudget,
    probe: PrivateRuntimeProbe,
) -> NativeResult<Vec<u8>> {
    let response = budget.query(|| {
        source.contract_simulate(ContractSimulationRequest {
            contract_address: probe.contract_address,
            caller_address: probe.caller_address,
            input_hex: probe.input_hex,
            gas_limit: probe.gas_limit,
            ..ContractSimulationRequest::default()
        })
    })?;
    if !matches!(
        response.status.to_ascii_lowercase().as_str(),
        "success" | "succeeded" | "ok"
    ) {
        return Err(invalid("read-only VM query did not succeed"));
    }
    bytes(&response.output_hex, 4096)
}
fn value(
    evidence: &mut AssetRuntimeEvidence,
    field: &str,
    owner: Option<String>,
    indexed: Option<String>,
    runtime: Option<String>,
) {
    let matches = indexed
        .as_ref()
        .zip(runtime.as_ref())
        .is_some_and(|(a, b)| decimal(a).ok() == decimal(b).ok() && decimal(a).is_ok());
    if !matches {
        evidence.mismatch_count += 1;
    }
    evidence.values.push(AssetValue {
        field: field.into(),
        address: owner,
        indexed,
        runtime,
        matches,
    });
}

fn compare_current<S: RawChainSource + ?Sized>(
    source: &S,
    budget: &mut RpcBudget,
    binding: &Binding,
    ledger: &Ledger,
    height: u64,
    evidence: &mut AssetRuntimeEvidence,
) {
    evidence.asset_id = Some(ledger.asset_id.clone());
    evidence.execution_address = Some(binding.payload.identity.execution_address.clone());
    evidence.implementation_id = Some(binding.implementation.id().into());
    evidence.capabilities = Some(binding.payload.capabilities.clone());
    evidence.historical_code_verified = binding.historical;
    evidence.historical_coverage_complete = ledger.coverage_complete;
    evidence.receipt_coverage_complete = ledger.receipts_complete;
    evidence.holder_window_complete = ledger.window_complete;
    if !binding.historical {
        unsupported(evidence, "creation_bytecode_not_retained_or_not_verified");
    }
    if !ledger.coverage_complete {
        unsupported(evidence, "indexed_history_or_balance_coverage_partial");
    }
    if !ledger.receipts_complete {
        unsupported(evidence, "canonical_contract_receipt_or_input_gap");
    }
    if ledger.deficit {
        unsupported(evidence, "signed_index_balance_deficit");
    }
    if !ledger.window_complete {
        unsupported(evidence, "holder_window_exceeds_64");
    }
    if ledger.effect_count == "0" {
        unsupported(evidence, "no_canonical_asset_effects_observed");
    }
    match binding.implementation.vm_type() {
        "svm" => {
            let result = (|| {
                let probe = current_probe(
                    binding,
                    height,
                    RuntimeProbeOperation::AccountSnapshot,
                    None,
                )?;
                let snapshot = budget.query(|| source.svm_account_data(&probe.contract_address))?;
                let response_address = address(&snapshot.address)?;
                if hex(response_address.as_bytes()) != binding.payload.identity.execution_address
                    && hex(response_address.as_bytes())
                        != binding.payload.identity.published_address
                {
                    return Err(invalid("SVM snapshot belongs to another contract"));
                }
                let raw = bytes(&snapshot.data_hex, 51 + (MAX_HOLDERS + 1) * 40)?;
                asset_effects::decode_nstk_state(&raw, MAX_HOLDERS)
                    .map_err(|_| invalid("SVM snapshot sum/duplicate/holder bound invalid"))
            })();
            match result {
                Ok(snapshot) => {
                    evidence.current_state_observed = true;
                    evidence.runtime_supply_kind = Some("runtime_total_supply".into());
                    value(
                        evidence,
                        "supply",
                        None,
                        Some(ledger.supply.clone()),
                        Some(snapshot.total_supply.to_string()),
                    );
                    let indexed = ledger
                        .holders
                        .iter()
                        .map(|h| (h.address.clone(), h.amount.clone()))
                        .collect::<BTreeMap<_, _>>();
                    let mut keys = indexed.keys().cloned().collect::<BTreeSet<_>>();
                    keys.extend(snapshot.holders.keys().cloned());
                    if keys.len() > MAX_HOLDERS {
                        evidence.holder_window_complete = false;
                        unsupported(evidence, "combined_holder_window_exceeds_64");
                    }
                    for key in keys.into_iter().take(MAX_HOLDERS) {
                        value(
                            evidence,
                            "balance",
                            Some(key.clone()),
                            indexed.get(&key).cloned(),
                            snapshot.holders.get(&key).map(u64::to_string),
                        );
                        evidence.compared_holders += 1;
                    }
                }
                Err(_) => unsupported(
                    evidence,
                    "SVM_current_snapshot_unavailable_malformed_or_overbound",
                ),
            }
        }
        "evm" => {
            let target = address(&binding.payload.identity.execution_address)
                .map(|a| asset_effects::evm_address_alias(&a));
            if let Ok(target) = target {
                let supply = budget
                    .query(|| {
                        source.evm_call(
                            &target,
                            &format!("0x{}", hex(&asset_effects::evm_supply_probe_input())),
                        )
                    })
                    .and_then(|s| uint256(&s));
                match supply {
                    Ok(s) => {
                        evidence.current_state_observed = true;
                        evidence.runtime_supply_kind = Some("runtime_total_supply".into());
                        value(
                            evidence,
                            "supply",
                            None,
                            Some(ledger.supply.clone()),
                            Some(s),
                        );
                    }
                    Err(_) => unsupported(evidence, "EVM_totalSupply_unavailable_or_not_uint256"),
                }
                for holder in &ledger.holders {
                    let balance = evm_owner_input(&holder.address)
                        .and_then(|input| budget.query(|| source.evm_call(&target, &input)))
                        .and_then(|s| uint256(&s));
                    match balance {
                        Ok(s) => value(
                            evidence,
                            "balance",
                            Some(holder.address.clone()),
                            Some(holder.amount.clone()),
                            Some(s),
                        ),
                        Err(_) => {
                            unsupported(evidence, "EVM_balanceOf_unavailable_or_owner_not_20_bytes")
                        }
                    }
                    evidence.compared_holders += 1;
                }
            } else {
                unsupported(evidence, "full_EVM_execution_binding_missing");
            }
        }
        "move" | "wasm" => {
            let move_vm = binding.implementation.vm_type() == "move";
            let mut observed_sum = String::from("0");
            let mut complete = true;
            for holder in &ledger.holders {
                let owner = if move_vm {
                    ledger.owners.get(&holder.address).copied()
                } else {
                    address(&holder.address).ok()
                };
                let Some(owner) = owner else {
                    complete = false;
                    unsupported(evidence, "full_original_owner_address_missing_not_zero");
                    continue;
                };
                let result = current_probe(
                    binding,
                    height,
                    RuntimeProbeOperation::Balance,
                    Some(&owner),
                )
                .and_then(|p| simulate(source, budget, p))
                .and_then(|output| {
                    if move_vm {
                        asset_effects::decode_move_balance_output(&output)
                            .map(|n| n.to_string())
                            .map_err(|_| invalid("Move BCS balance invalid"))
                    } else {
                        asset_effects::decode_wasm_amount_output(&output)
                            .map(|n| n.to_string())
                            .map_err(|_| invalid("WASM u128 balance invalid"))
                    }
                });
                match result {
                    Ok(s) => {
                        evidence.current_state_observed = true;
                        observed_sum = match sum(&observed_sum, &s) {
                            Ok(s) => s,
                            Err(_) => {
                                complete = false;
                                unsupported(evidence, "observed_balance_sum_outside_bound");
                                observed_sum
                            }
                        };
                        value(
                            evidence,
                            "balance",
                            Some(holder.address.clone()),
                            Some(holder.amount.clone()),
                            Some(s),
                        );
                    }
                    Err(_) => {
                        complete = false;
                        unsupported(
                            evidence,
                            "read_only_VM_balance_query_unavailable_or_malformed",
                        );
                    }
                }
                evidence.compared_holders += 1;
            }
            if move_vm {
                evidence.runtime_supply_kind =
                    Some("observed_known_mint_owner_sum_not_totalSupply".into());
                if complete
                    && ledger.window_complete
                    && evidence.compared_holders == ledger.holders.len()
                {
                    value(
                        evidence,
                        "observedKnownOwnerSum",
                        None,
                        Some(ledger.supply.clone()),
                        Some(observed_sum),
                    );
                } else {
                    unsupported(evidence, "Move_observed_owner_sum_incomplete");
                }
                // Empty resources without a known mint are unknown, not zero.
                if ledger.holders.is_empty() {
                    unsupported(evidence, "Move_known_mint_owners_missing");
                }
            } else {
                let supply = current_probe(binding, height, RuntimeProbeOperation::Supply, None)
                    .and_then(|p| simulate(source, budget, p))
                    .and_then(|b| {
                        asset_effects::decode_wasm_amount_output(&b)
                            .map(|n| n.to_string())
                            .map_err(|_| invalid("WASM totalSupply output invalid"))
                    });
                match supply {
                    Ok(s) => {
                        evidence.current_state_observed = true;
                        evidence.runtime_supply_kind = Some("runtime_total_supply".into());
                        value(
                            evidence,
                            "supply",
                            None,
                            Some(ledger.supply.clone()),
                            Some(s),
                        );
                    }
                    Err(_) => unsupported(evidence, "WASM_totalSupply_unavailable_or_not_u128"),
                }
            }
        }
        _ => unsupported(evidence, "current_VM_recognizer_not_supported"),
    }
    // Positive-holder APIs hide negative deltas; the SQL deficit gate above
    // cannot be bypassed by matching only visible positive participants.
    let indexed_sum = ledger
        .holders
        .iter()
        .try_fold(String::from("0"), |s, h| sum(&s, &h.amount));
    if ledger.window_complete {
        match indexed_sum {
            Ok(total) => {
                if decimal(&ledger.supply).ok().as_deref() != Some(total.as_str()) {
                    unsupported(
                        evidence,
                        "indexed_positive_holder_sum_differs_from_event_supply",
                    );
                    value(
                        evidence,
                        "indexedLedgerSumInvariant",
                        None,
                        Some(ledger.supply.clone()),
                        None,
                    );
                }
            }
            Err(_) => unsupported(evidence, "indexed_positive_sum_invalid"),
        }
    }
    evidence.verified = evidence.current_state_observed
        && evidence.historical_code_verified
        && evidence.historical_coverage_complete
        && evidence.receipt_coverage_complete
        && evidence.holder_window_complete
        && evidence.unsupported.is_empty()
        && evidence.mismatch_count == 0
        && evidence.compared_holders == ledger.holders.len();
    evidence.partial = !evidence.verified;
}

fn observe_without_ledger<S: RawChainSource + ?Sized>(
    source: &S,
    budget: &mut RpcBudget,
    binding: &Binding,
    height: u64,
    evidence: &mut AssetRuntimeEvidence,
) {
    evidence.execution_address = Some(binding.payload.identity.execution_address.clone());
    evidence.implementation_id = Some(binding.implementation.id().into());
    evidence.capabilities = Some(binding.payload.capabilities.clone());
    evidence.historical_code_verified = binding.historical;
    unsupported(
        evidence,
        "indexed_asset_or_creation_specific_ledger_missing",
    );
    match binding.implementation.vm_type() {
        "evm" => {
            let result = address(&binding.payload.identity.execution_address)
                .map(|a| asset_effects::evm_address_alias(&a))
                .and_then(|target| budget.query(|| source.evm_call(&target, "0x18160ddd")))
                .and_then(|s| uint256(&s));
            match result {
                Ok(s) => {
                    evidence.current_state_observed = true;
                    evidence.runtime_supply_kind = Some("runtime_total_supply".into());
                    value(evidence, "supply", None, None, Some(s));
                }
                Err(_) => unsupported(evidence, "EVM_totalSupply_unavailable_or_not_uint256"),
            }
        }
        "wasm" => {
            let result = current_probe(binding, height, RuntimeProbeOperation::Supply, None)
                .and_then(|p| simulate(source, budget, p))
                .and_then(|b| {
                    asset_effects::decode_wasm_amount_output(&b)
                        .map(|n| n.to_string())
                        .map_err(|_| invalid("WASM amount invalid"))
                });
            match result {
                Ok(s) => {
                    evidence.current_state_observed = true;
                    evidence.runtime_supply_kind = Some("runtime_total_supply".into());
                    value(evidence, "supply", None, None, Some(s));
                }
                Err(_) => unsupported(evidence, "WASM_totalSupply_unavailable_or_not_u128"),
            }
        }
        "svm" => {
            let result = budget
                .query(|| source.svm_account_data(&binding.payload.identity.execution_address))
                .and_then(|s| {
                    let observed = hex(address(&s.address)?.as_bytes());
                    if observed != binding.payload.identity.execution_address
                        && observed != binding.payload.identity.published_address
                    {
                        return Err(invalid("SVM snapshot execution binding mismatch"));
                    }
                    bytes(&s.data_hex, 51 + (MAX_HOLDERS + 1) * 40)
                })
                .and_then(|b| {
                    asset_effects::decode_nstk_state(&b, MAX_HOLDERS)
                        .map_err(|_| invalid("SVM snapshot invalid"))
                });
            match result {
                Ok(s) => {
                    evidence.current_state_observed = true;
                    evidence.holder_window_complete = true;
                    evidence.runtime_supply_kind = Some("runtime_total_supply".into());
                    value(
                        evidence,
                        "supply",
                        None,
                        None,
                        Some(s.total_supply.to_string()),
                    );
                    for (owner, amount) in s.holders {
                        value(
                            evidence,
                            "balance",
                            Some(owner),
                            None,
                            Some(amount.to_string()),
                        );
                        evidence.compared_holders += 1;
                    }
                }
                Err(_) => unsupported(
                    evidence,
                    "SVM_current_snapshot_unavailable_malformed_or_overbound",
                ),
            }
        }
        _ => unsupported(
            evidence,
            "Move_original_mint_owner_registry_missing_not_zero",
        ),
    }
}

fn aggregate(report: &mut AssetRuntimeReport) {
    report.vms = ["evm", "move", "svm", "wasm"]
        .into_iter()
        .map(|vm| (vm.into(), VmRuntimeVerification::default()))
        .collect();
    for (vm, summary) in &mut report.vms {
        let assets = report
            .assets
            .iter()
            .filter(|a| a.vm_type == *vm)
            .collect::<Vec<_>>();
        summary.compared_assets = assets.iter().filter(|a| a.current_state_observed).count();
        summary.mismatch_count = assets.iter().map(|a| a.mismatch_count).sum();
        summary.verified = !assets.is_empty()
            && assets.iter().all(|a| {
                a.verified
                    && a.current_state_observed
                    && a.historical_code_verified
                    && a.historical_coverage_complete
                    && a.receipt_coverage_complete
                    && a.holder_window_complete
                    && a.mismatch_count == 0
                    && a.unsupported.is_empty()
            })
            && report.source_fence
            && !report.stale
            && !report.assets_truncated
            && report.unsupported.is_empty();
    }
}
fn invalidate(report: &mut AssetRuntimeReport, reason: &str) {
    if report.unsupported.len() < 16 && !report.unsupported.iter().any(|s| s == reason) {
        report.unsupported.push(reason.into());
    }
    for asset in &mut report.assets {
        asset.verified = false;
        asset.partial = true;
    }
    aggregate(report);
}

/// Invoke only from the private poller/background task. All RPC work is outside
/// database transactions. Declaration supply is NEVER read as an indexed or
/// runtime fact. Rows are written only after source and indexed-tip fences.
pub fn reconcile_current_assets<S: RawChainSource + ?Sized>(
    store: &PgQueryStore,
    chain: &str,
    declarations: &[TokenDeclaration],
    source: &S,
) -> NativeResult<AssetRuntimeReport> {
    check_chain(chain)?;
    let window = store
        .with_read(|tx| runtime_scope_window_in(tx, store.namespace(), chain, declarations))?;
    let started_head = store.with_read(|tx| read_head(tx, store.namespace(), chain))?;
    let mut budget = RpcBudget::new();
    let before = budget.query(|| source.chain_info())?;
    let mut report = AssetRuntimeReport {
        chain_key: chain.into(),
        source_height: before.best_height,
        indexed_height: started_head.height,
        indexed_generation: started_head.generation,
        block_hash: before.best_hash.clone(),
        verification_scope: VERIFICATION_SCOPE.into(),
        observed_at: now()?,
        source_fence: false,
        stale: false,
        assets_truncated: window.truncated,
        vms: BTreeMap::new(),
        assets: Vec::new(),
        unsupported: Vec::new(),
    };
    let aligned_before = aligned(&started_head, &before);
    if !aligned_before {
        report
            .unsupported
            .push("source_and_indexed_tip_not_ready_or_not_identical".into());
    }
    if report.assets_truncated {
        report
            .unsupported
            .push("runtime_asset_scope_window_exceeds_16".into());
    }
    let mut bindings = Vec::new();
    let mut seen = BTreeSet::new();
    for declaration in &window.assets {
        if declaration.contract.len() > 160 || declaration.vm_type.len() > 16 {
            return Err(invalid("declared runtime asset identity exceeds bound"));
        }
        let mut evidence = blank(declaration);
        if !matches!(
            declaration.vm_type.as_str(),
            "evm" | "move" | "svm" | "wasm"
        ) {
            unsupported(&mut evidence, "VM_or_NFT_not_in_current_fungible_scope");
            report.assets.push(evidence);
            continue;
        }
        if !aligned_before {
            unsupported(&mut evidence, "indexed_tip_not_aligned_no_RPC_comparison");
            report.assets.push(evidence);
            continue;
        }
        // The canonical display address is used only as an SQL lookup key;
        // it is NEVER substituted for the original execution state address.
        let canonical =
            match crate::nuls_mars_rpc::normalized_contract_address(&declaration.contract) {
                Ok(a) => a,
                Err(_) => {
                    unsupported(&mut evidence, "full_declared_contract_address_missing");
                    report.assets.push(evidence);
                    continue;
                }
            };
        if !seen.insert((declaration.vm_type.clone(), canonical.clone())) {
            unsupported(&mut evidence, "duplicate_declared_asset_identity");
            report.assets.push(evidence);
            continue;
        }
        let mut stored = match creation(store, chain, &canonical) {
            Ok(Some(c)) => c,
            Ok(None) => {
                unsupported(
                    &mut evidence,
                    "original_canonical_type15_creation_missing_or_ambiguous",
                );
                report.assets.push(evidence);
                continue;
            }
            Err(_) => {
                unsupported(&mut evidence, "canonical_creation_context_unavailable");
                report.assets.push(evidence);
                continue;
            }
        };
        let original = match budget.query(|| original_creation(source, &stored)) {
            Ok(t) => t,
            Err(_) => {
                unsupported(
                    &mut evidence,
                    "full_original_execution_address_or_source_creation_missing",
                );
                report.assets.push(evidence);
                continue;
            }
        };
        if hydrate_stored_creation(store, chain, &mut stored, &original).is_err() {
            unsupported(&mut evidence, "canonical_creation_input_hydration_conflict");
            report.assets.push(evidence);
            continue;
        }
        let code = match budget.query(|| source.contract_code(&declaration.contract)) {
            Ok(c) => c,
            Err(_) => {
                unsupported(&mut evidence, "current_deployed_code_unavailable");
                report.assets.push(evidence);
                continue;
            }
        };
        if code.vm_type.as_deref() != Some(declaration.vm_type.as_str())
            || original.vm_type != code.vm_type
        {
            unsupported(
                &mut evidence,
                "declared_creation_and_current_code_VM_disagree",
            );
            report.assets.push(evidence);
            continue;
        }
        let fingerprint = match bytes(&code.code_hex, MAX_CODE_BYTES) {
            Ok(bytes) if !bytes.is_empty() => asset_effects::code_sha256(&bytes),
            _ => {
                unsupported(&mut evidence, "current_code_empty_malformed_or_overbound");
                report.assets.push(evidence);
                continue;
            }
        };
        let impl_kind = match implementation(&declaration.vm_type, &fingerprint) {
            Some(kind) => kind,
            None if declaration.vm_type == "evm" => AssetImplementation::Erc20TransferLog,
            None => {
                unsupported(&mut evidence, "custom_VM_code_fingerprint_not_allowlisted");
                report.assets.push(evidence);
                continue;
            }
        };
        let binding = match build_binding(&stored, original, code, before.best_height, impl_kind) {
            Ok(b) => b,
            Err(_) => {
                unsupported(
                    &mut evidence,
                    "code_deployment_or_execution_binding_mismatch",
                );
                report.assets.push(evidence);
                continue;
            }
        };
        if impl_kind == AssetImplementation::Erc20TransferLog {
            unsupported(
                &mut evidence,
                "generic_EVM_query_not_standard_compliance_or_fixture_proof",
            );
        }
        match read_ledger(store, chain, &binding, &canonical, &started_head) {
            Ok(Some(ledger)) => compare_current(
                source,
                &mut budget,
                &binding,
                &ledger,
                before.best_height,
                &mut evidence,
            ),
            Ok(None) => observe_without_ledger(
                source,
                &mut budget,
                &binding,
                before.best_height,
                &mut evidence,
            ),
            Err(_) => unsupported(&mut evidence, "indexed_ledger_or_tip_snapshot_unavailable"),
        }
        bindings.push((
            evidence
                .asset_id
                .clone()
                .unwrap_or_else(|| binding.payload.identity.asset_id.clone()),
            canonical,
            binding,
        ));
        report.assets.push(evidence);
    }
    let after = budget.query(|| source.chain_info());
    report.source_fence =
        after.as_ref().is_ok_and(|after| fenced(&before, after)) && aligned_before;
    if !report.source_fence {
        invalidate(&mut report, "source_tip_changed_or_fence_unavailable");
    }
    report.observed_at = now()?;
    aggregate(&mut report);
    // Head/generation recheck is in the write transaction: comparisons made
    // against an older indexed snapshot cannot be published as verified.
    store.with_writer(|tx| {
        let final_head = read_head(tx, store.namespace(), chain)?;
        let coherent = final_head == started_head;
        if !coherent {
            invalidate(&mut report, "indexed_tip_or_generation_changed_during_RPC");
        }
        if report.source_fence && coherent {
            for (id, canonical, binding) in &bindings {
                persist_binding(tx, store.namespace(), chain, id, canonical, binding)?;
            }
        }
        persist_report(tx, store.namespace(), chain, &report)?;
        Ok(())
    })?;
    Ok(report)
}

fn persist_binding(
    tx: &mut postgres::Transaction<'_>,
    namespace: &str,
    chain: &str,
    _asset_id: &str,
    canonical: &str,
    binding: &Binding,
) -> NativeResult<()> {
    if binding.historical {
        let stored = creation_in(tx, namespace, chain, canonical, binding.last_height)?
            .filter(|stored| {
                stored.no_delete
                    && stored.height == binding.payload.identity.creation_height
                    && same_hex(
                        &stored.projected.hash,
                        &binding.payload.identity.creation_transaction_hash,
                    )
            })
            .ok_or_else(|| invalid("historical creation identity or covered deletion differs"))?;
        successful_creation_receipt_in(tx, namespace, chain, &stored)?;
    }
    // Registry identity is the canonical deployment, not a mutable catalog
    // alias. Historical replay can discover this creation-specific asset after
    // a declaration-only flat catalog record was already present.
    let asset_id = &binding.payload.identity.asset_id;
    let payload = json(&binding.payload)?;
    if payload.len() > 16384 {
        return Err(invalid("runtime registry metadata exceeds M2 bound"));
    }
    let code_payload = json(&binding.code)?;
    // Cached code is a current observation, not a historical-state certificate.
    tx.execute("INSERT INTO explorer.nuls_service_api_contract_code
        (deployment_namespace,chain_key,address,code_payload) VALUES($1,$2,$3,$4)
        ON CONFLICT(deployment_namespace,chain_key,address) DO UPDATE SET code_payload=EXCLUDED.code_payload,observed_at=now()",
        &[&namespace,&chain,&canonical,&code_payload]).map_err(db_error)?;
    // Retire ONLY redundant registry aliases of this exact deployment/code
    // binding. Source effects, asset metadata, balances and verification rows
    // are untouched; the replacement remains in this same atomic transaction.
    tx.execute(
        "DELETE FROM explorer.nuls_service_api_asset_implementations
        WHERE deployment_namespace=$1 AND chain_key=$2 AND asset_id<>$3
          AND execution_address=$4 AND code_sha256=$5
          AND capabilities_payload::jsonb->'identity'->>'creation_transaction_hash'=$6",
        &[
            &namespace,
            &chain,
            &asset_id,
            &binding.payload.identity.execution_address,
            &binding.code_sha256,
            &binding.payload.identity.creation_transaction_hash,
        ],
    )
    .map_err(db_error)?;
    tx.execute("INSERT INTO explorer.nuls_service_api_asset_implementations
        (deployment_namespace,chain_key,asset_id,canonical_address,execution_address,vm_type,implementation_id,
         code_sha256,first_height,last_height,historical_code_verified,capabilities_payload)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9::text::numeric,$10::text::numeric,$11,$12)
        ON CONFLICT(deployment_namespace,chain_key,asset_id) DO UPDATE SET canonical_address=EXCLUDED.canonical_address,
        execution_address=EXCLUDED.execution_address,vm_type=EXCLUDED.vm_type,implementation_id=EXCLUDED.implementation_id,
        code_sha256=EXCLUDED.code_sha256,first_height=EXCLUDED.first_height,last_height=EXCLUDED.last_height,
        historical_code_verified=EXCLUDED.historical_code_verified,capabilities_payload=EXCLUDED.capabilities_payload,observed_at=now()",
        &[&namespace,&chain,&asset_id,&canonical,&binding.payload.identity.execution_address,&binding.implementation.vm_type(),
          &binding.implementation.id(),&binding.code_sha256,&binding.first_height.to_string(),&binding.last_height.to_string(),
          &binding.historical,&payload]).map_err(db_error)?;
    Ok(())
}

fn successful_creation_receipt_in(
    tx: &mut postgres::Transaction<'_>,
    namespace: &str,
    chain: &str,
    creation: &Creation,
) -> NativeResult<()> {
    let row = tx
        .query_opt(
            "SELECT success,availability,receipt_payload FROM explorer.nuls_service_api_receipts
        WHERE deployment_namespace=$1 AND chain_key=$2 AND block_hash=$3 AND transaction_hash=$4",
            &[
                &namespace,
                &chain,
                &creation.block_hash,
                &creation.projected.hash,
            ],
        )
        .map_err(db_error)?
        .ok_or_else(|| invalid("historical creation receipt is missing"))?;
    let payload = row
        .get::<_, Option<String>>(2)
        .filter(|payload| payload.len() <= MAX_CREATION_BYTES)
        .ok_or_else(|| {
            invalid("historical creation receipt payload is missing or exceeds bound")
        })?;
    let receipt: nuls_api_bridge::ReceiptView = parse(&payload)?;
    if !row.get::<_, bool>(0)
        || row.get::<_, String>(1) != "available"
        || !receipt.success
        || !same_hex(&receipt.transaction_hash, &creation.projected.hash)
        || !same_hex(&receipt.block_hash, &creation.block_hash)
        || receipt.block_height != creation.height
        || receipt.transaction_index as usize != creation.position
        || receipt.log_count as usize != receipt.logs.len()
    {
        return Err(invalid(
            "historical creation receipt is failed, pruned or inconsistent",
        ));
    }
    Ok(())
}
fn persist_report(
    tx: &mut postgres::Transaction<'_>,
    namespace: &str,
    chain: &str,
    report: &AssetRuntimeReport,
) -> NativeResult<()> {
    let aggregate_payload = json(report)?;
    if aggregate_payload.len() > MAX_REPORT_BYTES {
        return Err(invalid("runtime verification report exceeds M2 bound"));
    }
    let mut payloads = vec![(REPORT_KEY.to_owned(), aggregate_payload)];
    for asset in &report.assets {
        if let Some(id) = asset.asset_id.as_ref() {
            payloads.push((id.clone(), json(asset)?));
        }
    }
    for (id, payload) in payloads {
        tx.execute("INSERT INTO explorer.nuls_service_api_asset_verifications
            (deployment_namespace,chain_key,asset_id,block_height,block_hash,verification_payload)
            VALUES($1,$2,$3,$4::text::numeric,$5,$6)
            ON CONFLICT(deployment_namespace,chain_key,asset_id) DO UPDATE SET block_height=EXCLUDED.block_height,
            block_hash=EXCLUDED.block_hash,verification_payload=EXCLUDED.verification_payload,observed_at=now()",
            &[&namespace,&chain,&id,&report.source_height.to_string(),&report.block_hash,&payload]).map_err(db_error)?;
    }
    Ok(())
}

/// Public route integration: SQL only, one bounded cached report. A changed
/// indexed tip, a future timestamp, or age >300 seconds revokes verification.
pub fn last_report(store: &PgQueryStore, chain: &str) -> NativeResult<Option<AssetRuntimeReport>> {
    check_chain(chain)?;
    store.with_read(|tx| {
        let row = tx
            .query_opt(
                "SELECT verification_payload,
            observed_at>now() OR now()-observed_at>INTERVAL '300 seconds'
            FROM explorer.nuls_service_api_asset_verifications
            WHERE deployment_namespace=$1 AND chain_key=$2 AND asset_id=$3",
                &[&store.namespace(), &chain, &REPORT_KEY],
            )
            .map_err(db_error)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let payload: String = row.get(0);
        if payload.len() > MAX_REPORT_BYTES {
            return Err(unavailable());
        }
        let mut report: AssetRuntimeReport = parse(&payload)?;
        if report.chain_key != chain
            || report.verification_scope != VERIFICATION_SCOPE
            || report.assets.len() > MAX_ASSETS
            || report
                .assets
                .iter()
                .any(|a| a.values.len() > MAX_HOLDERS + 4)
        {
            return Err(unavailable());
        }
        report.stale = row.get(1);
        if report.stale {
            invalidate(
                &mut report,
                "cached_runtime_observation_stale_or_future_dated",
            );
        }
        let head = read_head(tx, store.namespace(), chain)?;
        if !head.ready
            || head.generation != report.indexed_generation
            || head.height != Some(report.source_height)
            || head
                .hash
                .as_deref()
                .is_none_or(|hash| !same_hex(hash, &report.block_hash))
        {
            invalidate(
                &mut report,
                "indexed_tip_no_longer_matches_cached_observation",
            );
        }
        aggregate(&mut report);
        Ok(Some(report))
    })
}

/// At most the existing 32-contract background window and one 45-second RPC
/// budget. This is current catalog discovery only: it neither registers a
/// historical code binding nor copies snapshot supply/holders to the ledger.
pub fn discover_current_svm_catalog<S: RawChainSource + ?Sized>(
    store: &PgQueryStore,
    chain: &str,
    source: &S,
) -> NativeResult<usize> {
    check_chain(chain)?;
    let candidates = store
        .list_contracts_filtered(
            chain,
            &nuls_api_bridge::PageRequest {
                limit: CATALOG_CANDIDATES,
                cursor: None,
            },
            Some("svm"),
        )?
        .items;
    let mut budget = RpcBudget::new();
    let mut discovered = 0;
    for candidate in candidates.into_iter().take(CATALOG_CANDIDATES as usize) {
        let id = format!("vm-token:svm:{}", candidate.address);
        let visible = store.with_read(|tx| {
            match crate::postgres_assets::get_asset(tx, store.namespace(), chain, &id) {
                Ok(_) => Ok(true),
                Err(e) if e.code == NativeErrorCode::NotFound => Ok(false),
                Err(e) => Err(e),
            }
        })?;
        if visible {
            continue;
        }
        let Some(mut stored) = creation(store, chain, &candidate.address)? else {
            continue;
        };
        let original = match budget.query(|| original_creation(source, &stored)) {
            Ok(t) => t,
            Err(_) => continue,
        };
        if hydrate_stored_creation(store, chain, &mut stored, &original).is_err() {
            continue;
        }
        let Some(execution) = original.contract_address.as_deref() else {
            continue;
        };
        let code = match budget.query(|| source.contract_code(execution)) {
            Ok(c) => c,
            Err(_) => continue,
        };
        let snapshot = match budget.query(|| source.svm_account_data(execution)) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let added = store.with_writer(|tx| {
            crate::postgres_assets::upsert_current_svm_catalog(
                tx,
                store.namespace(),
                chain,
                &original,
                &code,
                &snapshot,
            )
        })?;
        discovered += usize::from(added);
    }
    Ok(discovered)
}

struct HistoricalCandidate {
    canonical: String,
    stored: Creation,
    original: TransactionView,
    code: ContractCodeView,
    implementation: AssetImplementation,
}

fn source_covers_anchor(info: &ChainInfo, head: &Head, height: u64) -> bool {
    info.api_version == crate::RAW_API_VERSION
        && info.chain_id == head.chain_id
        && info.best_height >= height
        && bytes(&info.best_hash, 64).is_ok_and(|hash| hash.len() == 64)
        && (info.best_height != height
            || head
                .hash
                .as_deref()
                .is_some_and(|hash| same_hex(hash, &info.best_hash)))
}

fn source_anchor<S: RawChainSource + ?Sized>(
    source: &S,
    budget: &mut RpcBudget,
    height: u64,
    hash: &str,
) -> NativeResult<()> {
    let block = budget.query(|| source.block_by_height(height, false))?;
    if block.header.height != height || !same_hex(&block.header.hash, hash) {
        return Err(invalid("historical source anchor changed"));
    }
    Ok(())
}

/// Historical bytecode registration has a fixed canonical endpoint, independent
/// of latest-state comparison. Appending a block does not invalidate a proof of
/// its earlier immutable prefix. No current balance/supply observation is made
/// here, and this path never clears any asset/history coverage flag.
fn refresh_historical_bindings<S: RawChainSource + ?Sized>(
    store: &PgQueryStore,
    chain: &str,
    declarations: &[TokenDeclaration],
    source: &S,
) -> NativeResult<usize> {
    check_chain(chain)?;
    let (started, window) = store.with_read(|tx| {
        Ok((
            read_head(tx, store.namespace(), chain)?,
            runtime_scope_window_in(tx, store.namespace(), chain, declarations)?,
        ))
    })?;
    let height = started
        .height
        .filter(|height| *height > 0)
        .ok_or_else(unavailable)?;
    let hash = started.hash.as_deref().ok_or_else(unavailable)?;
    if !started.ready {
        return Err(invalid("historical indexed anchor is not ready"));
    }
    let mut budget = RpcBudget::new();
    let before = budget.query(|| source.chain_info())?;
    if !source_covers_anchor(&before, &started, height) {
        return Err(invalid("historical source identity or height differs"));
    }
    source_anchor(source, &mut budget, height, hash)?;
    let mut candidates = Vec::new();
    for scope in window.assets {
        let canonical = crate::nuls_mars_rpc::normalized_contract_address(&scope.contract)?;
        let stored =
            store.with_read(|tx| creation_in(tx, store.namespace(), chain, &canonical, height))?;
        let Some(stored) = stored.filter(|creation| creation.no_delete) else {
            continue;
        };
        let original = match budget.query(|| original_creation(source, &stored)) {
            Ok(value) => value,
            Err(_) => continue,
        };
        if original.contract_input.is_none() {
            continue;
        }
        let code = match budget.query(|| source.contract_code(&canonical)) {
            Ok(value) => value,
            Err(_) => continue,
        };
        if code.vm_type.as_deref() != Some(scope.vm_type.as_str())
            || original.vm_type != code.vm_type
        {
            continue;
        }
        let code_bytes = match bytes(&code.code_hex, MAX_CODE_BYTES) {
            Ok(value) if !value.is_empty() => value,
            _ => continue,
        };
        let Some(implementation) =
            implementation(&scope.vm_type, &asset_effects::code_sha256(&code_bytes))
        else {
            continue;
        };
        candidates.push(HistoricalCandidate {
            canonical,
            stored,
            original,
            code,
            implementation,
        });
    }
    if candidates.is_empty() {
        return Ok(0);
    }
    let after = budget.query(|| source.chain_info())?;
    if !source_covers_anchor(&after, &started, height) {
        return Err(invalid("historical source no longer covers anchor"));
    }
    source_anchor(source, &mut budget, height, hash)?;
    store.with_writer(|tx| {
        tx.query_one(
            "SELECT branch_generation FROM explorer.nuls_service_api_chain_sync_state
            WHERE deployment_namespace=$1 AND chain_key=$2 FOR UPDATE",
            &[&store.namespace(), &chain],
        )
        .map_err(db_error)?;
        let head = read_head(tx, store.namespace(), chain)?;
        if !head.ready
            || head.branch_generation != started.branch_generation
            || head.height.is_none_or(|current| current < height)
            || anchor_finality_in(tx, store.namespace(), chain, height, hash)?.is_none()
        {
            return Err(invalid("historical indexed anchor or branch changed"));
        }
        let mut changed = 0;
        let mut completed = 0;
        let mut deferred = 0;
        for candidate in candidates {
            let mut asset_tx = tx.savepoint("historical_asset").map_err(db_error)?;
            let result = (|| {
                let tx = &mut asset_tx;
                let Some(mut stored) =
                    creation_in(tx, store.namespace(), chain, &candidate.canonical, height)?
                else {
                    return Err(invalid("historical canonical creation disappeared"));
                };
                let mut already_rich = candidate.stored.clone();
                already_rich.projected.contract_input = candidate.original.contract_input.clone();
                if stored != candidate.stored && stored != already_rich {
                    return Err(invalid(
                        "historical canonical creation payload or deletion changed",
                    ));
                }
                if !stored.no_delete {
                    return Err(invalid(
                        "historical creation deleted inside covered interval",
                    ));
                }
                successful_creation_receipt_in(tx, store.namespace(), chain, &stored)?;
                store.hydrate_creation_input_in(
                    tx,
                    chain,
                    (stored.height, &stored.block_hash, stored.position),
                    &candidate.original,
                )?;
                stored.projected.contract_input = candidate.original.contract_input.clone();
                let binding = build_binding(
                    &stored,
                    candidate.original,
                    candidate.code,
                    height,
                    candidate.implementation,
                )?;
                // EVM initialization bytes differ from its runtime bytes. They are
                // retained as input, but never promoted into historical code proof.
                if !binding.historical {
                    return Ok::<usize, NativeServiceError>(0);
                }
                let payload = json(&binding.payload)?;
                let identical: bool = tx
                .query_one(
                    "SELECT EXISTS(SELECT 1 FROM explorer.nuls_service_api_asset_implementations
                WHERE deployment_namespace=$1 AND chain_key=$2 AND asset_id=$3
                AND canonical_address=$4 AND execution_address=$5 AND code_sha256=$6
                AND first_height=$7::text::numeric AND last_height=$8::text::numeric
                AND historical_code_verified AND capabilities_payload::jsonb=$9::text::jsonb)",
                    &[
                        &store.namespace(),
                        &chain,
                        &binding.payload.identity.asset_id,
                        &candidate.canonical,
                        &binding.payload.identity.execution_address,
                        &binding.code_sha256,
                        &binding.first_height.to_string(),
                        &binding.last_height.to_string(),
                        &payload,
                    ],
                )
                .map_err(db_error)?
                .get(0);
                persist_binding(
                    tx,
                    store.namespace(),
                    chain,
                    &binding.payload.identity.asset_id,
                    &candidate.canonical,
                    &binding,
                )?;
                Ok(usize::from(!identical))
            })();
            match result {
                Ok(updated) => {
                    asset_tx.commit().map_err(db_error)?;
                    completed += 1;
                    changed += updated;
                }
                Err(_) => {
                    asset_tx.rollback().map_err(db_error)?;
                    deferred += 1;
                    eprintln!(
                        "historical asset proof deferred; other canonical assets remain eligible"
                    );
                }
            }
        }
        if completed == 0 && deferred > 0 {
            return Err(invalid("selected historical asset proofs were deferred"));
        }
        if changed > 0 {
            tx.execute(
                "UPDATE explorer.nuls_service_api_chain_sync_state
                SET publication_generation=publication_generation+1,updated_at=now()
                WHERE deployment_namespace=$1 AND chain_key=$2",
                &[&store.namespace(), &chain],
            )
            .map_err(db_error)?;
        }
        Ok(changed)
    })
}

/// Main's once-per-minute background poller entry point. The route does not
/// invoke this. There is no resident holder map or secret-bearing source copy.
pub fn refresh_if_due<S: RawChainSource + ?Sized>(
    store: &PgQueryStore,
    chain: &str,
    declarations: &[TokenDeclaration],
    source: &S,
) -> NativeResult<AssetRuntimeReport> {
    if let Some(report) = last_report(store, chain)? {
        if !report.stale && now()?.saturating_sub(report.observed_at) < REFRESH_SECONDS {
            return Ok(report);
        }
    }
    if refresh_historical_bindings(store, chain, declarations, source).is_err() {
        eprintln!("historical binding refresh deferred; canonical and current-state proof gates unchanged");
    }
    // Catalog observation is independent of an exact-tip ledger comparison.
    // Optional source failure must not prevent publishing an honest report.
    if discover_current_svm_catalog(store, chain, source).is_err() {
        eprintln!("SVM catalog discovery deferred; ledger and coverage unchanged");
    }
    reconcile_current_assets(store, chain, declarations, source)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AssetHistoryCursor {
    pub namespace: String,
    pub chain_key: String,
    #[serde(with = "height_string")]
    pub after_height: u64,
    pub after_hash: String,
    #[serde(with = "height_string")]
    pub tip_height: u64,
    pub tip_hash: String,
    pub indexed_generation: i64,
    /// Missing on older cursors: restart rather than infer branch continuity.
    #[serde(default)]
    pub branch_generation: Option<i64>,
    /// The original boundary's finality may advance, never regress.
    #[serde(default)]
    pub anchor_finality: Option<String>,
    pub registry_stamp: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct AssetHistoryReplayReport {
    pub eligible_bindings: usize,
    pub current_only_bindings: usize,
    pub visited_blocks: usize,
    pub applied_blocks: usize,
    pub skipped_blocks: usize,
    /// Effects accepted by the idempotent projector, not newly inserted rows.
    pub submitted_effects: usize,
    /// This describes the selected attested intervals, NOT complete holders
    /// or verified historical state. Coverage flags are never changed here.
    pub completed_selected_history: bool,
    /// True when this fixed boundary was fully scanned, even if excluded
    /// bindings or data gaps keep complete/verified claims false.
    #[serde(default)]
    pub selected_intervals_exhausted: bool,
    pub next_cursor: Option<AssetHistoryCursor>,
    pub unsupported: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AssetReconciliationRun {
    pub initial: AssetRuntimeReport,
    pub replay: AssetHistoryReplayReport,
    pub refreshed: AssetRuntimeReport,
}

#[derive(Debug, Clone, Serialize)]
struct HistoryBinding {
    asset_id: String,
    vm: String,
    canonical_address: String,
    execution_address: String,
    first: u64,
    last: u64,
}

struct HistoryContext {
    registry: AssetEffectsConfig,
    bindings: Vec<HistoryBinding>,
    current_only: usize,
    stamp: String,
}

fn replay_note(report: &mut AssetHistoryReplayReport, reason: &str) {
    if report.unsupported.len() < 24 && !report.unsupported.iter().any(|s| s == reason) {
        report.unsupported.push(reason.into());
    }
    report.completed_selected_history = false;
}

fn history_context_in(
    tx: &mut postgres::Transaction<'_>,
    namespace: &str,
    chain: &str,
) -> NativeResult<HistoryContext> {
    let registry = load_registry_in(tx, namespace, chain)?;
    let rows = tx
        .query(
            "SELECT asset_id,vm_type,canonical_address,execution_address,first_height::text,
        last_height::text,historical_code_verified,code_sha256,capabilities_payload
        FROM explorer.nuls_service_api_asset_implementations
        WHERE deployment_namespace=$1 AND chain_key=$2 AND vm_type IN('move','svm','wasm')
        ORDER BY asset_id LIMIT 17",
            &[&namespace, &chain],
        )
        .map_err(db_error)?;
    if rows.len() > MAX_ASSETS {
        return Err(invalid("historical custom registry exceeds bound"));
    }
    let mut bindings = Vec::new();
    let mut current_only = 0;
    let mut stamp_rows = Vec::new();
    for row in rows {
        let asset_id: String = row.get(0);
        let vm: String = row.get(1);
        let canonical: String = row.get(2);
        let execution: String = row.get(3);
        let first: String = row.get(4);
        let last: Option<String> = row.get(5);
        let historical: bool = row.get(6);
        let fingerprint: String = row.get(7);
        let payload: String = row.get(8);
        stamp_rows.push(json(&(
            &asset_id,
            &vm,
            &canonical,
            &execution,
            &first,
            &last,
            historical,
            &fingerprint,
            &payload,
        ))?);
        if !historical {
            current_only += 1;
            continue;
        }
        let first = first.parse::<u64>().map_err(|_| unavailable())?;
        let last = last
            .map(|s| s.parse::<u64>().map_err(|_| unavailable()))
            .transpose()?
            .unwrap_or(first);
        if first > last {
            return Err(invalid("historical custom code interval is invalid"));
        }
        // Match display aliases only for SQL discovery; decoder authorization
        // still uses the untouched original execution address in the registry.
        address(&execution)?;
        address(&canonical)?;
        bindings.push(HistoryBinding {
            asset_id,
            vm,
            canonical_address: canonical,
            execution_address: execution,
            first,
            last,
        });
    }
    Ok(HistoryContext {
        registry,
        bindings,
        current_only,
        stamp: asset_effects::code_sha256(json(&stamp_rows)?.as_bytes()),
    })
}

fn binding_aliases(binding: &HistoryBinding) -> NativeResult<Vec<String>> {
    let canonical = hex(address(&binding.canonical_address)?.as_bytes());
    let execution = hex(address(&binding.execution_address)?.as_bytes());
    Ok([
        binding.canonical_address.clone(),
        binding.execution_address.clone(),
        canonical.clone(),
        format!("0x{canonical}"),
        execution.clone(),
        format!("0x{execution}"),
    ]
    .into_iter()
    .collect::<BTreeSet<_>>()
    .into_iter()
    .collect())
}

fn history_page(
    store: &PgQueryStore,
    chain: &str,
    context: &HistoryContext,
    after_height: u64,
    after_hash: &str,
    tip: u64,
) -> NativeResult<Vec<(u64, String)>> {
    let mut addresses = Vec::new();
    let mut vms = Vec::new();
    let mut firsts = Vec::new();
    let mut lasts = Vec::new();
    for binding in &context.bindings {
        for alias in binding_aliases(binding)? {
            addresses.push(alias);
            vms.push(binding.vm.clone());
            firsts.push(binding.first.to_string());
            lasts.push(binding.last.min(tip).to_string());
        }
    }
    store.with_read(|tx| {
        // Contract-index seeks for at most 96 explicit address encodings; no scan of
        // the canonical block list, native transactions, or OFFSET pagination.
        let rows=tx.query("SELECT block_height::text,block_hash FROM (
            SELECT DISTINCT i.block_height,i.block_hash
            FROM UNNEST($3::text[],$4::text[],$5::text[],$6::text[]) scope(address,vm,first_height,last_height)
            JOIN explorer.nuls_service_api_transaction_inclusions i
              ON i.deployment_namespace=$1 AND i.chain_key=$2 AND i.contract_address=scope.address AND i.canonical
            JOIN explorer.nuls_service_api_blocks b
              ON b.deployment_namespace=i.deployment_namespace AND b.chain_key=i.chain_key AND b.hash=i.block_hash AND b.canonical
            WHERE i.vm_type=scope.vm AND i.transaction_type IN(15,16,17)
              AND i.block_height>=scope.first_height::numeric AND i.block_height<=scope.last_height::numeric
              AND (i.block_height,i.block_hash)>($7::text::numeric,$8)
            ORDER BY i.block_height,i.block_hash LIMIT 33) selected ORDER BY selected.block_height,selected.block_hash",
            &[&store.namespace(),&chain,&addresses,&vms,&firsts,&lasts,&after_height.to_string(),&after_hash]).map_err(db_error)?;
        rows.into_iter().map(|row|Ok((row.get::<_,String>(0).parse().map_err(|_|unavailable())?,row.get(1))))
            .collect::<NativeResult<Vec<_>>>()
    })
}

fn history_targets(
    block: &nuls_api_bridge::BlockView,
    bindings: &[HistoryBinding],
) -> NativeResult<BTreeSet<String>> {
    if !block.body_available
        || block
            .transactions
            .as_ref()
            .is_none_or(|txs| txs.len() > 8192)
    {
        return Err(invalid(
            "historical custom transaction body unavailable or overbound",
        ));
    }
    let mut scopes = Vec::new();
    for binding in bindings {
        scopes.push((binding, binding_aliases(binding)?));
    }
    let mut hashes = BTreeSet::new();
    for transaction in block.transactions.as_deref().unwrap_or_default() {
        if !matches!(transaction.transaction_type, 15..=17) {
            continue;
        }
        let Some(target) = transaction.contract_address.as_deref() else {
            continue;
        };
        let Ok(target) = address(target).map(|a| hex(a.as_bytes())) else {
            continue;
        };
        if scopes.iter().any(|(binding, aliases)| {
            block.header.height >= binding.first
                && block.header.height <= binding.last
                && transaction.vm_type.as_deref() == Some(binding.vm.as_str())
                && aliases.iter().any(|a| same_hex(a, &target))
        }) {
            hashes.insert(
                transaction
                    .hash
                    .trim_start_matches("0x")
                    .to_ascii_lowercase(),
            );
        }
    }
    Ok(hashes)
}

fn history_receipts(
    store: &PgQueryStore,
    chain: &str,
    block_hash: &str,
) -> NativeResult<Vec<nuls_api_bridge::ReceiptView>> {
    store.with_read(|tx| {
        let rows=tx.query("SELECT availability,receipt_payload FROM explorer.nuls_service_api_receipts
            WHERE deployment_namespace=$1 AND chain_key=$2 AND block_hash=$3 ORDER BY transaction_hash LIMIT 8193",
            &[&store.namespace(),&chain,&block_hash]).map_err(db_error)?;
        if rows.len()>8192 {return Err(invalid("historical block receipt count exceeds bound"));}
        let mut receipts=Vec::new();let mut total=0usize;
        for row in rows {
            if row.get::<_,String>(0)!="available" {continue;}
            let Some(payload)=row.get::<_,Option<String>>(1) else {continue;};
            total=total.checked_add(payload.len()).ok_or_else(unavailable)?;
            if total>HISTORY_RECORD_BYTES {return Err(invalid("historical block receipts exceed byte bound"));}
            receipts.push(parse::<nuls_api_bridge::ReceiptView>(&payload)?);
        }
        Ok(receipts)
    })
}

fn scoped_history_report(
    block: &nuls_api_bridge::BlockView,
    receipts: &[nuls_api_bridge::ReceiptView],
    registry: &AssetEffectsConfig,
    targets: &BTreeSet<String>,
) -> NativeResult<asset_effects::ExtractionReport> {
    if targets.is_empty() {
        return Err(invalid(
            "selected historical block has no retained target inputs",
        ));
    }
    let mut seen = BTreeSet::new();
    for receipt in receipts {
        let hash = receipt
            .transaction_hash
            .trim_start_matches("0x")
            .to_ascii_lowercase();
        if targets.contains(&hash)
            && (!same_hex(&receipt.block_hash, &block.header.hash)
                || receipt.block_height != block.header.height
                || !seen.insert(hash))
        {
            return Err(invalid(
                "historical target receipt association is ambiguous",
            ));
        }
    }
    if !targets.is_subset(&seen) {
        return Err(invalid("historical target receipt gap"));
    }
    let mut report = asset_effects::extract_asset_effects(block, receipts, registry);
    report.effects.retain(|effect| {
        effect.source == asset_effects::AssetEffectSource::VerifiedFixtureInput
            && targets.contains(&effect.transaction_hash)
    });
    let ids = report
        .effects
        .iter()
        .map(|effect| effect.asset_id.as_str())
        .collect::<BTreeSet<_>>();
    report
        .implementations
        .retain(|proof| ids.contains(proof.asset_id.as_str()));
    report.unsupported.retain(|proof| {
        proof
            .transaction_hash
            .as_deref()
            .is_none_or(|hash| targets.contains(hash))
    });
    // Don't hide structural or targeted extraction failures. Unrelated VM
    // transactions in the same block may remain unsupported independently.
    if report.proofs_truncated || !report.unsupported.is_empty() {
        return Err(invalid(
            "historical target inputs/code/operation unsupported or incomplete",
        ));
    }
    // Full ordered membership is independently checked by the pure extractor;
    // empty output on malformed structure cannot be treated as successful replay.
    if block.header.transaction_count as usize != block.transaction_hashes.len()
        || block
            .transactions
            .as_ref()
            .is_none_or(|txs| txs.len() != block.transaction_hashes.len())
    {
        return Err(invalid("historical ordered block membership incomplete"));
    }
    Ok(report)
}

fn history_cursor_matches(
    cursor: &AssetHistoryCursor,
    namespace: &str,
    chain: &str,
    head: &Head,
    stamp: &str,
) -> bool {
    cursor.namespace == namespace
        && cursor.chain_key == chain
        && head.ready
        && head
            .height
            .is_some_and(|height| height >= cursor.tip_height)
        && (head.height != Some(cursor.tip_height)
            || head
                .hash
                .as_deref()
                .is_some_and(|hash| same_hex(hash, &cursor.tip_hash)))
        && head.generation >= cursor.indexed_generation
        && cursor.branch_generation == Some(head.branch_generation)
        && cursor
            .anchor_finality
            .as_deref()
            .is_some_and(|finality| finality_rank(finality).is_some())
        && bytes(&cursor.tip_hash, 64).is_ok_and(|b| b.len() == 64)
        && cursor.registry_stamp == stamp
        && cursor.after_height <= cursor.tip_height
        && (cursor.after_height == 0 || bytes(&cursor.after_hash, 64).is_ok_and(|b| b.len() == 64))
}

fn finality_rank(finality: &str) -> Option<u8> {
    match finality {
        "observed" => Some(0),
        "safe" => Some(1),
        "finalized" => Some(2),
        _ => None,
    }
}

fn anchor_finality_in(
    tx: &mut postgres::Transaction<'_>,
    namespace: &str,
    chain: &str,
    height: u64,
    hash: &str,
) -> NativeResult<Option<String>> {
    Ok(tx.query_opt("SELECT finality FROM explorer.nuls_service_api_blocks
        WHERE deployment_namespace=$1 AND chain_key=$2 AND height=$3::text::numeric AND hash=$4 AND canonical",
        &[&namespace,&chain,&height.to_string(),&hash]).map_err(db_error)?.map(|r|r.get(0)))
}

fn anchor_finality_matches(original: &str, current: Option<&str>) -> bool {
    finality_rank(original)
        .zip(current.and_then(finality_rank))
        .is_some_and(|(old, new)| new >= old)
}

// Keep the separately validated scope, anchor, branch and registry proof fields
// explicit at this security boundary rather than collapsing them into an
// untyped positional container.
#[allow(clippy::too_many_arguments)]
fn replay_cursor(
    namespace: &str,
    chain: &str,
    height: u64,
    hash: String,
    tip: u64,
    tip_hash: &str,
    branch: i64,
    finality: &str,
    head: &Head,
    stamp: &str,
) -> AssetHistoryCursor {
    AssetHistoryCursor {
        namespace: namespace.into(),
        chain_key: chain.into(),
        after_height: height,
        after_hash: hash,
        tip_height: tip,
        tip_hash: tip_hash.into(),
        indexed_generation: head.generation,
        branch_generation: Some(branch),
        anchor_finality: Some(finality.into()),
        registry_stamp: stamp.into(),
    }
}

/// Explicit maintenance only. Iterates selected attested custom-contract
/// blocks with keyset pages; it NEVER walks all canonical blocks or reprojects
/// the native prefix. Current-only code rows cannot authorize historical input.
pub fn replay_verified_custom_history(
    store: &PgQueryStore,
    chain: &str,
) -> NativeResult<AssetHistoryReplayReport> {
    replay_verified_custom_history_from(store, chain, None)
}

/// Resume a fixed historical boundary across append-only commits and receipt
/// hydration: branch generation, canonical anchor and exact registry stamp
/// must still match. Finalized/safe anchor protection cannot regress.
/// Publication generation may advance. Repeated completed passes are safe:
/// the existing normalized projector deduplicates immutable effect keys.
pub fn replay_verified_custom_history_from(
    store: &PgQueryStore,
    chain: &str,
    after: Option<&AssetHistoryCursor>,
) -> NativeResult<AssetHistoryReplayReport> {
    check_chain(chain)?;
    let (mut expected, context) = store.with_read(|tx| {
        Ok((
            read_head(tx, store.namespace(), chain)?,
            history_context_in(tx, store.namespace(), chain)?,
        ))
    })?;
    let mut report = AssetHistoryReplayReport {
        eligible_bindings: context.bindings.len(),
        current_only_bindings: context.current_only,
        ..Default::default()
    };
    if !expected.ready || expected.height.is_none() || expected.hash.is_none() {
        replay_note(&mut report, "indexed_tip_not_ready_for_historical_replay");
        return Ok(report);
    }
    if context.bindings.is_empty() {
        replay_note(
            &mut report,
            "no_historically_attested_custom_bindings_current_code_is_not_proof",
        );
        return Ok(report);
    }
    let (tip, tip_hash, anchor_finality, mut height, mut hash) = if let Some(cursor) = after {
        if !history_cursor_matches(cursor, store.namespace(), chain, &expected, &context.stamp) {
            return Err(invalid(
                "historical replay cursor is stale or belongs to another scope",
            ));
        }
        let finality = cursor
            .anchor_finality
            .clone()
            .ok_or_else(|| invalid("historical replay anchor finality missing"))?;
        let current = store.with_read(|tx| {
            anchor_finality_in(
                tx,
                store.namespace(),
                chain,
                cursor.tip_height,
                &cursor.tip_hash,
            )
        })?;
        if !anchor_finality_matches(&finality, current.as_deref()) {
            return Err(invalid(
                "historical replay anchor is orphaned or finality regressed",
            ));
        }
        (
            cursor.tip_height,
            cursor.tip_hash.clone(),
            finality,
            cursor.after_height,
            cursor.after_hash.clone(),
        )
    } else {
        let tip = expected.height.ok_or_else(unavailable)?;
        let hash = expected.hash.clone().ok_or_else(unavailable)?;
        let finality = store
            .with_read(|tx| anchor_finality_in(tx, store.namespace(), chain, tip, &hash))?
            .ok_or_else(|| invalid("historical replay boundary is not canonical"))?;
        (tip, hash, finality, 0, String::new())
    };
    let branch = expected.branch_generation;
    if context.current_only > 0 {
        replay_note(
            &mut report,
            "current_only_custom_bindings_excluded_from_history",
        );
    }
    if context.bindings.iter().any(|binding| binding.last < tip) {
        replay_note(
            &mut report,
            "attested_code_interval_does_not_cover_indexed_tip",
        );
    }
    loop {
        let mut page = history_page(store, chain, &context, height, &hash, tip)?;
        if page.is_empty() {
            report.selected_intervals_exhausted = true;
            report.completed_selected_history = report.unsupported.is_empty();
            return Ok(report);
        }
        let more = page.len() > HISTORY_PAGE_BLOCKS;
        page.truncate(HISTORY_PAGE_BLOCKS);
        for (block_height, block_hash) in page {
            if report.visited_blocks == HISTORY_PASS_BLOCKS {
                report.next_cursor = Some(replay_cursor(
                    store.namespace(),
                    chain,
                    height,
                    hash,
                    tip,
                    &tip_hash,
                    branch,
                    &anchor_finality,
                    &expected,
                    &context.stamp,
                ));
                replay_note(
                    &mut report,
                    "historical_replay_pass_limit_reached_resume_required",
                );
                return Ok(report);
            }
            let previous_height = height;
            let previous_hash = hash.clone();
            height = block_height;
            hash = block_hash.clone();
            report.visited_blocks += 1;
            let prepared = (|| {
                let indexed = store.get_block(chain, &block_hash)?;
                if !indexed.canonical
                    || indexed.block.header.height != block_height
                    || !same_hex(&indexed.block.header.hash, &block_hash)
                {
                    return Err(invalid("historical selected block changed"));
                }
                let targets = history_targets(&indexed.block, &context.bindings)?;
                let receipts = history_receipts(store, chain, &block_hash)?;
                scoped_history_report(&indexed.block, &receipts, &context.registry, &targets)
            })();
            let extracted = match prepared {
                Ok(report) => report,
                Err(_) => {
                    report.skipped_blocks += 1;
                    replay_note(
                        &mut report,
                        "selected_block_inputs_receipts_or_execution_binding_incomplete",
                    );
                    continue;
                }
            };
            let count = extracted.effects.len();
            let committed=store.with_writer(|tx| {
                let live=read_head(tx,store.namespace(),chain)?;
                let guard=replay_cursor(store.namespace(),chain,previous_height,previous_hash.clone(),tip,&tip_hash,
                    branch,&anchor_finality,&expected,&context.stamp);
                if !history_cursor_matches(&guard,store.namespace(),chain,&live,&context.stamp)
                    || !anchor_finality_matches(&anchor_finality,anchor_finality_in(tx,store.namespace(),chain,tip,&tip_hash)?.as_deref()) {
                    return Err(invalid("indexed_branch_or_anchor_changed_during_historical_replay"));
                }
                let fresh=history_context_in(tx,store.namespace(),chain)?;
                if fresh.stamp!=context.stamp {return Err(invalid("registry_attestation_changed_during_historical_replay"));}
                let canonical: bool=tx.query_one("SELECT EXISTS(SELECT 1 FROM explorer.nuls_service_api_blocks
                    WHERE deployment_namespace=$1 AND chain_key=$2 AND hash=$3 AND height=$4::text::numeric AND canonical)",
                    &[&store.namespace(),&chain,&block_hash,&block_height.to_string()]).map_err(db_error)?.get(0);
                if !canonical {return Err(invalid("historical block is no longer canonical"));}
                if count>0 {
                    crate::postgres_assets::apply_verified_fixture_report(tx,store.namespace(),chain,&extracted)?;
                    tx.execute("UPDATE explorer.nuls_service_api_chain_sync_state SET publication_generation=publication_generation+1
                        WHERE deployment_namespace=$1 AND chain_key=$2",&[&store.namespace(),&chain]).map_err(db_error)?;
                }
                read_head(tx,store.namespace(),chain)
            });
            match committed {
                Ok(head) => {
                    expected = head;
                    report.applied_blocks += usize::from(count > 0);
                    report.submitted_effects += count;
                }
                Err(_) => {
                    // Retry the rejected block, not an earlier completed page.
                    // A branch/stamp change still causes this cursor to fail
                    // closed on the next pass; no source proof is weakened.
                    report.next_cursor = Some(replay_cursor(
                        store.namespace(),
                        chain,
                        previous_height,
                        previous_hash,
                        tip,
                        &tip_hash,
                        branch,
                        &anchor_finality,
                        &expected,
                        &context.stamp,
                    ));
                    report.skipped_blocks += 1;
                    replay_note(
                        &mut report,
                        "transactional_historical_projection_rejected_or_tip_changed",
                    );
                    return Ok(report);
                }
            }
        }
        if !more {
            report.selected_intervals_exhausted = true;
            report.completed_selected_history = report.unsupported.is_empty();
            return Ok(report);
        }
    }
}

/// Main CLI `--reconcile-assets-once`: first publish honest initial values and
/// code bindings, then replay only proven custom intervals, then repeat the
/// exact same source observation pipeline without the 60-second cache shortcut.
/// No declaration supply or current snapshot is used to seed the event ledger.
pub fn reconcile_assets_once<S: RawChainSource + ?Sized>(
    store: &PgQueryStore,
    chain: &str,
    declarations: &[TokenDeclaration],
    source: &S,
) -> NativeResult<AssetReconciliationRun> {
    let initial = reconcile_current_assets(store, chain, declarations, source)?;
    // Each binding's stored code/creation/range attestation independently
    // gates replay. One asset's current observation failure must not suppress
    // another asset's already-proven historical interval.
    let replay = replay_verified_custom_history(store, chain)?;
    let refreshed = reconcile_current_assets(store, chain, declarations, source)?;
    Ok(AssetReconciliationRun {
        initial,
        replay,
        refreshed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use nuls_api_bridge::{
        AccountView, BlockView, ContractSimulationView, ContractStorageView, ReceiptView,
        SvmAccountDataView,
    };
    use nuls_core::{ChainId, CryptoSuite};
    use std::sync::Mutex;

    struct MockSource {
        info: ChainInfo,
        block: Option<BlockView>,
        evm: String,
        snapshot: Option<SvmAccountDataView>,
        simulation: Option<ContractSimulationView>,
        calls: Mutex<Vec<(String, String)>>,
        requests: Mutex<Vec<ContractSimulationRequest>>,
    }
    impl MockSource {
        fn new() -> Self {
            Self {
                info: tip(37, "aa"),
                block: None,
                evm: format!("0x{:064x}", 5),
                snapshot: None,
                simulation: None,
                calls: Mutex::new(Vec::new()),
                requests: Mutex::new(Vec::new()),
            }
        }
    }
    impl RawChainSource for MockSource {
        fn chain_info(&self) -> NativeResult<ChainInfo> {
            Ok(self.info.clone())
        }
        fn block_by_height(&self, _: u64, _: bool) -> NativeResult<BlockView> {
            self.block.clone().ok_or_else(unavailable)
        }
        fn receipt_by_hash(&self, _: &str) -> NativeResult<ReceiptView> {
            Err(unavailable())
        }
        fn account(&self, _: &str) -> NativeResult<AccountView> {
            Err(unavailable())
        }
        fn contract_code(&self, _: &str) -> NativeResult<ContractCodeView> {
            Err(unavailable())
        }
        fn contract_storage(&self, _: &str, _: &str) -> NativeResult<ContractStorageView> {
            Err(unavailable())
        }
        fn evm_call(&self, to: &str, input: &str) -> NativeResult<String> {
            self.calls.lock().unwrap().push((to.into(), input.into()));
            Ok(self.evm.clone())
        }
        fn svm_account_data(&self, target: &str) -> NativeResult<SvmAccountDataView> {
            self.calls
                .lock()
                .unwrap()
                .push((target.into(), "NSTK1".into()));
            self.snapshot.clone().ok_or_else(unavailable)
        }
        fn contract_simulate(
            &self,
            request: ContractSimulationRequest,
        ) -> NativeResult<ContractSimulationView> {
            self.requests.lock().unwrap().push(request);
            self.simulation.clone().ok_or_else(unavailable)
        }
    }
    fn tip(height: u64, hash: &str) -> ChainInfo {
        ChainInfo {
            api_version: crate::RAW_API_VERSION.into(),
            chain_id: 2,
            best_height: height,
            best_hash: hash.repeat(64),
            consensus_confirmed_height: height,
            network_confirmed_height: height,
            execution_light: false,
        }
    }
    fn target() -> Address {
        Address::from_public_key_hash(
            ChainId::new(2).unwrap(),
            AddressType::Contract,
            CryptoSuite::Ed25519,
            [9; 64],
        )
    }
    fn owner() -> Address {
        Address::from_public_key_hash(
            ChainId::new(2).unwrap(),
            AddressType::External,
            CryptoSuite::PqHigh,
            [7; 64],
        )
    }
    fn declaration(vm: &str) -> TokenDeclaration {
        TokenDeclaration {
            vm_type: vm.into(),
            contract: hex(target().as_bytes()),
            name: "fixture".into(),
            symbol: "FT".into(),
            decimals: 8,
            supply: "999999999999999999999999999999999999999".into(),
        }
    }

    fn catalog_scope(seed: u8) -> CatalogRuntimeAsset {
        let target = Address::from_public_key_hash(
            ChainId::new(2).unwrap(),
            AddressType::Contract,
            CryptoSuite::PqHigh,
            [seed; 64],
        );
        let contract = hex(target.as_bytes());
        CatalogRuntimeAsset {
            asset_id: format!("vm-token:svm:{contract}"),
            contract,
            code_sha256: asset_effects::SVM_FIXTURE_SHA256.into(),
        }
    }

    struct HistoricalSource {
        blocks: BTreeMap<u64, BlockView>,
        code: ContractCodeView,
        best: std::sync::atomic::AtomicU64,
        mutation: Mutex<Option<&'static str>>,
        url: String,
        namespace: String,
        changed_source_anchor: std::sync::atomic::AtomicBool,
    }

    impl RawChainSource for HistoricalSource {
        fn chain_info(&self) -> NativeResult<ChainInfo> {
            let height = self.best.load(std::sync::atomic::Ordering::Relaxed);
            Ok(tip(height, "aa"))
        }
        fn block_by_height(&self, height: u64, _: bool) -> NativeResult<BlockView> {
            let mut block = self.blocks.get(&height).cloned().ok_or_else(unavailable)?;
            if height == 3
                && self
                    .changed_source_anchor
                    .load(std::sync::atomic::Ordering::Relaxed)
            {
                block.header.hash = "ee".repeat(64);
            }
            Ok(block)
        }
        fn contract_code(&self, requested: &str) -> NativeResult<ContractCodeView> {
            if let Some(action) = self.mutation.lock().unwrap().take() {
                self.best.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if action == "source-anchor" {
                    self.changed_source_anchor
                        .store(true, std::sync::atomic::Ordering::Relaxed);
                }
                let mut client = postgres::Client::connect(&self.url, postgres::NoTls).unwrap();
                if action.starts_with("receipt-") {
                    let hash = format!("0x{}", "11".repeat(64));
                    match action {
                        "receipt-missing" => {
                            client.execute("DELETE FROM explorer.nuls_service_api_receipts WHERE deployment_namespace=$1 AND transaction_hash=$2",&[&self.namespace,&hash]).unwrap();
                        }
                        "receipt-column" => {
                            client.execute("UPDATE explorer.nuls_service_api_receipts SET success=false WHERE deployment_namespace=$1 AND transaction_hash=$2",&[&self.namespace,&hash]).unwrap();
                        }
                        "receipt-pruned" => {
                            client.execute("UPDATE explorer.nuls_service_api_receipts SET availability='pruned' WHERE deployment_namespace=$1 AND transaction_hash=$2",&[&self.namespace,&hash]).unwrap();
                        }
                        _ => {
                            let (field, value) = match action {
                                "receipt-failed" | "receipt-one-of-two" => {
                                    ("success", serde_json::json!(false))
                                }
                                "receipt-hash" => {
                                    ("transaction_hash", serde_json::json!("ee".repeat(64)))
                                }
                                "receipt-block" => {
                                    ("block_hash", serde_json::json!("ee".repeat(64)))
                                }
                                "receipt-height" => ("block_height", serde_json::json!(2)),
                                "receipt-position" => ("transaction_index", serde_json::json!(1)),
                                _ => panic!("unknown receipt regression"),
                            };
                            client.execute("UPDATE explorer.nuls_service_api_receipts SET receipt_payload=jsonb_set(receipt_payload::jsonb,$3::text[],$4::text::jsonb)::text WHERE deployment_namespace=$1 AND transaction_hash=$2",&[&self.namespace,&hash,&vec![field.to_string()],&value.to_string()]).unwrap();
                        }
                    }
                }
                match action {
                    "reorg" => {
                        client.execute("UPDATE explorer.nuls_service_api_chain_sync_state SET branch_generation=branch_generation+1 WHERE deployment_namespace=$1",&[&self.namespace]).unwrap();
                    }
                    "anchor" => {
                        client.execute("UPDATE explorer.nuls_service_api_blocks SET canonical=false WHERE deployment_namespace=$1 AND height=3",&[&self.namespace]).unwrap();
                    }
                    "input" => {
                        client.execute("UPDATE explorer.nuls_service_api_transaction_inclusions SET transaction_payload=jsonb_set(transaction_payload::jsonb,'{contract_input}','\"ffff\"'::jsonb)::text WHERE deployment_namespace=$1 AND transaction_type=15",&[&self.namespace]).unwrap();
                    }
                    "position" => {
                        client.execute("UPDATE explorer.nuls_service_api_transaction_inclusions SET transaction_index=1 WHERE deployment_namespace=$1 AND transaction_type=15",&[&self.namespace]).unwrap();
                    }
                    "delete" => {
                        let hash = "99".repeat(64);
                        let hash = format!("0x{hash}");
                        client.execute("INSERT INTO explorer.nuls_service_api_transactions (deployment_namespace,chain_key,hash,transaction_type,transaction_time,size_bytes,source_api_version) VALUES($1,'mars-testnet',$2,17,2,100,'v1')",&[&self.namespace,&hash]).unwrap();
                        client.execute("INSERT INTO explorer.nuls_service_api_transaction_inclusions
                            (deployment_namespace,chain_key,block_hash,transaction_hash,transaction_index,canonical,availability,block_height,contract_address,transaction_type)
                            VALUES($1,'mars-testnet',$2,$3,1,true,'available',2,$4,17)",
                            &[&self.namespace,&format!("0x{}","02".repeat(64)),&hash,&self.code.address]).unwrap();
                    }
                    "append" => {
                        let block = historical_block_view(4, "04", "03", vec![]);
                        let payload = json(&block).unwrap();
                        client.execute("INSERT INTO explorer.nuls_service_api_blocks
                            (deployment_namespace,chain_key,hash,height,parent_hash,state_root,merkle_root,block_time,transaction_count,canonical,finality,body_available,source_api_version,block_payload)
                            VALUES($1,'mars-testnet',$2,4,$3,'00','00',4,0,true,'observed',true,'v1',$4)",
                            &[&self.namespace,&format!("0x{}","04".repeat(64)),&format!("0x{}","03".repeat(64)),&payload]).unwrap();
                        client.execute("UPDATE explorer.nuls_service_api_chain_sync_state SET canonical_head_height=4,canonical_head_hash=$2,canonical_block_count=4,publication_generation=publication_generation+1 WHERE deployment_namespace=$1",&[&self.namespace,&format!("0x{}","04".repeat(64))]).unwrap();
                    }
                    _ => {}
                }
            }
            let mut code = self.code.clone();
            code.address = requested.to_owned();
            Ok(code)
        }
        fn receipt_by_hash(&self, _: &str) -> NativeResult<ReceiptView> {
            Err(unavailable())
        }
        fn account(&self, _: &str) -> NativeResult<AccountView> {
            Err(unavailable())
        }
        fn contract_storage(&self, _: &str, _: &str) -> NativeResult<ContractStorageView> {
            Err(unavailable())
        }
    }

    fn historical_block_view(
        height: u64,
        id: &str,
        parent: &str,
        transactions: Vec<TransactionView>,
    ) -> BlockView {
        BlockView {
            header: nuls_api_bridge::BlockHeaderView {
                height,
                hash: id.repeat(64),
                parent_hash: parent.repeat(64),
                state_root: "00".repeat(64),
                merkle_root: "00".repeat(64),
                time: height,
                transaction_count: transactions.len() as u32,
            },
            body_available: true,
            transaction_hashes: transactions
                .iter()
                .map(|transaction| transaction.hash.clone())
                .collect(),
            transactions: Some(transactions),
        }
    }

    struct HistoricalFixture {
        store: Option<PgQueryStore>,
        source: HistoricalSource,
        declaration: TokenDeclaration,
    }
    impl HistoricalFixture {
        fn new(action: Option<&'static str>) -> Self {
            let url = std::env::var("NULS_SERVICE_API_TEST_DATABASE_URL")
                .expect("explicit disposable database required");
            crate::migrate_query_store(&url).unwrap();
            let namespace = format!(
                "historical-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            );
            let store = PgQueryStore::connect(&url, &namespace).unwrap();
            let manifest:crate::ChainManifest=serde_json::from_value(serde_json::json!({"schemaVersion":1,"key":"mars-testnet","adapter":"nuls-mars",
                "identity":{"expectedChainId":2,"displayName":"Historical test","shortName":"H","nativeAsset":{"symbol":"NULS","decimals":12}},
                "endpoints":{"apiBaseUrlEnv":"HISTORICAL_TEST_API"},"finality":{"mode":"confirmations","confirmations":12},
                "capabilities":{"blocks":true,"transactions":true,"contracts":true,"assets":true,"svm":true}})).unwrap();
            store.register_chain(&manifest).unwrap();
            let target = catalog_scope(10).contract;
            let code = ContractCodeView {
                address: target.clone(),
                vm_type: Some("svm".into()),
                code_hex: "4e53564d310095000000aac9eb63b7000000000000009d00000000000000".into(),
            };
            let mut creation = binding(AssetImplementation::NulsSvmTokenV1)
                .payload
                .creation;
            creation.hash = "11".repeat(64);
            creation.block_hash = Some("01".repeat(64));
            creation.block_height = Some(1);
            creation.size_bytes = 100;
            creation.contract_address = Some(target.clone());
            creation.contract_input = None;
            let mut initialization = creation.clone();
            initialization.hash = "22".repeat(64);
            initialization.transaction_type = 16;
            initialization.block_hash = Some("02".repeat(64));
            initialization.block_height = Some(2);
            initialization.inputs = vec![nuls_api_bridge::TransactionCoinView {
                address: hex(owner().as_bytes()),
                amount: "0".into(),
            }];
            let mut input = b"NSTI1\0".to_vec();
            input.extend([0, 6]);
            input.extend(500u64.to_le_bytes());
            input.extend([7; 32]);
            initialization.contract_input = Some(hex(&input));
            let mut blocks = BTreeMap::new();
            blocks.insert(1, historical_block_view(1, "01", "00", vec![creation]));
            blocks.insert(
                2,
                historical_block_view(2, "02", "01", vec![initialization]),
            );
            blocks.insert(3, historical_block_view(3, "03", "02", vec![]));
            // This source already has a newer block. The test action appends
            // its SQL projection during the historical comparison.
            blocks.insert(4, historical_block_view(4, "04", "03", vec![]));
            if action == Some("receipt-one-of-two") {
                let other = catalog_scope(11).contract;
                let mut creation = blocks[&1].transactions.as_ref().unwrap()[0].clone();
                creation.hash = "33".repeat(64);
                creation.block_hash = Some("02".repeat(64));
                creation.block_height = Some(2);
                creation.contract_address = Some(other.clone());
                let second = blocks.get_mut(&2).unwrap();
                second.header.transaction_count += 1;
                second.transaction_hashes.push(creation.hash.clone());
                second.transactions.as_mut().unwrap().push(creation);
                let mut initialization = blocks[&2].transactions.as_ref().unwrap()[0].clone();
                initialization.hash = "44".repeat(64);
                initialization.block_hash = Some("03".repeat(64));
                initialization.block_height = Some(3);
                initialization.contract_address = Some(other);
                blocks.insert(
                    3,
                    historical_block_view(3, "03", "02", vec![initialization]),
                );
            }
            for (height, block) in blocks.range(..=3) {
                let receipts = block
                    .transactions
                    .as_deref()
                    .unwrap()
                    .iter()
                    .enumerate()
                    .map(|(position, transaction)| ReceiptView {
                        transaction_hash: transaction.hash.clone(),
                        block_hash: block.header.hash.clone(),
                        block_height: *height,
                        transaction_index: position as u32,
                        success: true,
                        gas_used: 1,
                        effective_gas_price: "0".into(),
                        contract_address: transaction.contract_address.clone(),
                        log_count: 0,
                        logs: vec![],
                    })
                    .collect();
                store
                    .commit_block(
                        "mars-testnet",
                        block.clone(),
                        crate::IndexFinality::Finalized,
                        receipts,
                    )
                    .unwrap();
            }
            store
                .reconcile_tip("mars-testnet", 3, &"03".repeat(64))
                .unwrap();
            blocks.get_mut(&1).unwrap().transactions.as_mut().unwrap()[0].contract_input =
                Some(code.code_hex.clone());
            if action == Some("receipt-one-of-two") {
                blocks.get_mut(&2).unwrap().transactions.as_mut().unwrap()[1].contract_input =
                    Some(code.code_hex.clone());
            }
            let declaration = TokenDeclaration {
                vm_type: "svm".into(),
                contract: target,
                name: "Existing".into(),
                symbol: "OLD".into(),
                decimals: 6,
                supply: "999999999999".into(),
            };
            let source = HistoricalSource {
                blocks,
                code,
                best: std::sync::atomic::AtomicU64::new(4),
                mutation: Mutex::new(action),
                url,
                namespace,
                changed_source_anchor: std::sync::atomic::AtomicBool::new(false),
            };
            Self {
                store: Some(store),
                source,
                declaration,
            }
        }
        fn store(&self) -> &PgQueryStore {
            self.store.as_ref().unwrap()
        }
        fn scalar(&self, sql: &str) -> i64 {
            postgres::Client::connect(&self.source.url, postgres::NoTls)
                .unwrap()
                .query_one(sql, &[&self.source.namespace])
                .unwrap()
                .get(0)
        }
    }
    impl Drop for HistoricalFixture {
        fn drop(&mut self) {
            self.store.take();
            if let Ok(mut client) = postgres::Client::connect(&self.source.url, postgres::NoTls) {
                for table in [
                    "asset_verifications",
                    "asset_implementations",
                    "asset_reconciliations",
                    "asset_balances",
                    "asset_effects",
                    "assets",
                    "address_activity",
                    "receipt_logs",
                    "receipts",
                    "transaction_inclusions",
                    "transactions",
                    "blocks",
                    "reorg_events",
                    "accounts",
                    "contract_code",
                    "contract_storage",
                    "ingest_leases",
                    "chain_sync_state",
                    "chains",
                ] {
                    let _=client.execute(&format!("DELETE FROM explorer.nuls_service_api_{table} WHERE deployment_namespace=$1"),&[&self.source.namespace]);
                }
            }
        }
    }

    #[test]
    #[ignore = "requires explicit disposable local PostgreSQL; historical fixture uses committed migrations"]
    fn postgres_z_historical_registration_replays_a_fixed_prefix_while_source_and_index_advance() {
        let fixture = HistoricalFixture::new(Some("append"));
        let declarations = [fixture.declaration.clone()];
        assert_eq!(
            refresh_historical_bindings(
                fixture.store(),
                "mars-testnet",
                &declarations,
                &fixture.source
            )
            .unwrap(),
            1
        );
        assert_eq!(
            fixture
                .source
                .best
                .load(std::sync::atomic::Ordering::Relaxed),
            5
        );
        assert_eq!(fixture.scalar("SELECT count(*) FROM explorer.nuls_service_api_asset_implementations WHERE deployment_namespace=$1 AND historical_code_verified AND first_height=1 AND last_height=3"),1);
        assert!(fixture
            .store()
            .get_transaction("mars-testnet", &"11".repeat(64))
            .unwrap()
            .transaction
            .contract_input
            .is_some());
        let replay =
            replay_verified_custom_history_from(fixture.store(), "mars-testnet", None).unwrap();
        assert_eq!(replay.submitted_effects, 1);
        assert_eq!(fixture.scalar("SELECT count(*) FROM explorer.nuls_service_api_asset_effects WHERE deployment_namespace=$1 AND source='verifiedfixture' AND amount=500 AND kind='mint' AND canonical"),1);
        assert_eq!(
            refresh_historical_bindings(
                fixture.store(),
                "mars-testnet",
                &declarations,
                &fixture.source
            )
            .unwrap(),
            1,
            "new invocation may extend its fixed endpoint to appended height4"
        );
        let generation=fixture.scalar("SELECT publication_generation FROM explorer.nuls_service_api_chain_sync_state WHERE deployment_namespace=$1");
        assert_eq!(
            refresh_historical_bindings(
                fixture.store(),
                "mars-testnet",
                &declarations,
                &fixture.source
            )
            .unwrap(),
            0
        );
        assert_eq!(fixture.scalar("SELECT publication_generation FROM explorer.nuls_service_api_chain_sync_state WHERE deployment_namespace=$1"),generation);
        let current = reconcile_current_assets(
            fixture.store(),
            "mars-testnet",
            &declarations,
            &fixture.source,
        )
        .unwrap();
        assert!(!current.source_fence);
        assert!(current
            .assets
            .iter()
            .all(|asset| !asset.verified && !asset.current_state_observed));
        assert!(current
            .unsupported
            .iter()
            .any(|reason| reason == "source_and_indexed_tip_not_ready_or_not_identical"));
    }

    #[test]
    #[ignore = "requires explicit disposable local PostgreSQL; historical fixture uses committed migrations"]
    fn postgres_z_historical_failed_asset_receipt_does_not_block_another_proven_asset() {
        let fixture = HistoricalFixture::new(Some("receipt-one-of-two"));
        let mut other = fixture.declaration.clone();
        other.contract = catalog_scope(11).contract;
        let declarations = [fixture.declaration.clone(), other];
        assert_eq!(
            refresh_historical_bindings(
                fixture.store(),
                "mars-testnet",
                &declarations,
                &fixture.source
            )
            .unwrap(),
            1
        );
        assert_eq!(fixture.scalar("SELECT count(*) FROM explorer.nuls_service_api_asset_implementations WHERE deployment_namespace=$1 AND historical_code_verified"),1);
        assert!(
            fixture
                .store()
                .get_transaction("mars-testnet", &"11".repeat(64))
                .unwrap()
                .transaction
                .contract_input
                .is_none(),
            "failed creation input and binding must both roll back"
        );
        assert!(fixture
            .store()
            .get_transaction("mars-testnet", &"33".repeat(64))
            .unwrap()
            .transaction
            .contract_input
            .is_some());
        let replay =
            replay_verified_custom_history_from(fixture.store(), "mars-testnet", None).unwrap();
        assert_eq!(
            replay.submitted_effects, 1,
            "valid asset must continue through historical replay"
        );
        assert_eq!(fixture.scalar("SELECT count(*) FROM explorer.nuls_service_api_asset_effects WHERE deployment_namespace=$1 AND source='verifiedfixture' AND amount=500 AND canonical"),1);
    }

    #[test]
    #[ignore = "requires explicit disposable local PostgreSQL; historical fixture uses committed migrations"]
    fn postgres_z_historical_no_delete_guard_is_limited_to_the_fixed_covered_interval() {
        let fixture = HistoricalFixture::new(None);
        let mut deletion = fixture.source.blocks[&1].transactions.as_ref().unwrap()[0].clone();
        deletion.hash = "99".repeat(64);
        deletion.transaction_type = 17;
        deletion.block_hash = Some("04".repeat(64));
        deletion.block_height = Some(4);
        deletion.contract_input = None;
        fixture
            .store()
            .commit_block(
                "mars-testnet",
                historical_block_view(4, "04", "03", vec![deletion]),
                crate::IndexFinality::Observed,
                vec![],
            )
            .unwrap();
        fixture
            .store()
            .with_read(|tx| {
                let previous = creation_in(
                    tx,
                    fixture.store().namespace(),
                    "mars-testnet",
                    &fixture.declaration.contract,
                    3,
                )?
                .unwrap();
                let extended = creation_in(
                    tx,
                    fixture.store().namespace(),
                    "mars-testnet",
                    &fixture.declaration.contract,
                    4,
                )?
                .unwrap();
                assert!(
                    previous.no_delete,
                    "a future deletion cannot rewrite a proven earlier interval"
                );
                assert!(
                    !extended.no_delete,
                    "a range including deletion cannot establish immutable code"
                );
                Ok(())
            })
            .unwrap();
    }

    #[test]
    #[ignore = "requires explicit disposable local PostgreSQL; historical fixture uses committed migrations"]
    fn postgres_z_historical_registration_rejects_branch_anchor_delete_position_and_input_changes_atomically(
    ) {
        for action in [
            "reorg",
            "anchor",
            "delete",
            "position",
            "input",
            "source-anchor",
            "receipt-missing",
            "receipt-column",
            "receipt-pruned",
            "receipt-failed",
            "receipt-hash",
            "receipt-block",
            "receipt-height",
            "receipt-position",
        ] {
            let fixture = HistoricalFixture::new(Some(action));
            assert!(
                refresh_historical_bindings(
                    fixture.store(),
                    "mars-testnet",
                    std::slice::from_ref(&fixture.declaration),
                    &fixture.source
                )
                .is_err(),
                "accepted {action}"
            );
            assert_eq!(fixture.scalar("SELECT count(*) FROM explorer.nuls_service_api_asset_implementations WHERE deployment_namespace=$1"),0);
            if action != "input" {
                assert!(
                    fixture
                        .store()
                        .get_transaction("mars-testnet", &"11".repeat(64))
                        .unwrap()
                        .transaction
                        .contract_input
                        .is_none(),
                    "partial input repair survived {action}"
                );
            }
            assert_eq!(fixture.scalar("SELECT count(*) FROM explorer.nuls_service_api_asset_effects WHERE deployment_namespace=$1 AND source='verifiedfixture'"),0);
        }
    }

    #[test]
    fn runtime_scope_adds_existing_svm_catalog_targets_after_declarations_without_supply() {
        let declared = [
            declaration("evm"),
            declaration("svm"),
            declaration("move"),
            declaration("wasm"),
        ];
        let window =
            select_runtime_scopes(&declared, &[catalog_scope(10), catalog_scope(11)]).unwrap();
        assert_eq!(window.assets.len(), 6);
        assert!(!window.truncated);
        for (scope, declared) in window.assets[..4].iter().zip(&declared) {
            assert_eq!(*scope, RuntimeAssetScope::from(declared));
        }
        // A catalog target gets exactly the same original-creation/code gate;
        // it does not acquire a proof by being present in the catalog.
        let code_hex = "4e53564d310095000000aac9eb63b7000000000000009d00000000000000";
        assert_eq!(
            asset_effects::code_sha256(&bytes(code_hex, MAX_CODE_BYTES).unwrap()),
            asset_effects::SVM_FIXTURE_SHA256
        );
        for (index, scope) in window.assets[4..].iter().enumerate() {
            let mut original = binding(AssetImplementation::NulsSvmTokenV1)
                .payload
                .creation;
            original.contract_address = Some(scope.contract.clone());
            original.hash = format!("{:0128x}", index + 1);
            original.contract_input = Some(code_hex.into());
            let stored = Creation {
                projected: original.clone(),
                block_hash: original.block_hash.clone().unwrap(),
                height: original.block_height.unwrap(),
                no_delete: true,
                position: 0,
            };
            let code = ContractCodeView {
                address: scope.contract.clone(),
                code_hex: code_hex.into(),
                vm_type: Some("svm".into()),
            };
            let verified = build_binding(
                &stored,
                original,
                code,
                37,
                AssetImplementation::NulsSvmTokenV1,
            )
            .unwrap();
            assert!(verified.historical);
            assert!(!verified.payload.current_only);
            assert_eq!(verified.first_height, stored.height);
        }
    }

    #[test]
    fn runtime_scope_deduplicates_canonical_addresses_and_keeps_declared_precedence() {
        let first = catalog_scope(10);
        let mut declared = declaration("svm");
        declared.contract = format!("0x{}", first.contract);
        let mut alias = declared.clone();
        alias.contract = address(&first.contract).unwrap().to_string_address();
        let window =
            select_runtime_scopes(&[declared.clone(), alias], &[first, catalog_scope(11)]).unwrap();
        assert_eq!(window.assets.len(), 2);
        assert!(!window.truncated);
        assert_eq!(window.assets[0], RuntimeAssetScope::from(&declared));
    }

    #[test]
    fn runtime_scope_is_bounded_and_unknown_program_hints_cannot_authorize_proof() {
        let candidates = (10..27).map(catalog_scope).collect::<Vec<_>>();
        let declared = [declaration("evm"), declaration("move"), declaration("wasm")];
        let window = select_runtime_scopes(&declared, &candidates).unwrap();
        assert_eq!(window.assets.len(), MAX_ASSETS);
        assert!(window.truncated);
        assert_eq!(window.assets[0].vm_type, "evm");
        let mut unknown = catalog_scope(10);
        unknown.code_sha256 = "00".repeat(32);
        let mut deployment_alias = catalog_scope(11);
        deployment_alias.asset_id.push_str(":deployment:unverified");
        assert!(select_runtime_scopes(&[], &[unknown, deployment_alias])
            .unwrap()
            .assets
            .is_empty());
        // Even a forged allowlisted discovery hint cannot authorize unknown
        // code: the actual source-code recognizer is a separate mandatory gate.
        let selected = select_runtime_scopes(&[], &[catalog_scope(12)]).unwrap();
        assert_eq!(selected.assets.len(), 1);
        assert!(implementation(
            &selected.assets[0].vm_type,
            &asset_effects::code_sha256(b"unknown code")
        )
        .is_none());
    }
    fn binding(kind: AssetImplementation) -> Binding {
        let code = ContractCodeView {
            address: hex(target().as_bytes()),
            code_hex: hex(b"synthetic-current-probe-bytes"),
            vm_type: Some(kind.vm_type().into()),
        };
        let creation = TransactionView {
            hash: "ab".repeat(64),
            transaction_type: 15,
            timestamp: 1,
            size_bytes: 1,
            block_hash: Some("cd".repeat(64)),
            block_height: Some(10),
            coinbase: None,
            inputs: Vec::new(),
            outputs: Vec::new(),
            contract_address: Some(hex(target().as_bytes())),
            vm_type: Some(kind.vm_type().into()),
            contract_input: None,
        };
        let stored = Creation {
            projected: creation.clone(),
            block_hash: creation.block_hash.clone().unwrap(),
            height: 10,
            no_delete: true,
            position: 0,
        };
        build_binding(&stored, creation, code, 37, kind).unwrap()
    }
    fn ledger(binding: &Binding, address: String) -> Ledger {
        Ledger {
            asset_id: binding.payload.identity.asset_id.clone(),
            supply: "5".into(),
            holders: vec![Holder {
                address,
                amount: "5".into(),
            }],
            owners: BTreeMap::new(),
            window_complete: true,
            coverage_complete: true,
            receipts_complete: true,
            deficit: false,
            effect_count: "1".into(),
        }
    }
    fn report() -> AssetRuntimeReport {
        AssetRuntimeReport {
            chain_key: "mars-testnet".into(),
            source_height: 37,
            indexed_height: Some(37),
            indexed_generation: 3,
            block_hash: "aa".repeat(64),
            verification_scope: VERIFICATION_SCOPE.into(),
            observed_at: 100,
            source_fence: true,
            stale: false,
            assets_truncated: false,
            vms: BTreeMap::new(),
            assets: Vec::new(),
            unsupported: Vec::new(),
        }
    }
    fn nstk(entries: &[([u8; 32], u64)], supply: u64) -> Vec<u8> {
        let mut bytes = b"NSTK1\0".to_vec();
        bytes.push(8);
        bytes.extend([7; 32]);
        bytes.extend(supply.to_le_bytes());
        bytes.extend((entries.len() as u32).to_le_bytes());
        for (owner, amount) in entries {
            bytes.extend(owner);
            bytes.extend(amount.to_le_bytes());
        }
        bytes
    }

    #[test]
    fn catalog_source_creation_preserves_original_suite_and_rejects_partial_or_mismatched_body() {
        let original = TransactionView {
            hash: "bb".repeat(64),
            transaction_type: 15,
            timestamp: 0,
            size_bytes: 0,
            block_hash: Some("aa".repeat(64)),
            block_height: Some(10),
            coinbase: None,
            inputs: vec![],
            outputs: vec![],
            contract_address: Some(hex(target().as_bytes())),
            vm_type: Some("svm".into()),
            contract_input: None,
        };
        let mut projected = original.clone();
        projected.contract_address = Some(
            crate::nuls_mars_rpc::normalized_contract_address(
                original.contract_address.as_deref().unwrap(),
            )
            .unwrap(),
        );
        let stored = Creation {
            projected,
            block_hash: "aa".repeat(64),
            height: 10,
            no_delete: true,
            position: 0,
        };
        let block = BlockView {
            header: nuls_api_bridge::BlockHeaderView {
                hash: stored.block_hash.clone(),
                parent_hash: "00".repeat(64),
                state_root: "00".repeat(64),
                merkle_root: "00".repeat(64),
                height: 10,
                time: 0,
                transaction_count: 1,
            },
            body_available: true,
            transaction_hashes: vec![original.hash.clone()],
            transactions: Some(vec![original.clone()]),
        };
        let mut source = MockSource::new();
        source.block = Some(block.clone());
        let observed = original_creation(&source, &stored).unwrap();
        assert_eq!(observed.contract_address, original.contract_address);
        assert_ne!(observed.contract_address, stored.projected.contract_address);
        assert!(!creation_code_verified(&stored, &observed, b"current code"));
        let mut wrong = block.clone();
        wrong.header.transaction_count = 2;
        source.block = Some(wrong);
        assert!(original_creation(&source, &stored).is_err());
        let mut wrong = block.clone();
        wrong.transaction_hashes[0] = "cc".repeat(64);
        source.block = Some(wrong);
        assert!(original_creation(&source, &stored).is_err());
        let mut wrong = block;
        wrong.transactions.as_mut().unwrap()[0].block_height = Some(11);
        source.block = Some(wrong);
        assert!(original_creation(&source, &stored).is_err());
    }

    #[test]
    fn protocol_heights_serialize_as_decimal_strings_without_losing_u64() {
        let mut r = report();
        r.source_height = u64::MAX;
        r.indexed_height = Some(9_007_199_254_740_993);
        let value = serde_json::to_value(&r).unwrap();
        assert_eq!(value["sourceHeight"], u64::MAX.to_string());
        assert_eq!(value["indexedHeight"], "9007199254740993");
        assert_eq!(
            serde_json::from_value::<AssetRuntimeReport>(value).unwrap(),
            r
        );
    }
    #[test]
    fn source_fence_requires_identical_valid_tip_hash_height_and_identity() {
        let first = tip(37, "aa");
        assert!(fenced(&first, &first));
        assert!(!fenced(&first, &tip(38, "aa")));
        assert!(!fenced(&first, &tip(37, "bb")));
        let mut other = first.clone();
        other.chain_id = 3;
        assert!(!fenced(&first, &other));
        other = first.clone();
        other.api_version = "wrong".into();
        assert!(!fenced(&first, &other));
        other = first.clone();
        other.best_hash.clear();
        assert!(!fenced(&other, &other));
        assert!(!fenced(&tip(0, "aa"), &tip(0, "aa")));
        let head = Head {
            chain_id: 2,
            height: Some(37),
            hash: Some(format!("0x{}", first.best_hash)),
            generation: 0,
            branch_generation: 0,
            ready: true,
            from_genesis: true,
        };
        assert!(aligned(&head, &first));
        assert!(!aligned(
            &Head {
                ready: false,
                ..head
            },
            &first
        ));
    }
    #[test]
    fn exact_uint256_amounts_and_evm_alias_abi_are_not_full_address_guesses() {
        let maximum =
            "115792089237316195423570985008687907853269984665640564039457584007913129639935";
        assert_eq!(uint256(&"ff".repeat(32)).unwrap(), maximum);
        assert!(uint256("ff").is_err());
        assert_eq!(
            sum("99999999999999999999", "1").unwrap(),
            "100000000000000000000"
        );
        assert_eq!(
            evm_owner_input(&format!("0x{}", "07".repeat(20))).unwrap(),
            format!("0x70a08231{}{}", "00".repeat(12), "07".repeat(20))
        );
        assert!(evm_owner_input("move:0x00").is_err());
        for bad in ["-1", "1.2", "1e10", "NaN", ""] {
            assert!(decimal(bad).is_err());
        }
    }
    #[test]
    fn current_code_or_declaration_supply_never_establishes_creation_proof() {
        let binding = binding(AssetImplementation::Nrc20WasmV2);
        assert!(!binding.historical);
        assert!(binding.payload.current_only);
        assert!(binding.payload.creation_bytecode_sha256.is_none());
        let mut stored = Creation {
            projected: binding.payload.creation.clone(),
            block_hash: "cd".repeat(64),
            height: 10,
            no_delete: true,
            position: 0,
        };
        let code = bytes(&binding.code.code_hex, MAX_CODE_BYTES).unwrap();
        let mut original = stored.projected.clone();
        original.contract_input = Some(binding.code.code_hex.clone());
        assert!(!creation_code_verified(&stored, &original, &code));
        stored.projected.contract_input = original.contract_input.clone();
        assert!(creation_code_verified(&stored, &original, &code));
        stored.no_delete = false;
        assert!(!creation_code_verified(&stored, &original, &code));
        assert!(implementation("wasm", &binding.code_sha256).is_none());
    }
    #[test]
    fn mock_evm_observation_is_functional_but_current_only_never_verified() {
        let source = MockSource::new();
        let b = binding(AssetImplementation::MarsEvmTestTokenV1);
        let l = ledger(&b, format!("0x{}", "07".repeat(20)));
        let mut e = blank(&declaration("evm"));
        compare_current(&source, &mut RpcBudget::new(), &b, &l, 37, &mut e);
        assert!(e.current_state_observed);
        assert_eq!(e.mismatch_count, 0);
        assert!(!e.verified);
        assert!(e.partial);
        let calls = source.calls.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].1, "0x18160ddd");
        assert_eq!(calls[1].1, evm_owner_input(&l.holders[0].address).unwrap());
        assert_eq!(e.values[0].indexed.as_deref(), Some("5"));
        assert_eq!(e.values[0].runtime.as_deref(), Some("5"));
    }
    #[test]
    fn mock_wasm_uses_89_byte_abi_original_execution_and_full_owner() {
        let mut source = MockSource::new();
        source.simulation = Some(ContractSimulationView {
            status: "Success".into(),
            gas_used: 1,
            output_hex: hex(&5u128.to_le_bytes()),
        });
        let b = binding(AssetImplementation::Nrc20WasmV2);
        let l = ledger(&b, hex(owner().as_bytes()));
        let mut e = blank(&declaration("wasm"));
        compare_current(&source, &mut RpcBudget::new(), &b, &l, 37, &mut e);
        assert!(e.current_state_observed);
        assert!(!e.verified);
        let requests = source.requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].contract_address, hex(target().as_bytes()));
        assert_eq!(
            requests[0].caller_address.as_deref(),
            Some(hex(owner().as_bytes()).as_str())
        );
        let input = bytes(&requests[0].input_hex, 89).unwrap();
        assert_eq!(input.len(), 89);
        assert_eq!(input[0], 2);
        assert_eq!(&input[1..73], owner().as_bytes());
        let supply = bytes(&requests[1].input_hex, 89).unwrap();
        assert_eq!(supply.len(), 89);
        assert_eq!(supply[0], 3);
        assert_ne!(
            b.payload.identity.execution_address,
            b.payload.identity.published_address
        );
    }
    #[test]
    fn mock_move_requires_known_mint_owner_never_fakes_missing_registry_zero() {
        let source = MockSource::new();
        let b = binding(AssetImplementation::MoveBalanceFixtureV1);
        let key = format!(
            "move:0x{}",
            hex(&asset_effects::move_owner_address(&owner()))
        );
        let l = ledger(&b, key);
        let mut e = blank(&declaration("move"));
        compare_current(&source, &mut RpcBudget::new(), &b, &l, 37, &mut e);
        assert!(!e.current_state_observed);
        assert!(!e.verified);
        assert!(e.values.is_empty());
        assert!(e
            .unsupported
            .iter()
            .any(|s| s == "full_original_owner_address_missing_not_zero"));
        assert!(source.requests.lock().unwrap().is_empty());
    }
    #[test]
    fn mock_move_known_owner_sum_is_not_runtime_total_supply() {
        let mut source = MockSource::new();
        let mut output = vec![1, 3];
        output.extend(b"U64");
        output.extend([1, 8]);
        output.extend(5u64.to_le_bytes());
        source.simulation = Some(ContractSimulationView {
            status: "success".into(),
            gas_used: 1,
            output_hex: hex(&output),
        });
        let b = binding(AssetImplementation::MoveBalanceFixtureV1);
        let key = format!(
            "move:0x{}",
            hex(&asset_effects::move_owner_address(&owner()))
        );
        let mut l = ledger(&b, key.clone());
        l.owners.insert(key, owner());
        let mut e = blank(&declaration("move"));
        compare_current(&source, &mut RpcBudget::new(), &b, &l, 37, &mut e);
        assert!(e.current_state_observed);
        assert_eq!(
            e.runtime_supply_kind.as_deref(),
            Some("observed_known_mint_owner_sum_not_totalSupply")
        );
        assert!(!e.values.iter().any(|v| v.field == "supply"));
        assert!(!e.verified);
    }
    #[test]
    fn mock_nstk_snapshot_is_complete_only_with_duplicate_sum_and_bound_guards() {
        let b = binding(AssetImplementation::NulsSvmTokenV1);
        let mut source = MockSource::new();
        source.snapshot = Some(SvmAccountDataView {
            address: b.payload.identity.execution_address.clone(),
            data_hex: hex(&nstk(&[([7; 32], 5)], 5)),
        });
        let l = ledger(&b, format!("svm:0x{}", "07".repeat(32)));
        let mut e = blank(&declaration("svm"));
        compare_current(&source, &mut RpcBudget::new(), &b, &l, 37, &mut e);
        assert!(e.current_state_observed);
        assert_eq!(e.mismatch_count, 0);
        assert!(!e.verified);
        for bad in [
            nstk(&[([7; 32], 5), ([7; 32], 5)], 10),
            nstk(&[([7; 32], 5)], 6),
            nstk(&vec![([8; 32], 1); 65], 65),
        ] {
            source.snapshot.as_mut().unwrap().data_hex = hex(&bad);
            let mut e = blank(&declaration("svm"));
            compare_current(&source, &mut RpcBudget::new(), &b, &l, 37, &mut e);
            assert!(!e.current_state_observed);
            assert!(!e.verified);
        }
    }
    #[test]
    fn unknown_indexed_snapshot_holder_is_a_mismatch_not_phantom_zero() {
        let b = binding(AssetImplementation::NulsSvmTokenV1);
        let mut source = MockSource::new();
        source.snapshot = Some(SvmAccountDataView {
            address: b.payload.identity.execution_address.clone(),
            data_hex: hex(&nstk(&[([7; 32], 5)], 5)),
        });
        let mut e = blank(&declaration("svm"));
        observe_without_ledger(&source, &mut RpcBudget::new(), &b, 37, &mut e);
        assert!(e.current_state_observed);
        assert!(e.values.iter().all(|v| v.indexed.is_none() && !v.matches));
        assert!(!e.verified);
    }
    #[test]
    fn matching_visible_holders_cannot_hide_deficits_receipt_gaps_or_overbound() {
        let source = MockSource::new();
        let mut b = binding(AssetImplementation::MarsEvmTestTokenV1);
        b.historical = true;
        for flags in [
            (true, true, true),
            (false, false, true),
            (false, true, false),
        ] {
            let mut l = ledger(&b, format!("0x{}", "07".repeat(20)));
            l.deficit = flags.0;
            l.receipts_complete = flags.1;
            l.window_complete = flags.2;
            let mut e = blank(&declaration("evm"));
            compare_current(&source, &mut RpcBudget::new(), &b, &l, 37, &mut e);
            assert!(!e.verified);
            assert!(e.partial);
        }
    }
    #[test]
    fn empty_vm_aggregate_and_stale_changed_tip_never_report_verified() {
        let mut r = report();
        aggregate(&mut r);
        assert!(r
            .vms
            .values()
            .all(|v| !v.verified && v.compared_assets == 0));
        let mut e = blank(&declaration("evm"));
        e.verified = true;
        e.partial = false;
        e.current_state_observed = true;
        e.historical_code_verified = true;
        e.historical_coverage_complete = true;
        e.receipt_coverage_complete = true;
        e.holder_window_complete = true;
        r.assets.push(e);
        aggregate(&mut r);
        assert!(r.vms["evm"].verified);
        r.stale = true;
        invalidate(&mut r, "cached_runtime_observation_stale_or_future_dated");
        assert!(r.vms.values().all(|v| !v.verified));
        assert!(r.assets[0].partial);
        assert!(!r.assets[0].verified);
        r.stale = false;
        r.assets[0].verified = true;
        r.assets_truncated = true;
        aggregate(&mut r);
        assert!(!r.vms["evm"].verified);
    }

    fn history_fixture(
        historical: bool,
    ) -> (
        BlockView,
        Vec<ReceiptView>,
        AssetEffectsConfig,
        Vec<HistoryBinding>,
    ) {
        // Synthetic reviewed-fixture attestation tests the extractor protocol,
        // not a VM interpreter or the production bytecode allowlist.
        let b = binding(AssetImplementation::Nrc20WasmV2);
        let mut config = AssetEffectsConfig::with_audited_fixtures();
        config
            .allow_fixture(&b.code_sha256, AssetImplementation::Nrc20WasmV2)
            .unwrap();
        config
            .register_deployment(
                &b.code,
                &b.payload.creation,
                CodeEvidence {
                    first_height: 10,
                    last_height: 37,
                    historical_code_verified: historical,
                },
            )
            .unwrap();
        let mut call = b.payload.creation.clone();
        call.transaction_type = 16;
        call.hash = "ef".repeat(64);
        call.block_hash = Some("bc".repeat(64));
        call.block_height = Some(20);
        call.inputs = vec![nuls_api_bridge::TransactionCoinView {
            address: hex(owner().as_bytes()),
            amount: "1".into(),
        }];
        let mut input = vec![0];
        input.extend(owner().as_bytes());
        input.extend(5u128.to_le_bytes());
        call.contract_input = Some(hex(&input));
        let mut native = call.clone();
        native.hash = "de".repeat(64);
        native.transaction_type = 2;
        native.vm_type = None;
        native.contract_address = None;
        native.contract_input = None;
        let block = BlockView {
            header: nuls_api_bridge::BlockHeaderView {
                hash: "bc".repeat(64),
                parent_hash: "ab".repeat(64),
                state_root: "00".repeat(64),
                merkle_root: "00".repeat(64),
                height: 20,
                time: 20,
                transaction_count: 2,
            },
            body_available: true,
            transaction_hashes: vec![native.hash.clone(), call.hash.clone()],
            transactions: Some(vec![native, call.clone()]),
        };
        let receipt = ReceiptView {
            transaction_hash: call.hash,
            block_hash: block.header.hash.clone(),
            block_height: 20,
            transaction_index: 1,
            success: true,
            gas_used: 1,
            effective_gas_price: "0".into(),
            contract_address: None,
            log_count: 0,
            logs: Vec::new(),
        };
        let scope = HistoryBinding {
            asset_id: b.payload.identity.asset_id,
            vm: "wasm".into(),
            canonical_address: b.payload.identity.published_address,
            execution_address: b.payload.identity.execution_address,
            first: 10,
            last: 37,
        };
        (block, vec![receipt], config, vec![scope])
    }

    #[test]
    fn history_replay_selects_only_attested_vm_contract_intervals_not_native_or_other_vms() {
        let (block, _, _, scopes) = history_fixture(true);
        let targets = history_targets(&block, &scopes).unwrap();
        assert_eq!(targets.len(), 1);
        assert!(targets.contains(&"ef".repeat(64)));
        assert!(!targets.contains(&"de".repeat(64)));
        let mut outside = block.clone();
        outside.header.height = 38;
        assert!(history_targets(&outside, &scopes).unwrap().is_empty());
        let mut wrong_vm = block.clone();
        wrong_vm.transactions.as_mut().unwrap()[1].vm_type = Some("move".into());
        assert!(history_targets(&wrong_vm, &scopes).unwrap().is_empty());
        let mut pruned = block;
        pruned.transactions = None;
        pruned.body_available = false;
        assert!(history_targets(&pruned, &scopes).is_err());
    }
    #[test]
    fn scoped_historical_replay_keeps_real_position_and_excludes_failed_receipts() {
        let (block, receipts, registry, scopes) = history_fixture(true);
        let targets = history_targets(&block, &scopes).unwrap();
        let report = scoped_history_report(&block, &receipts, &registry, &targets).unwrap();
        assert_eq!(report.effects.len(), 1);
        assert_eq!(report.effects[0].transaction_index, 1);
        assert_eq!(report.effects[0].amount, "5");
        assert_eq!(
            report.effects[0].source,
            asset_effects::AssetEffectSource::VerifiedFixtureInput
        );
        let mut failed = receipts;
        failed[0].success = false;
        assert!(scoped_history_report(&block, &failed, &registry, &targets)
            .unwrap()
            .effects
            .is_empty());
    }
    #[test]
    fn scoped_historical_replay_refuses_gaps_current_only_code_and_suite_rewriting() {
        let (mut block, receipts, registry, scopes) = history_fixture(true);
        let targets = history_targets(&block, &scopes).unwrap();
        assert!(scoped_history_report(&block, &[], &registry, &targets).is_err());
        let mut wrong = receipts.clone();
        wrong[0].transaction_index = 0;
        assert!(scoped_history_report(&block, &wrong, &registry, &targets).is_err());
        let (_, _, current_only, _) = history_fixture(false);
        assert!(scoped_history_report(&block, &receipts, &current_only, &targets).is_err());
        block.transactions.as_mut().unwrap()[1].contract_address =
            Some(scopes[0].canonical_address.clone());
        // Display-alias discovery does not authorize changing the original
        // execution bytes to make input decoding succeed.
        assert!(scoped_history_report(&block, &receipts, &registry, &targets).is_err());
    }
    #[test]
    fn historical_replay_cursor_is_tip_generation_registry_and_namespace_bound() {
        let head = Head {
            chain_id: 2,
            height: Some(37),
            hash: Some("aa".repeat(64)),
            generation: 9,
            branch_generation: 4,
            ready: true,
            from_genesis: true,
        };
        let cursor = AssetHistoryCursor {
            namespace: "test".into(),
            chain_key: "mars-testnet".into(),
            after_height: 20,
            after_hash: "bc".repeat(64),
            tip_height: 37,
            tip_hash: "aa".repeat(64),
            indexed_generation: 9,
            branch_generation: Some(4),
            anchor_finality: Some("finalized".into()),
            registry_stamp: "stamp".into(),
        };
        assert!(history_cursor_matches(
            &cursor,
            "test",
            "mars-testnet",
            &head,
            "stamp"
        ));
        assert!(!history_cursor_matches(
            &cursor,
            "other",
            "mars-testnet",
            &head,
            "stamp"
        ));
        assert!(!history_cursor_matches(
            &cursor,
            "test",
            "other-chain",
            &head,
            "stamp"
        ));
        assert!(!history_cursor_matches(
            &cursor,
            "test",
            "mars-testnet",
            &head,
            "changed"
        ));
        assert!(!history_cursor_matches(
            &cursor,
            "test",
            "mars-testnet",
            &Head {
                branch_generation: 5,
                ..head.clone()
            },
            "stamp"
        ));
        let mut future = cursor.clone();
        future.after_height = 38;
        assert!(!history_cursor_matches(
            &future,
            "test",
            "mars-testnet",
            &head,
            "stamp"
        ));
        let encoded = serde_json::to_value(&cursor).unwrap();
        assert_eq!(encoded["afterHeight"], "20");
        assert_eq!(encoded["tipHeight"], "37");
        assert_eq!(
            serde_json::from_value::<AssetHistoryCursor>(encoded).unwrap(),
            cursor
        );
        let append = Head {
            height: Some(100),
            hash: Some("cc".repeat(64)),
            generation: 100,
            ..head.clone()
        };
        assert!(history_cursor_matches(
            &cursor,
            "test",
            "mars-testnet",
            &append,
            "stamp"
        ));
        assert!(history_cursor_matches(
            &cursor,
            "test",
            "mars-testnet",
            &Head {
                generation: 10,
                ..head.clone()
            },
            "stamp"
        ));
        assert!(!history_cursor_matches(
            &cursor,
            "test",
            "mars-testnet",
            &Head {
                generation: 8,
                ..head.clone()
            },
            "stamp"
        ));
        assert!(!history_cursor_matches(
            &cursor,
            "test",
            "mars-testnet",
            &Head {
                height: Some(36),
                ..head.clone()
            },
            "stamp"
        ));
        let mut legacy = cursor.clone();
        legacy.branch_generation = None;
        assert!(!history_cursor_matches(
            &legacy,
            "test",
            "mars-testnet",
            &append,
            "stamp"
        ));
        assert!(anchor_finality_matches("observed", Some("finalized")));
        assert!(anchor_finality_matches("finalized", Some("finalized")));
        assert!(!anchor_finality_matches("finalized", Some("safe")));
        assert!(!anchor_finality_matches("safe", Some("observed")));
        assert!(!anchor_finality_matches("finalized", None));
    }

    #[test]
    #[ignore = "requires an explicit empty disposable local PostgreSQL database"]
    fn postgres_runtime_scope_catalog_reads_are_bounded_without_metadata_or_ledger_writes() {
        let url = std::env::var("NULS_SERVICE_API_TEST_DATABASE_URL")
            .expect("explicit disposable database required");
        let mut client = postgres::Client::connect(&url, postgres::NoTls).unwrap();
        let mut tx = client.transaction().unwrap();
        tx.batch_execute("CREATE SCHEMA explorer").unwrap();
        for migration in crate::migration_plan() {
            tx.batch_execute(migration.sql).unwrap();
        }
        tx.execute("INSERT INTO explorer.nuls_service_api_chains
            (deployment_namespace,chain_key,manifest_fingerprint,adapter_id,expected_chain_id,finality_policy,capabilities,status)
            VALUES('scope-test','mars-testnet','test','test',2,'{}','{}','active')",&[]).unwrap();
        let insert = |tx: &mut postgres::Transaction<'_>, candidate: CatalogRuntimeAsset| {
            let metadata=serde_json::json!({"vm_type":"svm","name":"Existing catalog label","symbol":"EXISTING",
                "decimals":6,"catalog_metadata_evidence":{"codeSha256":candidate.code_sha256}}).to_string();
            tx.execute("INSERT INTO explorer.nuls_service_api_assets
                (deployment_namespace,chain_key,asset_id,kind,standard,contract,metadata_payload)
                VALUES('scope-test','mars-testnet',$1,'erc20','NULS NSTK1 custom token (not SPL Token)',$2,$3)",
                &[&candidate.asset_id,&candidate.contract,&metadata]).unwrap();
        };
        for seed in [9, 10, 11] {
            insert(&mut tx, catalog_scope(seed));
        }
        let mut unknown = catalog_scope(12);
        unknown.code_sha256 = "00".repeat(32);
        insert(&mut tx, unknown);
        let mut alias = catalog_scope(13);
        alias.asset_id.push_str(":deployment:unverified");
        insert(&mut tx, alias);
        // postgres is intentionally compiled without its serde_json feature;
        // return TEXT so this evidence uses only the ordinary driver contract.
        let state = |tx: &mut postgres::Transaction<'_>| {
            tx.query_one("SELECT json_agg(json_build_array(asset_id,metadata_payload,
            effect_count::text,holder_count::text,supply::text,coverage_partial) ORDER BY asset_id)::text
            FROM explorer.nuls_service_api_assets WHERE deployment_namespace='scope-test' AND chain_key='mars-testnet'",&[]).unwrap().get::<_,String>(0)
        };
        let before = state(&mut tx);
        let declarations = [
            declaration("evm"),
            declaration("svm"),
            declaration("move"),
            declaration("wasm"),
        ];
        let selected =
            runtime_scope_window_in(&mut tx, "scope-test", "mars-testnet", &declarations).unwrap();
        assert_eq!(selected.assets.len(), 6);
        assert!(!selected.truncated);
        assert!(selected
            .assets
            .iter()
            .all(|scope| scope.contract != catalog_scope(12).contract));
        assert_eq!(
            state(&mut tx),
            before,
            "scope selection must never write metadata, supply or ledger values"
        );
        for seed in 20..38 {
            insert(&mut tx, catalog_scope(seed));
        }
        let before = state(&mut tx);
        let selected =
            runtime_scope_window_in(&mut tx, "scope-test", "mars-testnet", &declarations).unwrap();
        assert_eq!(selected.assets.len(), MAX_ASSETS);
        assert!(selected.truncated);
        assert_eq!(state(&mut tx), before);
        tx.rollback().unwrap();
    }

    #[test]
    #[ignore = "requires an explicit empty disposable local PostgreSQL database"]
    fn postgres_replay_anchor_survives_append_but_rejects_orphan_and_finality_downgrade() {
        let url = std::env::var("NULS_SERVICE_API_TEST_DATABASE_URL")
            .expect("explicit disposable test database required");
        let mut client = postgres::Client::connect(&url, postgres::NoTls)
            .expect("local test database unavailable");
        let mut tx = client.transaction().unwrap();
        tx.batch_execute("CREATE SCHEMA explorer").unwrap();
        for migration in crate::migration_plan() {
            tx.batch_execute(migration.sql).unwrap();
        }
        tx.execute("INSERT INTO explorer.nuls_service_api_chains
            (deployment_namespace,chain_key,manifest_fingerprint,adapter_id,expected_chain_id,finality_policy,capabilities,status)
            VALUES('runtime-test','mars-testnet','test','test',2,'{}','{}','active')",&[]).unwrap();
        let anchor = format!("0x{}", "aa".repeat(64));
        let append = format!("0x{}", "bb".repeat(64));
        tx.execute("INSERT INTO explorer.nuls_service_api_blocks
            (deployment_namespace,chain_key,hash,height,parent_hash,state_root,merkle_root,block_time,transaction_count,finality,source_api_version)
            VALUES('runtime-test','mars-testnet',$1,37,'00','00','00',0,0,'finalized','v1'),
                  ('runtime-test','mars-testnet',$2,38,$1,'00','00',0,0,'observed','v1')",&[&anchor,&append]).unwrap();
        tx.execute("INSERT INTO explorer.nuls_service_api_chain_sync_state
            (deployment_namespace,chain_key,publication_state,canonical_head_height,canonical_head_hash,publication_generation,branch_generation)
            VALUES('runtime-test','mars-testnet','ready',37,$1,9,4)",&[&anchor]).unwrap();
        let first = read_head(&mut tx, "runtime-test", "mars-testnet").unwrap();
        let cursor = replay_cursor(
            "runtime-test",
            "mars-testnet",
            20,
            "cc".repeat(64),
            37,
            &anchor,
            4,
            "finalized",
            &first,
            "stamp",
        );
        tx.execute("UPDATE explorer.nuls_service_api_chain_sync_state SET canonical_head_height=38,canonical_head_hash=$1,
            publication_generation=10 WHERE deployment_namespace='runtime-test' AND chain_key='mars-testnet'",&[&append]).unwrap();
        let head = read_head(&mut tx, "runtime-test", "mars-testnet").unwrap();
        assert!(history_cursor_matches(
            &cursor,
            "runtime-test",
            "mars-testnet",
            &head,
            "stamp"
        ));
        assert_eq!(cursor.tip_height, 37);
        let finality =
            anchor_finality_in(&mut tx, "runtime-test", "mars-testnet", 37, &anchor).unwrap();
        assert!(anchor_finality_matches("finalized", finality.as_deref()));
        tx.execute(
            "UPDATE explorer.nuls_service_api_blocks SET finality='safe'
            WHERE deployment_namespace='runtime-test' AND chain_key='mars-testnet' AND hash=$1",
            &[&anchor],
        )
        .unwrap();
        let downgraded =
            anchor_finality_in(&mut tx, "runtime-test", "mars-testnet", 37, &anchor).unwrap();
        assert!(!anchor_finality_matches("finalized", downgraded.as_deref()));
        tx.execute(
            "UPDATE explorer.nuls_service_api_blocks SET canonical=false
            WHERE deployment_namespace='runtime-test' AND chain_key='mars-testnet' AND hash=$1",
            &[&anchor],
        )
        .unwrap();
        assert!(
            anchor_finality_in(&mut tx, "runtime-test", "mars-testnet", 37, &anchor)
                .unwrap()
                .is_none()
        );
        tx.execute(
            "UPDATE explorer.nuls_service_api_chain_sync_state SET branch_generation=5
            WHERE deployment_namespace='runtime-test' AND chain_key='mars-testnet'",
            &[],
        )
        .unwrap();
        let reorg = read_head(&mut tx, "runtime-test", "mars-testnet").unwrap();
        assert!(!history_cursor_matches(
            &cursor,
            "runtime-test",
            "mars-testnet",
            &reorg,
            "stamp"
        ));
        tx.rollback().unwrap();
    }
}
