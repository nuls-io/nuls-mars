//! Transaction-local normalized asset projection. Migration 002 and the store
//! facade are owned by the caller; this module performs no persistent DDL or
//! commits. Transaction import may create a bounded, transaction-local COPY
//! buffer, automatically dropped at transaction end.
//!
//! Amounts cross the postgres boundary as decimal text, never floating point.
//! A balance is a signed *observed delta*, not a fabricated genesis balance.
//! Unknown opening balances and deficits are explicit, reversible coverage
//! facts. AssetRecord's two historical holder maps are always empty.
//!
//! Schema contract: assets(metadata_payload, effect_count, transfer_count,
//! holder_count, supply, coverage_partial, nft_owner, nft_mint_hash, kind,
//! standard, contract, token_id); effects(height, transaction_index,
//! effect_index, log_index, source, kind, amount, from_address, to_address,
//! canonical, applied); balances(address, amount, incomplete, generated deficit);
//! reconciliations(undo_payload, reason). All keys are namespace/chain scoped.
//! Effects/reconciliations include block_hash and transaction_hash and must have
//! the authoritative transaction-inclusion FK. See REQUIRED_SCHEMA below.

use std::collections::{BTreeMap, BTreeSet};

use nuls_api_bridge::{
    BlockView, NativeErrorCode, NativeResult, NativeServiceError, PageRequest, ReceiptView,
};
use postgres::{GenericClient, Row};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::index::{
    AccountAssetHolding, AssetHolderRecord, AssetRecord, IndexedAssetTransfer, IndexedTransaction,
    NftRecord, ServicePage,
};

const BATCH: i64 = 128;
const MAX_EFFECTS_PER_BLOCK: usize = 100_000;
const ZERO: &str = "0x0000000000000000000000000000000000000000";

/// Main may embed this exact contract in migration 002. Never executed here.
/// The main-owned migration may add indexes/constraints, not rename columns.
#[cfg(test)]
pub(crate) const REQUIRED_SCHEMA: &str = r#"
CREATE TABLE explorer.nuls_service_api_assets (
 deployment_namespace TEXT NOT NULL, chain_key TEXT NOT NULL, asset_id TEXT NOT NULL,
 kind TEXT NOT NULL, standard TEXT NOT NULL, contract TEXT, token_id TEXT,
 metadata_payload TEXT NOT NULL,
 effect_count NUMERIC(20,0) NOT NULL DEFAULT 0 CHECK(effect_count>=0),
 transfer_count NUMERIC(20,0) NOT NULL DEFAULT 0 CHECK(transfer_count>=0),
 holder_count NUMERIC(20,0) NOT NULL DEFAULT 0 CHECK(holder_count>=0),
 supply NUMERIC(78,0) NOT NULL DEFAULT 0, coverage_partial BOOLEAN NOT NULL DEFAULT TRUE,
 nft_owner TEXT, nft_mint_hash TEXT,
 PRIMARY KEY(deployment_namespace,chain_key,asset_id),
 FOREIGN KEY(deployment_namespace,chain_key)
 REFERENCES explorer.nuls_service_api_chains(deployment_namespace,chain_key)
);
CREATE TABLE explorer.nuls_service_api_asset_effects (
 deployment_namespace TEXT NOT NULL, chain_key TEXT NOT NULL, block_hash TEXT NOT NULL,
 transaction_hash TEXT NOT NULL, effect_index NUMERIC(20,0) NOT NULL CHECK(effect_index>=0),
 asset_id TEXT NOT NULL, height NUMERIC(20,0) NOT NULL CHECK(height>=0),
 transaction_index INTEGER NOT NULL CHECK(transaction_index>=0),
 log_index NUMERIC(20,0) NOT NULL CHECK(log_index>=0),
 source TEXT NOT NULL CHECK(source IN ('Native_coin','receipt_log','verifiedfixture')),
 kind TEXT NOT NULL CHECK(kind IN ('mint','transfer','burn','native_debit','native_credit')),
 amount NUMERIC(78,0) NOT NULL CHECK(amount>=0), from_address TEXT, to_address TEXT,
 canonical BOOLEAN NOT NULL DEFAULT TRUE, applied BOOLEAN NOT NULL DEFAULT FALSE,
 PRIMARY KEY(deployment_namespace,chain_key,block_hash,transaction_hash,effect_index,asset_id),
 FOREIGN KEY(deployment_namespace,chain_key,asset_id)
 REFERENCES explorer.nuls_service_api_assets(deployment_namespace,chain_key,asset_id),
 FOREIGN KEY(deployment_namespace,chain_key,block_hash,transaction_hash)
 REFERENCES explorer.nuls_service_api_transaction_inclusions
 (deployment_namespace,chain_key,block_hash,transaction_hash)
);
CREATE TABLE explorer.nuls_service_api_asset_balances (
 deployment_namespace TEXT NOT NULL, chain_key TEXT NOT NULL, asset_id TEXT NOT NULL,
 address TEXT NOT NULL, amount NUMERIC(78,0) NOT NULL, incomplete BOOLEAN NOT NULL,
 deficit NUMERIC(78,0) GENERATED ALWAYS AS (GREATEST(-amount,0)) STORED,
 PRIMARY KEY(deployment_namespace,chain_key,asset_id,address),
 FOREIGN KEY(deployment_namespace,chain_key,asset_id)
 REFERENCES explorer.nuls_service_api_assets(deployment_namespace,chain_key,asset_id)
);
CREATE TABLE explorer.nuls_service_api_asset_reconciliations (
 deployment_namespace TEXT NOT NULL, chain_key TEXT NOT NULL, block_hash TEXT NOT NULL,
 transaction_hash TEXT NOT NULL, effect_index NUMERIC(20,0) NOT NULL, asset_id TEXT NOT NULL,
 undo_payload TEXT NOT NULL, reason TEXT,
 PRIMARY KEY(deployment_namespace,chain_key,block_hash,transaction_hash,effect_index,asset_id),
 FOREIGN KEY(deployment_namespace,chain_key,block_hash,transaction_hash,effect_index,asset_id)
 REFERENCES explorer.nuls_service_api_asset_effects
 (deployment_namespace,chain_key,block_hash,transaction_hash,effect_index,asset_id)
);
CREATE INDEX nuls_service_api_assets_kind ON explorer.nuls_service_api_assets
 (deployment_namespace,chain_key,kind,asset_id);
CREATE INDEX nuls_service_api_asset_effects_order ON explorer.nuls_service_api_asset_effects
 (deployment_namespace,chain_key,asset_id,height,transaction_index,effect_index,block_hash,transaction_hash);
CREATE INDEX nuls_service_api_asset_effects_block ON explorer.nuls_service_api_asset_effects
 (deployment_namespace,chain_key,block_hash,height,transaction_index,effect_index,asset_id,transaction_hash);
CREATE INDEX nuls_service_api_asset_effects_from ON explorer.nuls_service_api_asset_effects
 (deployment_namespace,chain_key,from_address,height,transaction_index,effect_index,asset_id,block_hash,transaction_hash)
 WHERE canonical;
CREATE INDEX nuls_service_api_asset_effects_to ON explorer.nuls_service_api_asset_effects
 (deployment_namespace,chain_key,to_address,height,transaction_index,effect_index,asset_id,block_hash,transaction_hash)
 WHERE canonical;
CREATE INDEX nuls_service_api_asset_effects_vm_order ON explorer.nuls_service_api_asset_effects
 (deployment_namespace,chain_key,height,transaction_index,effect_index,asset_id,block_hash,transaction_hash)
 WHERE canonical AND source<>'Native_coin';
CREATE INDEX nuls_service_api_asset_balances_account ON explorer.nuls_service_api_asset_balances
 (deployment_namespace,chain_key,address,asset_id);
CREATE INDEX nuls_service_api_asset_balances_holders ON explorer.nuls_service_api_asset_balances
 (deployment_namespace,chain_key,asset_id,address) WHERE amount>0;
"#;

/// Extension point for allowlisted, fingerprint-verified VM extraction. The
/// extractor supplies metadata and real operation ordinals, not raw calldata.
#[derive(Debug, Clone)]
pub(crate) struct AssetEffect {
    pub asset: AssetRecord,
    pub transfer: IndexedAssetTransfer,
    pub transaction_index: i32,
    pub effect_index: String,
    pub source: String,
    pub kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct Order {
    height: u64,
    transaction_index: i32,
    // u128 is needed for a u64 receipt ordinal plus bounded native legs.
    effect_index: u128,
    block_hash: String,
    transaction_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredEffect {
    asset_id: String,
    order: Order,
    log_index: u64,
    source: String,
    kind: String,
    amount: String,
    from: Option<String>,
    to: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct BalanceUndo {
    address: String,
    amount: Option<String>,
    incomplete: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Undo {
    effect_count: String,
    transfer_count: String,
    holder_count: String,
    supply: String,
    coverage_partial: bool,
    nft_owner: Option<String>,
    nft_mint_hash: Option<String>,
    balances: Vec<BalanceUndo>,
}

fn invalid(message: &str) -> NativeServiceError {
    NativeServiceError::invalid_params(message)
}

fn unavailable() -> NativeServiceError {
    NativeServiceError {
        code: NativeErrorCode::Unavailable,
        message: "asset query store operation did not complete".into(),
        requested_height: None,
        available_from: None,
        retryable: true,
    }
}

fn db_error(error: postgres::Error) -> NativeServiceError {
    #[cfg(test)]
    if let Some(error) = error.as_db_error() {
        eprintln!(
            "asset test SQLSTATE {}: {}",
            error.code().code(),
            error.message()
        );
    }
    let _ = error;
    unavailable()
}

fn conflict(message: &str) -> NativeServiceError {
    NativeServiceError {
        code: NativeErrorCode::Conflict,
        message: message.into(),
        requested_height: None,
        available_from: None,
        retryable: false,
    }
}

fn encode<T: Serialize>(value: &T) -> NativeResult<String> {
    serde_json::to_string(value).map_err(|_| unavailable())
}

fn decode<T: serde::de::DeserializeOwned>(value: &str) -> NativeResult<T> {
    serde_json::from_str(value).map_err(|_| unavailable())
}

fn scope(namespace: &str, chain: &str) -> NativeResult<()> {
    if namespace.is_empty()
        || namespace.len() > 96
        || !namespace
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        || !crate::is_valid_chain_key(chain)
    {
        return Err(invalid("asset namespace or chain is invalid"));
    }
    Ok(())
}

fn decimal(value: &str, digits: usize) -> NativeResult<String> {
    if value.is_empty() || value.len() > digits || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid("asset amount or ordinal is invalid"));
    }
    let value = value.trim_start_matches('0');
    Ok(if value.is_empty() { "0" } else { value }.into())
}

fn hex(value: &str) -> NativeResult<String> {
    let value = value.strip_prefix("0x").unwrap_or(value);
    if value.is_empty()
        || value.len() > 128
        || !value.len().is_multiple_of(2)
        || !value.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(invalid("asset block or transaction hash is invalid"));
    }
    Ok(format!("0x{}", value.to_ascii_lowercase()))
}

fn clean_metadata(mut asset: AssetRecord) -> NativeResult<AssetRecord> {
    if asset.id.is_empty()
        || asset.id.len() > 512
        || asset.name.len() > 4096
        || asset.symbol.len() > 256
    {
        return Err(invalid("asset metadata is invalid"));
    }
    if let Some(value) = asset.metadata_supply.as_deref() {
        asset.metadata_supply = Some(decimal(value, 78)?);
    }
    asset.holder_balances.clear();
    asset.snapshot_holder_balances.clear();
    asset.snapshot_supply = None;
    asset.supply = None;
    asset.transfer_count = 0;
    asset.holder_count = 0;
    Ok(asset)
}

fn blank_asset(
    id: String,
    kind: &str,
    standard: &str,
    vm: Option<&str>,
    contract: Option<String>,
) -> AssetRecord {
    AssetRecord {
        name: id.clone(),
        id,
        kind: kind.into(),
        standard: standard.into(),
        vm_type: vm.map(str::to_owned),
        contract,
        symbol: String::new(),
        decimals: None,
        holder_count: 0,
        transfer_count: 0,
        supply: None,
        metadata_supply: None,
        holder_balances: BTreeMap::new(),
        snapshot_holder_balances: BTreeMap::new(),
        snapshot_supply: None,
        metadata_attempted: false,
    }
}

pub(crate) fn vm_token_standard(vm: &str) -> NativeResult<&'static str> {
    match vm {
        "evm" => Ok("ERC-20"),
        "move" => Ok("Move balance-resource fixture"),
        "svm" => Ok("NULS SVM Token"),
        "wasm" => Ok("NULS WASM Token v2"),
        _ => Err(invalid("unsupported asset VM")),
    }
}

pub(crate) fn upsert_native_asset(
    tx: &mut impl GenericClient,
    namespace: &str,
    chain: &str,
    chain_id: u16,
    symbol: &str,
    decimals: u8,
) -> NativeResult<String> {
    scope(namespace, chain)?;
    if symbol.trim().is_empty() || symbol.len() > 256 || decimals > 38 {
        return Err(invalid("native asset metadata is invalid"));
    }
    let id = format!("native:{chain_id}:0");
    let mut asset = blank_asset(id.clone(), "native", "NATIVE", None, None);
    asset.name = symbol.into();
    asset.symbol = symbol.into();
    asset.decimals = Some(decimals);
    asset.metadata_attempted = true;
    upsert_asset_metadata(tx, namespace, chain, &asset)?;
    Ok(id)
}

/// Updates only metadata. Canonical counters, observed supply and coverage are
/// deliberately independent of metadata hydration and external totalSupply.
pub(crate) fn upsert_asset_metadata(
    tx: &mut impl GenericClient,
    namespace: &str,
    chain: &str,
    asset: &AssetRecord,
) -> NativeResult<()> {
    scope(namespace, chain)?;
    let asset = clean_metadata(asset.clone())?;
    let token = asset
        .id
        .rsplit_once(':')
        .filter(|_| asset.kind == "nft")
        .map(|(_, t)| t.to_owned());
    let mut payload = serde_json::to_value(&asset).map_err(|_| unavailable())?;
    if let Some(evidence) = cached_catalog_code_evidence(tx, namespace, chain, &asset)? {
        payload["catalog_metadata_available"] = serde_json::Value::Bool(true);
        payload["catalog_metadata_evidence"] = evidence;
    }
    let payload = encode(&payload)?;
    tx.execute("INSERT INTO explorer.nuls_service_api_assets
        (deployment_namespace,chain_key,asset_id,kind,standard,contract,token_id,metadata_payload,coverage_partial)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8,true)
        ON CONFLICT(deployment_namespace,chain_key,asset_id) DO UPDATE SET
        metadata_payload=(nuls_service_api_assets.metadata_payload::jsonb || EXCLUDED.metadata_payload::jsonb)::text
        WHERE nuls_service_api_assets.kind=EXCLUDED.kind AND nuls_service_api_assets.standard=EXCLUDED.standard
        AND nuls_service_api_assets.contract IS NOT DISTINCT FROM EXCLUDED.contract",
        &[&namespace,&chain,&asset.id,&asset.kind,&asset.standard,&asset.contract,&token,&payload])
        .map_err(db_error).and_then(|n| if n==1 {Ok(())} else {Err(conflict("asset identity changed"))})
}

/// A declared name/symbol is presentation metadata, not proof of balances,
/// issuance, compliance or historical code. Catalog availability requires an
/// independently cached nonempty deployed code observation of the same VM and
/// exact full address. No source RPC or execution-address retagging occurs.
fn cached_catalog_code_evidence(
    tx: &mut impl GenericClient,
    namespace: &str,
    chain: &str,
    asset: &AssetRecord,
) -> NativeResult<Option<serde_json::Value>> {
    if asset.kind != "erc20" {
        return Ok(None);
    }
    let Some(vm) = asset.vm_type.as_deref() else {
        return Ok(None);
    };
    if !matches!(vm, "evm" | "move" | "svm" | "wasm") {
        return Ok(None);
    }
    let Some(contract) = asset.contract.as_deref() else {
        return Ok(None);
    };
    let target = if contract.starts_with(nuls_core::Address::MAINNET_PREFIX)
        || contract.starts_with(nuls_core::Address::TESTNET_PREFIX)
    {
        nuls_core::Address::from_string_address(contract).ok()
    } else {
        let raw = contract
            .strip_prefix("0x")
            .or_else(|| contract.strip_prefix("0X"))
            .unwrap_or(contract);
        if raw.len() != 144 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(None);
        }
        let bytes = (0..raw.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&raw[i..i + 2], 16))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| invalid("catalog contract address is invalid"))?;
        nuls_core::Address::try_from_slice(&bytes).ok()
    };
    let Some(target) = target.filter(|a| a.address_type() == nuls_core::AddressType::Contract)
    else {
        return Ok(None);
    };
    let bare = target
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let aliases = vec![contract.to_owned(), bare.clone(), format!("0x{bare}")];
    let rows=tx.query("SELECT code_payload,EXTRACT(EPOCH FROM observed_at)::bigint FROM explorer.nuls_service_api_contract_code
        WHERE deployment_namespace=$1 AND chain_key=$2 AND address=ANY($3) ORDER BY address LIMIT 3",
        &[&namespace,&chain,&aliases]).map_err(db_error)?;
    let mut observed = None::<(String, i64)>;
    for row in rows {
        let payload: String = row.get(0);
        if payload.len() > 3 * 1024 * 1024 {
            return Ok(None);
        }
        let code: nuls_api_bridge::ContractCodeView = decode(&payload)?;
        if code.vm_type.as_deref() != Some(vm) {
            return Ok(None);
        }
        let code_address = crate::asset_effects::normalize_state_address(&code.address).ok();
        if code_address.as_deref() != Some(bare.as_str()) {
            return Ok(None);
        }
        let raw = code.code_hex.strip_prefix("0x").unwrap_or(&code.code_hex);
        if raw.is_empty()
            || raw.len() > 2 * 1024 * 1024
            || !raw.len().is_multiple_of(2)
            || !raw.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Ok(None);
        }
        let bytes = (0..raw.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&raw[i..i + 2], 16))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| invalid("catalog code hex is invalid"))?;
        let fingerprint = crate::asset_effects::code_sha256(&bytes);
        let at: i64 = row.get(1);
        if observed
            .as_ref()
            .is_some_and(|(previous, _)| previous != &fingerprint)
        {
            return Ok(None);
        }
        observed = Some((fingerprint, at));
    }
    Ok(observed.map(|(fingerprint,at)|serde_json::json!({
        "source":"cached_private_deployed_code","vmType":vm,"codeSha256":fingerprint,
        "observedAt":at,"nameSymbolSource":"declared_metadata",
        "verificationScope":"current_code_observation_unanchored","historicalCodeVerified":false,
        "standardComplianceVerified":false
    })))
}

/// Current NSTK catalog discovery, NOT a historical opening balance. The
/// source body supplies the original execution bytes; PG supplies its unique
/// canonical successful creation/receipt association. Snapshot numbers are
/// decoded for validation but never written to effects, balances or supply.
pub(crate) fn upsert_current_svm_catalog(
    tx: &mut impl GenericClient,
    namespace: &str,
    chain: &str,
    original: &nuls_api_bridge::TransactionView,
    code: &nuls_api_bridge::ContractCodeView,
    snapshot: &nuls_api_bridge::SvmAccountDataView,
) -> NativeResult<bool> {
    scope(namespace, chain)?;
    if original.transaction_type != 15 || original.vm_type.as_deref() != Some("svm") {
        return Ok(false);
    }
    let Some(execution) = original.contract_address.as_deref() else {
        return Ok(false);
    };
    let execution = crate::asset_effects::normalize_state_address(execution)
        .map_err(|_| invalid("original SVM execution address is invalid"))?;
    let canonical = crate::nuls_mars_rpc::normalized_contract_address(&execution)?;
    let id = format!("vm-token:svm:{canonical}");
    // Preserve every already-visible token's presentation and event counters.
    match get_asset(tx, namespace, chain, &id) {
        Ok(_) => return Ok(false),
        Err(e) if e.code == nuls_api_bridge::NativeErrorCode::NotFound => {}
        Err(e) => return Err(e),
    }
    if code.vm_type.as_deref() != Some("svm")
        || crate::nuls_mars_rpc::normalized_contract_address(&code.address)? != canonical
        || crate::nuls_mars_rpc::normalized_contract_address(&snapshot.address)? != canonical
        || code.code_hex.len() > 2 * 1024 * 1024 + 2
        || snapshot.data_hex.len() > 2 * (51 + 64 * 40) + 2
    {
        return Ok(false);
    }
    let decode_hex = |input: &str| -> NativeResult<Vec<u8>> {
        let raw = input.strip_prefix("0x").unwrap_or(input);
        if !raw.len().is_multiple_of(2) || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(invalid("SVM catalog observation hex is invalid"));
        }
        (0..raw.len())
            .step_by(2)
            .map(|i| {
                u8::from_str_radix(&raw[i..i + 2], 16)
                    .map_err(|_| invalid("SVM catalog observation hex is invalid"))
            })
            .collect()
    };
    let code_bytes = decode_hex(&code.code_hex)?;
    let fingerprint = crate::asset_effects::code_sha256(&code_bytes);
    if fingerprint != crate::asset_effects::SVM_FIXTURE_SHA256 {
        return Ok(false);
    }
    let state = crate::asset_effects::decode_nstk_state(&decode_hex(&snapshot.data_hex)?, 64)
        .map_err(|_| invalid("SVM catalog snapshot is invalid"))?;
    if state.decimals > 38 {
        return Ok(false);
    }
    let aliases = vec![canonical.clone(), format!("0x{canonical}")];
    let rows = tx.query("SELECT i.transaction_hash,i.block_hash,b.height::text,i.transaction_index,
        i.transaction_payload,r.receipt_payload,r.success,
        EXISTS(SELECT 1 FROM explorer.nuls_service_api_transaction_inclusions d
            WHERE d.deployment_namespace=i.deployment_namespace AND d.chain_key=i.chain_key
            AND d.contract_address=ANY($3) AND d.canonical AND d.transaction_type=17)
        FROM explorer.nuls_service_api_transaction_inclusions i
        JOIN explorer.nuls_service_api_blocks b ON b.deployment_namespace=i.deployment_namespace
            AND b.chain_key=i.chain_key AND b.hash=i.block_hash AND b.canonical
        LEFT JOIN explorer.nuls_service_api_receipts r ON r.deployment_namespace=i.deployment_namespace
            AND r.chain_key=i.chain_key AND r.block_hash=i.block_hash AND r.transaction_hash=i.transaction_hash
            AND r.availability='available'
        WHERE i.deployment_namespace=$1 AND i.chain_key=$2 AND i.contract_address=ANY($3)
            AND i.canonical AND i.transaction_type=15 AND i.vm_type='svm'
        ORDER BY i.block_height,i.transaction_index LIMIT 2", &[&namespace,&chain,&aliases]).map_err(db_error)?;
    if rows.len() != 1 {
        return Ok(false);
    }
    let row = &rows[0];
    let creation_hash: String = row.get(0);
    let block_hash: String = row.get(1);
    let height: String = row.get(2);
    let position: i32 = row.get(3);
    let Some(projected) = row.get::<_, Option<String>>(4) else {
        return Ok(false);
    };
    let Some(receipt) = row.get::<_, Option<String>>(5) else {
        return Ok(false);
    };
    if row.get::<_, Option<bool>>(6) != Some(true)
        || row.get::<_, bool>(7)
        || projected.len() > 3 * 1024 * 1024
        || receipt.len() > 3 * 1024 * 1024
    {
        return Ok(false);
    }
    let projected: nuls_api_bridge::TransactionView = decode(&projected)?;
    let receipt: nuls_api_bridge::ReceiptView = decode(&receipt)?;
    let same = |a: &str, b: &str| {
        a.trim_start_matches("0x")
            .eq_ignore_ascii_case(b.trim_start_matches("0x"))
    };
    let height_u64: u64 = height.parse().map_err(|_| unavailable())?;
    if !same(&original.hash, &creation_hash)
        || !same(&projected.hash, &creation_hash)
        || original.block_height != Some(height_u64)
        || !original
            .block_hash
            .as_deref()
            .is_some_and(|h| same(h, &block_hash))
        || projected.transaction_type != 15
        || projected.vm_type.as_deref() != Some("svm")
        || projected
            .contract_address
            .as_deref()
            .map(crate::nuls_mars_rpc::normalized_contract_address)
            .transpose()?
            .as_deref()
            != Some(canonical.as_str())
        || !receipt.success
        || !same(&receipt.transaction_hash, &creation_hash)
        || !same(&receipt.block_hash, &block_hash)
        || receipt.block_height != height_u64
        || receipt.transaction_index != position as u32
    {
        return Ok(false);
    }
    let mut cached_code = code.clone();
    cached_code.address = canonical.clone();
    tx.execute("INSERT INTO explorer.nuls_service_api_contract_code
        (deployment_namespace,chain_key,address,code_payload) VALUES($1,$2,$3,$4)
        ON CONFLICT(deployment_namespace,chain_key,address) DO UPDATE SET code_payload=EXCLUDED.code_payload,observed_at=now()",
        &[&namespace,&chain,&canonical,&encode(&cached_code)?]).map_err(db_error)?;
    let mut asset = blank_asset(
        id.clone(),
        "erc20",
        crate::index::vm_token_standard("svm"),
        Some("svm"),
        Some(canonical),
    );
    // These are the exact existing R3 snapshot-adapter labels. NSTK1 itself
    // contains decimals but no name/symbol, so do not claim contract outputs.
    asset.name = "SVM token".into();
    asset.symbol = "SVM-TOKEN".into();
    asset.decimals = Some(state.decimals);
    upsert_asset_metadata(tx, namespace, chain, &asset)?;
    let evidence = serde_json::json!({"source":"source_code_and_NSTK1_snapshot",
        "verificationScope":"current_state_unanchored","historicalCodeVerified":false,
        "standardComplianceVerified":false,"codeSha256":fingerprint,
        "nameSymbolSource":"legacy_snapshot_adapter_labels","decimalsSource":"NSTK1_snapshot",
        "executionAddress":execution,"creationTransactionHash":creation_hash,
        "creationBlockHash":block_hash,"creationHeight":height});
    tx.execute("UPDATE explorer.nuls_service_api_assets SET metadata_payload=
        (metadata_payload::jsonb || jsonb_build_object('catalog_metadata_available',true,'catalog_metadata_evidence',$4::text::jsonb))::text
        WHERE deployment_namespace=$1 AND chain_key=$2 AND asset_id=$3",
        &[&namespace,&chain,&id,&encode(&evidence)?]).map_err(db_error)?;
    Ok(true)
}

/// The normal snapshot adapter may refresh already source-associated catalog
/// metadata, but cannot discover a deployment without its original source body.
/// Never modify names/decimals or any ledger facts of existing declarations.
pub(crate) fn observe_existing_svm_catalog_metadata(
    tx: &mut impl GenericClient,
    namespace: &str,
    chain: &str,
    contract: &str,
    decimals: u8,
) -> NativeResult<()> {
    scope(namespace, chain)?;
    if decimals > 38 {
        return Err(invalid("SVM catalog decimals exceeds bound"));
    }
    let id = format!("vm-token:svm:{contract}");
    tx.execute("UPDATE explorer.nuls_service_api_assets SET metadata_payload=
        jsonb_set(metadata_payload::jsonb,'{catalog_snapshot_observed_at}',to_jsonb(EXTRACT(EPOCH FROM now())::bigint))::text
        WHERE deployment_namespace=$1 AND chain_key=$2 AND asset_id=$3 AND kind='erc20'
        AND metadata_payload::jsonb->>'vm_type'='svm'
        AND metadata_payload::jsonb->'catalog_metadata_evidence'->>'source'='source_code_and_NSTK1_snapshot'
        AND metadata_payload::jsonb->>'decimals'=$4", &[&namespace,&chain,&id,&decimals.to_string()]).map_err(db_error)?;
    Ok(())
}

/// Declaration/bootstrap names and symbols are metadata, not supply facts.
/// Preserve a prior runtime observation, but ignore the declaration's supply,
/// snapshot supply, and balances. Native metadata should use its own helper.
#[cfg(test)]
pub(crate) fn upsert_seed_metadata(
    tx: &mut impl GenericClient,
    namespace: &str,
    chain: &str,
    asset: &AssetRecord,
) -> NativeResult<()> {
    scope(namespace, chain)?;
    let mut seed = clean_metadata(asset.clone())?;
    let old = tx
        .query_opt(
            "SELECT metadata_payload FROM explorer.nuls_service_api_assets
        WHERE deployment_namespace=$1 AND chain_key=$2 AND asset_id=$3",
            &[&namespace, &chain, &seed.id],
        )
        .map_err(db_error)?;
    let old = old
        .map(|r| decode::<AssetRecord>(&r.get::<_, String>(0)))
        .transpose()?;
    seed.metadata_supply = old.as_ref().and_then(|a| a.metadata_supply.clone());
    seed.metadata_attempted = old.as_ref().is_some_and(|a| a.metadata_attempted);
    upsert_asset_metadata(tx, namespace, chain, &seed)
}

fn ensure_asset(
    tx: &mut impl GenericClient,
    namespace: &str,
    chain: &str,
    asset: &AssetRecord,
    token: &Option<String>,
) -> NativeResult<()> {
    let asset = clean_metadata(asset.clone())?;
    tx.execute("INSERT INTO explorer.nuls_service_api_assets
        (deployment_namespace,chain_key,asset_id,kind,standard,contract,token_id,metadata_payload,coverage_partial)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8,true)
        ON CONFLICT(deployment_namespace,chain_key,asset_id) DO NOTHING",
        &[&namespace,&chain,&asset.id,&asset.kind,&asset.standard,&asset.contract,&token,&encode(&asset)?]).map_err(db_error)?;
    Ok(())
}

fn native_asset(
    tx: &mut impl GenericClient,
    namespace: &str,
    chain: &str,
) -> NativeResult<AssetRecord> {
    let rows = tx
        .query(
            "SELECT metadata_payload FROM explorer.nuls_service_api_assets
        WHERE deployment_namespace=$1 AND chain_key=$2 AND kind='native' ORDER BY asset_id LIMIT 2",
            &[&namespace, &chain],
        )
        .map_err(db_error)?;
    if rows.len() > 1 {
        return Err(conflict("chain has ambiguous native asset metadata"));
    }
    if let Some(row) = rows.first() {
        return decode(&row.get::<_, String>(0));
    }
    let row = tx
        .query_opt(
            "SELECT expected_chain_id::text FROM explorer.nuls_service_api_chains
        WHERE deployment_namespace=$1 AND chain_key=$2",
            &[&namespace, &chain],
        )
        .map_err(db_error)?
        .ok_or_else(|| invalid("chain is not registered"))?;
    let id: u16 = row.get::<_, String>(0).parse().map_err(|_| unavailable())?;
    Ok(blank_asset(
        format!("native:{id}:0"),
        "native",
        "NATIVE",
        None,
        None,
    ))
}

/// Called after the authoritative canonical block/inclusions have been written,
/// and before publication in the SAME transaction. Failed receipts cannot mint.
pub(crate) fn apply_block_assets(
    tx: &mut postgres::Transaction<'_>,
    namespace: &str,
    chain: &str,
    block: &BlockView,
    receipts: &[ReceiptView],
) -> NativeResult<()> {
    scope(namespace, chain)?;
    let native = native_asset(tx, namespace, chain)?;
    let effects = extract_block_effects(block, receipts, &native)?;
    apply_asset_effects(tx, namespace, chain, &effects)
}

/// Main's worker can supply a bounded registry of attested deployment/code
/// epochs. The original execution address and caller authentication remain
/// Curie's responsibility; this module never decodes custom calldata itself.
pub(crate) fn apply_block_assets_with_registry(
    tx: &mut postgres::Transaction<'_>,
    namespace: &str,
    chain: &str,
    block: &BlockView,
    receipts: &[ReceiptView],
    registry: &crate::asset_effects::AssetEffectsConfig,
) -> NativeResult<()> {
    apply_block_assets(tx, namespace, chain, block, receipts)?;
    let report = crate::asset_effects::extract_asset_effects(block, receipts, registry);
    apply_verified_fixture_report(tx, namespace, chain, &report)
}

/// Accepts only custom fixture-input effects with their allowlisted evidence.
/// The caller owns authorization of registry attestations; this is not a
/// public API for submitting arbitrary client-generated effects or proofs.
pub(crate) fn apply_verified_fixture_report(
    tx: &mut impl GenericClient,
    namespace: &str,
    chain: &str,
    report: &crate::asset_effects::ExtractionReport,
) -> NativeResult<()> {
    project_verified_fixture_report(tx, namespace, chain, report, false)
}

fn project_verified_fixture_report(
    tx: &mut impl GenericClient,
    namespace: &str,
    chain: &str,
    report: &crate::asset_effects::ExtractionReport,
    staging: bool,
) -> NativeResult<()> {
    use crate::asset_effects::{AssetEffectKind, AssetEffectSource};
    scope(namespace, chain)?;
    if report.effects.len() > MAX_EFFECTS_PER_BLOCK || report.implementations.len() > 10_000 {
        return Err(invalid("verified fixture report exceeds asset budget"));
    }
    let mut effects = Vec::new();
    let mut evidence = BTreeMap::new();
    for proof in &report.implementations {
        if evidence.insert(proof.asset_id.as_str(), proof).is_some() {
            return Err(invalid("fixture implementation evidence is ambiguous"));
        }
    }
    for effect in &report.effects {
        if effect.source != AssetEffectSource::VerifiedFixtureInput {
            continue;
        }
        let proof = evidence
            .get(effect.asset_id.as_str())
            .ok_or_else(|| invalid("fixture effect has no code evidence"))?;
        if !matches!(effect.vm_type.as_str(), "move" | "svm" | "wasm") {
            return Err(invalid("unsupported input-derived asset VM"));
        }
        let label = vm_token_standard(&effect.vm_type)?;
        if proof.vm_type != effect.vm_type
            || proof.implementation_id != effect.implementation_id
            || proof
                .code_sha256
                .as_deref()
                .is_none_or(|s| s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(invalid(
                "fixture effect code binding disagrees with evidence",
            ));
        }
        let operations = proof.capabilities.extractable;
        let (kind, allowed) = match effect.kind {
            AssetEffectKind::Mint => ("mint", operations.mint),
            AssetEffectKind::Transfer => ("transfer", operations.transfer),
            AssetEffectKind::Burn => ("burn", operations.burn),
        };
        // Defense in depth: current Move has no transfer/burn, current SVM
        // and WASM have no burn, regardless of caller-supplied capability text.
        if !allowed || (effect.vm_type == "move" && kind != "mint") || kind == "burn" {
            return Err(invalid(
                "operation is not supported by the verified fixture",
            ));
        }
        let asset = blank_asset(
            effect.asset_id.clone(),
            "erc20",
            label,
            Some(&effect.vm_type),
            Some(proof.contract.clone()),
        );
        let transfer = IndexedAssetTransfer {
            asset_id: effect.asset_id.clone(),
            standard: label.into(),
            contract: Some(proof.contract.clone()),
            token_id: None,
            from: effect.from.clone().unwrap_or_else(|| ZERO.into()),
            to: effect.to.clone().unwrap_or_else(|| ZERO.into()),
            amount: effect.amount.clone(),
            transaction_hash: effect.transaction_hash.clone(),
            block_hash: effect.block_hash.clone(),
            block_height: effect.block_height,
            log_index: effect.effect_index,
            canonical: true,
        };
        effects.push(AssetEffect {
            asset,
            transfer,
            transaction_index: i32::try_from(effect.transaction_index)
                .map_err(|_| invalid("fixture transaction position exceeds bound"))?,
            effect_index: (u128::from(effect.effect_index) * 2 + 1).to_string(),
            source: "verifiedfixture".into(),
            kind: kind.into(),
        });
    }
    if staging {
        stage_import_effects(tx, namespace, chain, &effects)?;
    } else {
        apply_asset_effects(tx, namespace, chain, &effects)?;
    }
    // Metadata-only evidence; no code bytes, private keys, RPC URLs, inputs,
    // or holder snapshots are persisted. Hydration preserves this extension.
    for (asset_id, proof) in evidence {
        if !effects.iter().any(|e| e.asset.id == asset_id) {
            continue;
        }
        let payload = encode(&serde_json::json!({"implementation_evidence":proof}))?;
        tx.execute(
            "UPDATE explorer.nuls_service_api_assets SET
            metadata_payload=(metadata_payload::jsonb || $4::text::jsonb)::text
            WHERE deployment_namespace=$1 AND chain_key=$2 AND asset_id=$3",
            &[&namespace, &chain, &asset_id, &payload],
        )
        .map_err(db_error)?;
    }
    Ok(())
}

fn extract_block_effects(
    block: &BlockView,
    receipts: &[ReceiptView],
    native: &AssetRecord,
) -> NativeResult<Vec<AssetEffect>> {
    if block.transaction_hashes.len() > 10_000
        || receipts.len() > 10_000
        || block
            .transactions
            .as_ref()
            .is_some_and(|t| t.len() > 10_000)
        || receipts
            .iter()
            .try_fold(0_usize, |n, r| n.checked_add(r.logs.len()))
            .is_none_or(|n| n > 10_000)
    {
        return Err(invalid("block exceeds asset extraction budget"));
    }
    let block_hash = hex(&block.header.hash)?;
    let mut effects = Vec::new();
    let mut positions = BTreeMap::new();
    for (i, hash_value) in block.transaction_hashes.iter().enumerate() {
        let position =
            i32::try_from(i).map_err(|_| invalid("transaction position is too large"))?;
        if positions.insert(hex(hash_value)?, position).is_some() {
            return Err(conflict("duplicate transaction in asset block"));
        }
    }
    for transaction in block.transactions.as_deref().unwrap_or_default() {
        let hash_value = hex(&transaction.hash)?;
        let position = *positions
            .get(&hash_value)
            .ok_or_else(|| invalid("transaction is not in block"))?;
        let mut ordinal = 0_u64;
        // Coinbase outputs are only a fallback: bridge adapters can project
        // the same reward into both outputs and coinbase.outputs.
        let outputs = transaction
            .outputs
            .iter()
            .map(|c| (&c.address, &c.amount))
            .collect::<Vec<_>>();
        let outputs = if outputs.is_empty() {
            transaction
                .coinbase
                .as_ref()
                .map(|c| c.outputs.iter().map(|c| (&c.address, &c.amount)).collect())
                .unwrap_or_default()
        } else {
            outputs
        };
        for (kind, from, to, amount) in transaction
            .inputs
            .iter()
            .map(|coin| {
                (
                    "native_debit",
                    Some(coin.address.clone()),
                    None,
                    coin.amount.as_str(),
                )
            })
            .chain(outputs.iter().map(|(address, amount)| {
                (
                    "native_credit",
                    None,
                    Some((*address).clone()),
                    amount.as_str(),
                )
            }))
        {
            let transfer = IndexedAssetTransfer {
                asset_id: native.id.clone(),
                standard: native.standard.clone(),
                contract: None,
                token_id: None,
                from: from.unwrap_or_else(|| ZERO.into()),
                to: to.unwrap_or_else(|| ZERO.into()),
                amount: decimal(amount, 78)?,
                transaction_hash: hash_value.clone(),
                block_hash: block_hash.clone(),
                block_height: block.header.height,
                log_index: ordinal,
                canonical: true,
            };
            effects.push(AssetEffect {
                asset: native.clone(),
                transfer,
                transaction_index: position,
                effect_index: (u128::from(ordinal) * 2).to_string(),
                source: "Native_coin".into(),
                kind: kind.into(),
            });
            ordinal = ordinal
                .checked_add(1)
                .ok_or_else(|| invalid("too many native effects"))?;
            if effects.len() > MAX_EFFECTS_PER_BLOCK {
                return Err(invalid("block has too many asset effects"));
            }
        }
    }
    for receipt in receipts {
        let tx_hash = hex(&receipt.transaction_hash)?;
        if hex(&receipt.block_hash)? != block_hash || receipt.block_height != block.header.height {
            return Err(conflict("asset receipt belongs to another block"));
        }
        let position = *positions
            .get(&tx_hash)
            .ok_or_else(|| invalid("receipt transaction is not in block"))?;
        if u32::try_from(position).ok() != Some(receipt.transaction_index) {
            return Err(conflict("asset receipt has incorrect transaction position"));
        }
        if !receipt.success {
            continue;
        }
        let transaction = block
            .transactions
            .as_deref()
            .unwrap_or_default()
            .iter()
            .find(|t| hex(&t.hash).ok().as_deref() == Some(tx_hash.as_str()));
        // Non-EVM transactions must go through the fingerprint registry. An
        // EVM-shaped log is not permission to decode an unknown VM's calldata.
        if transaction
            .and_then(|t| t.vm_type.as_deref())
            .is_some_and(|vm| !vm.eq_ignore_ascii_case("evm"))
        {
            continue;
        }
        let mut logs = receipt.logs.iter().collect::<Vec<_>>();
        logs.sort_by_key(|log| log.log_index);
        let mut seen = BTreeSet::new();
        for log in logs {
            if !seen.insert(log.log_index) {
                return Err(conflict("duplicate receipt log ordinal"));
            }
            // The shared legacy decoder accepts more than four NFT topics;
            // don't inherit that leniency into canonical SQL effects.
            if !matches!(log.topics.len(), 3 | 4)
                || (log.topics.len() == 4
                    && !log
                        .data_hex
                        .strip_prefix("0x")
                        .unwrap_or(&log.data_hex)
                        .is_empty())
            {
                continue;
            }
            if let Some(transfer) =
                crate::index::parse_transfer_log(log, &tx_hash, &block_hash, block.header.height)
            {
                let is_nft = transfer.token_id.is_some();
                let mut asset = blank_asset(
                    transfer.asset_id.clone(),
                    if is_nft { "nft" } else { "erc20" },
                    &transfer.standard,
                    Some("evm"),
                    transfer.contract.clone(),
                );
                asset.name = if is_nft {
                    format!(
                        "Token #{}",
                        transfer.token_id.as_deref().unwrap_or_default()
                    )
                } else {
                    format!(
                        "EVM ERC20 {}",
                        transfer.contract.as_deref().unwrap_or_default()
                    )
                };
                let Ok(kind) = transfer_kind(&transfer.from, &transfer.to) else {
                    continue;
                };
                // Stable across receipt-first/body-later hydration. Even
                // ordinals are coin legs, odd ordinals are VM operations.
                let ordinal = u128::from(log.log_index) * 2 + 1;
                effects.push(AssetEffect {
                    asset,
                    transfer,
                    transaction_index: position,
                    effect_index: ordinal.to_string(),
                    source: "receipt_log".into(),
                    kind: kind.into(),
                });
                if effects.len() > MAX_EFFECTS_PER_BLOCK {
                    return Err(invalid("block has too many asset effects"));
                }
            }
        }
    }
    effects.sort_by(|a, b| {
        a.transfer
            .block_height
            .cmp(&b.transfer.block_height)
            .then(a.transaction_index.cmp(&b.transaction_index))
            .then(
                a.effect_index
                    .parse::<u128>()
                    .unwrap_or_default()
                    .cmp(&b.effect_index.parse::<u128>().unwrap_or_default()),
            )
            .then(a.transfer.asset_id.cmp(&b.transfer.asset_id))
    });
    Ok(effects)
}

fn transfer_kind(from: &str, to: &str) -> NativeResult<&'static str> {
    match (
        from.eq_ignore_ascii_case(ZERO),
        to.eq_ignore_ascii_case(ZERO),
    ) {
        (true, true) => Err(invalid("zero-to-zero transfer is not an asset operation")),
        (true, false) => Ok("mint"),
        (false, true) => Ok("burn"),
        (false, false) => Ok("transfer"),
    }
}

fn stored(effect: &AssetEffect) -> NativeResult<StoredEffect> {
    let t = &effect.transfer;
    let index = decimal(&effect.effect_index, 20)?
        .parse()
        .map_err(|_| invalid("effect ordinal is invalid"))?;
    if effect.asset.id != t.asset_id
        || effect.transaction_index < 0
        || !t.canonical
        || !matches!(
            effect.source.as_str(),
            "Native_coin" | "receipt_log" | "verifiedfixture"
        )
    {
        return Err(invalid("asset effect identity or source is invalid"));
    }
    let from = (!t.from.eq_ignore_ascii_case(ZERO)).then(|| t.from.clone());
    let to = (!t.to.eq_ignore_ascii_case(ZERO)).then(|| t.to.clone());
    let valid = match effect.kind.as_str() {
        "mint" | "native_credit" => from.is_none() && to.is_some(),
        "burn" | "native_debit" => from.is_some() && to.is_none(),
        "transfer" => from.is_some() && to.is_some(),
        _ => false,
    };
    if !valid
        || from
            .iter()
            .chain(to.iter())
            .any(|a| a.is_empty() || a.len() > 512)
    {
        return Err(invalid("asset effect endpoints are invalid"));
    }
    Ok(StoredEffect {
        asset_id: t.asset_id.clone(),
        order: Order {
            height: t.block_height,
            transaction_index: effect.transaction_index,
            effect_index: index,
            block_hash: hex(&t.block_hash)?,
            transaction_hash: hex(&t.transaction_hash)?,
        },
        log_index: t.log_index,
        source: effect.source.clone(),
        kind: effect.kind.clone(),
        amount: decimal(&t.amount, 78)?,
        from,
        to,
    })
}

/// Only feed this function effects obtained from authoritative coin data,
/// EVM receipt logs, or Curie's allowlisted verified-fixture extractor.
/// Duplicates never execute another delta. Late effects rebuild only each
/// affected asset's chronological suffix, with 128 rows resident at a time.
pub(crate) fn apply_asset_effects(
    tx: &mut impl GenericClient,
    namespace: &str,
    chain: &str,
    effects: &[AssetEffect],
) -> NativeResult<()> {
    scope(namespace, chain)?;
    if effects.len() > MAX_EFFECTS_PER_BLOCK {
        return Err(invalid("too many asset effects"));
    }
    let mut touched = BTreeMap::<String, Order>::new();
    for effect in effects {
        let e = stored(effect)?;
        ensure_asset(
            tx,
            namespace,
            chain,
            &effect.asset,
            &effect.transfer.token_id,
        )?;
        let row = tx
            .query_one(
                "SELECT kind,standard,contract,token_id FROM explorer.nuls_service_api_assets
            WHERE deployment_namespace=$1 AND chain_key=$2 AND asset_id=$3 FOR UPDATE",
                &[&namespace, &chain, &e.asset_id],
            )
            .map_err(db_error)?;
        if row.get::<_, String>(0) != effect.asset.kind
            || row.get::<_, String>(1) != effect.asset.standard
            || row.get::<_, Option<String>>(2) != effect.asset.contract
            || row.get::<_, Option<String>>(3) != effect.transfer.token_id
        {
            return Err(conflict("asset effect metadata identity changed"));
        }
        let inclusion=tx.query_opt("SELECT b.height::text,i.transaction_index FROM explorer.nuls_service_api_transaction_inclusions i
            JOIN explorer.nuls_service_api_blocks b ON b.deployment_namespace=i.deployment_namespace
            AND b.chain_key=i.chain_key AND b.hash=i.block_hash
            WHERE i.deployment_namespace=$1 AND i.chain_key=$2 AND i.block_hash=$3 AND i.transaction_hash=$4
            AND i.canonical AND b.canonical",&[&namespace,&chain,&e.order.block_hash,&e.order.transaction_hash]).map_err(db_error)?
            .ok_or_else(||conflict("asset effect has no canonical block inclusion"))?;
        if inclusion.get::<_, String>(0) != e.order.height.to_string()
            || inclusion.get::<_, i32>(1) != e.order.transaction_index
        {
            return Err(conflict(
                "asset effect position disagrees with canonical inclusion",
            ));
        }
        let inserted=tx.execute("INSERT INTO explorer.nuls_service_api_asset_effects
            (deployment_namespace,chain_key,block_hash,transaction_hash,effect_index,asset_id,height,
             transaction_index,log_index,source,kind,amount,from_address,to_address)
            VALUES($1,$2,$3,$4,$5::text::numeric,$6,$7::text::numeric,$8,$9::text::numeric,$10,$11,$12::text::numeric,$13,$14)
            ON CONFLICT(deployment_namespace,chain_key,block_hash,transaction_hash,effect_index,asset_id) DO NOTHING",
            &[&namespace,&chain,&e.order.block_hash,&e.order.transaction_hash,&e.order.effect_index.to_string(),
              &e.asset_id,&e.order.height.to_string(),&e.order.transaction_index,&e.log_index.to_string(),&e.source,&e.kind,
              &e.amount,&e.from,&e.to]).map_err(db_error)?;
        let prior=tx.query_one(&format!("SELECT {EFFECT_COLUMNS},canonical,applied FROM explorer.nuls_service_api_asset_effects
            WHERE deployment_namespace=$1 AND chain_key=$2 AND block_hash=$3 AND transaction_hash=$4
            AND effect_index=$5::text::numeric AND asset_id=$6 FOR UPDATE"),
            &[&namespace,&chain,&e.order.block_hash,&e.order.transaction_hash,&e.order.effect_index.to_string(),&e.asset_id]).map_err(db_error)?;
        let old = effect_from_row(&prior)?;
        if encode(&old)? != encode(&e)? {
            return Err(conflict("immutable asset effect changed"));
        }
        let canonical: bool = prior.get(12);
        let applied: bool = prior.get(13);
        if inserted == 0 && canonical && applied {
            continue;
        }
        tx.execute(
            "UPDATE explorer.nuls_service_api_asset_effects SET canonical=true
            WHERE deployment_namespace=$1 AND chain_key=$2 AND block_hash=$3 AND transaction_hash=$4
            AND effect_index=$5::text::numeric AND asset_id=$6",
            &[
                &namespace,
                &chain,
                &e.order.block_hash,
                &e.order.transaction_hash,
                &e.order.effect_index.to_string(),
                &e.asset_id,
            ],
        )
        .map_err(db_error)?;
        touched
            .entry(e.asset_id)
            .and_modify(|o| {
                if e.order < *o {
                    *o = e.order.clone()
                }
            })
            .or_insert(e.order);
    }
    for (asset_id, boundary) in touched {
        replay_suffix(tx, namespace, chain, &asset_id, &boundary)?;
    }
    Ok(())
}

const EFFECT_COLUMNS: &str =
    "asset_id,height::text AS height_text,transaction_index,effect_index::text AS effect_index_text,block_hash,transaction_hash,
    log_index::text AS log_index_text,source,kind,amount::text AS amount_text,from_address,to_address";

fn effect_from_row(row: &Row) -> NativeResult<StoredEffect> {
    Ok(StoredEffect {
        asset_id: row.get(0),
        order: Order {
            height: row.get::<_, String>(1).parse().map_err(|_| unavailable())?,
            transaction_index: row.get(2),
            effect_index: row.get::<_, String>(3).parse().map_err(|_| unavailable())?,
            block_hash: row.get(4),
            transaction_hash: row.get(5),
        },
        log_index: row.get::<_, String>(6).parse().map_err(|_| unavailable())?,
        source: row.get(7),
        kind: row.get(8),
        amount: row.get(9),
        from: row.get(10),
        to: row.get(11),
    })
}

fn replay_suffix(
    tx: &mut impl GenericClient,
    namespace: &str,
    chain: &str,
    asset_id: &str,
    boundary: &Order,
) -> NativeResult<()> {
    // Index seeks to a single asset's affected suffix. No prefix/history scan.
    for reverse in [true, false] {
        loop {
            let state = if reverse {
                "applied"
            } else {
                "NOT applied AND canonical"
            };
            let direction = if reverse { "DESC" } else { "ASC" };
            let rows = tx
                .query(
                    &format!(
                        "SELECT {EFFECT_COLUMNS} FROM explorer.nuls_service_api_asset_effects e
                WHERE deployment_namespace=$1 AND chain_key=$2 AND asset_id=$3 AND {state}
                AND (height,transaction_index,effect_index,block_hash,transaction_hash)>=
                ($4::text::numeric,$5,$6::text::numeric,$7,$8)
                ORDER BY e.height {direction},e.transaction_index {direction},e.effect_index {direction},
                e.block_hash {direction},e.transaction_hash {direction} LIMIT $9 FOR UPDATE"
                    ),
                    &[
                        &namespace,
                        &chain,
                        &asset_id,
                        &boundary.height.to_string(),
                        &boundary.transaction_index,
                        &boundary.effect_index.to_string(),
                        &boundary.block_hash,
                        &boundary.transaction_hash,
                        &BATCH,
                    ],
                )
                .map_err(db_error)?;
            if rows.is_empty() {
                break;
            }
            for row in rows {
                let effect = effect_from_row(&row)?;
                if reverse {
                    undo_effect(tx, namespace, chain, &effect)?;
                } else {
                    apply_effect(tx, namespace, chain, &effect)?;
                }
            }
        }
    }
    Ok(())
}

fn apply_effect(
    tx: &mut impl GenericClient,
    namespace: &str,
    chain: &str,
    e: &StoredEffect,
) -> NativeResult<()> {
    apply_effect_inner(tx, namespace, chain, e, true)
}

fn apply_effect_inner(
    tx: &mut impl GenericClient,
    namespace: &str,
    chain: &str,
    e: &StoredEffect,
    journal: bool,
) -> NativeResult<()> {
    let row = tx
        .query_one(
            "SELECT effect_count::text,transfer_count::text,holder_count::text,supply::text,
        coverage_partial,nft_owner,nft_mint_hash,kind FROM explorer.nuls_service_api_assets
        WHERE deployment_namespace=$1 AND chain_key=$2 AND asset_id=$3 FOR UPDATE",
            &[&namespace, &chain, &e.asset_id],
        )
        .map_err(db_error)?;
    let native = row.get::<_, String>(7) == "native";
    let mut undo = Undo {
        effect_count: row.get(0),
        transfer_count: row.get(1),
        holder_count: row.get(2),
        supply: row.get(3),
        coverage_partial: row.get(4),
        nft_owner: row.get(5),
        nft_mint_hash: row.get(6),
        balances: Vec::new(),
    };
    let mut addresses = BTreeSet::new();
    addresses.extend(e.from.iter().cloned());
    addresses.extend(e.to.iter().cloned());
    let mut holder_delta = 0_i64;
    let mut partial = native || undo.coverage_partial;
    // Even a first observed mint cannot prove complete history when indexing
    // starts above genesis. Only an explicit trusted baseline could clear
    // this flag; metadata totalSupply is not such a baseline.
    let mut deficit = false;
    for address in addresses {
        let old=tx.query_opt("SELECT amount::text,incomplete FROM explorer.nuls_service_api_asset_balances
            WHERE deployment_namespace=$1 AND chain_key=$2 AND asset_id=$3 AND address=$4 FOR UPDATE",
            &[&namespace,&chain,&e.asset_id,&address]).map_err(db_error)?;
        let old_amount = old.as_ref().map(|r| r.get::<_, String>(0));
        let old_incomplete = old.as_ref().is_some_and(|r| r.get::<_, bool>(1));
        undo.balances.push(BalanceUndo {
            address: address.clone(),
            amount: old_amount.clone(),
            incomplete: old_incomplete,
        });
        let debit = e.from.as_deref() == Some(address.as_str());
        let credit = e.to.as_deref() == Some(address.as_str());
        let sign = i32::from(credit) - i32::from(debit);
        let opening = old_amount.as_deref().unwrap_or("0");
        let incomplete = old_incomplete
            || native
            || (old_amount.is_none() && debit && e.amount != "0")
            || partial;
        let updated = tx
            .query_one(
                "INSERT INTO explorer.nuls_service_api_asset_balances
            (deployment_namespace,chain_key,asset_id,address,amount,incomplete)
            VALUES($1,$2,$3,$4,$5::text::numeric+$6::text::numeric*$7::integer,
                $8 OR $5::text::numeric+$6::text::numeric*$7::integer<0)
            ON CONFLICT(deployment_namespace,chain_key,asset_id,address) DO UPDATE SET
            amount=EXCLUDED.amount,incomplete=EXCLUDED.incomplete OR EXCLUDED.amount<0
            RETURNING amount::text,amount>0,amount<0,incomplete,
                $9::boolean AND $5::text::numeric<$6::text::numeric",
                &[
                    &namespace,
                    &chain,
                    &e.asset_id,
                    &address,
                    &opening,
                    &e.amount,
                    &sign,
                    &incomplete,
                    &debit,
                ],
            )
            .map_err(db_error)?;
        let old_positive = old_amount.as_deref().is_some_and(positive);
        let new_positive: bool = updated.get(1);
        holder_delta += i64::from(new_positive) - i64::from(old_positive);
        deficit |= updated.get::<_, bool>(2) || updated.get::<_, bool>(4);
        partial |= updated.get::<_, bool>(3) || deficit;
    }
    let supply_sign = match e.kind.as_str() {
        "mint" | "native_credit" => 1_i32,
        "burn" | "native_debit" => -1_i32,
        _ => 0,
    };
    // Native net legs are an observed supply DELTA, not an issuance claim.
    // Their partial coverage keeps total supply unknown at the read boundary.
    let owner = if row.get::<_, String>(7) == "nft" {
        e.to.clone()
    } else {
        undo.nft_owner.clone()
    };
    let mint = if row.get::<_, String>(7) == "nft" && e.kind == "mint" {
        Some(e.order.transaction_hash.clone())
    } else {
        undo.nft_mint_hash.clone()
    };
    tx.execute("UPDATE explorer.nuls_service_api_assets SET effect_count=effect_count+1,transfer_count=transfer_count+1,
        holder_count=holder_count+$4::bigint,supply=supply+$5::text::numeric*$6::integer,
        coverage_partial=$7 OR supply+$5::text::numeric*$6::integer<0,nft_owner=$8,nft_mint_hash=$9
        WHERE deployment_namespace=$1 AND chain_key=$2 AND asset_id=$3",
        &[&namespace,&chain,&e.asset_id,&holder_delta,&e.amount,&supply_sign,&partial,&owner,&mint]).map_err(db_error)?;
    let reason = if deficit {
        Some("unobserved_opening_balance_or_debit_deficit")
    } else if partial {
        Some("incomplete_observed_history")
    } else {
        None
    };
    if journal {
        tx.execute("INSERT INTO explorer.nuls_service_api_asset_reconciliations
        (deployment_namespace,chain_key,block_hash,transaction_hash,effect_index,asset_id,undo_payload,reason)
        VALUES($1,$2,$3,$4,$5::text::numeric,$6,$7,$8)
        ON CONFLICT(deployment_namespace,chain_key,block_hash,transaction_hash,effect_index,asset_id)
        DO UPDATE SET undo_payload=EXCLUDED.undo_payload,reason=EXCLUDED.reason",
        &[&namespace,&chain,&e.order.block_hash,&e.order.transaction_hash,&e.order.effect_index.to_string(),
          &e.asset_id,&encode(&undo)?,&reason]).map_err(db_error)?;
    }
    set_applied(tx, namespace, chain, e, true)
}

fn positive(value: &str) -> bool {
    !value.starts_with('-') && value != "0"
}

fn set_applied(
    tx: &mut impl GenericClient,
    namespace: &str,
    chain: &str,
    e: &StoredEffect,
    applied: bool,
) -> NativeResult<()> {
    tx.execute(
        "UPDATE explorer.nuls_service_api_asset_effects SET applied=$7
        WHERE deployment_namespace=$1 AND chain_key=$2 AND block_hash=$3 AND transaction_hash=$4
        AND effect_index=$5::text::numeric AND asset_id=$6",
        &[
            &namespace,
            &chain,
            &e.order.block_hash,
            &e.order.transaction_hash,
            &e.order.effect_index.to_string(),
            &e.asset_id,
            &applied,
        ],
    )
    .map_err(db_error)?;
    Ok(())
}

fn undo_effect(
    tx: &mut impl GenericClient,
    namespace: &str,
    chain: &str,
    e: &StoredEffect,
) -> NativeResult<()> {
    let row = tx
        .query_opt(
            "SELECT undo_payload FROM explorer.nuls_service_api_asset_reconciliations
        WHERE deployment_namespace=$1 AND chain_key=$2 AND block_hash=$3 AND transaction_hash=$4
        AND effect_index=$5::text::numeric AND asset_id=$6",
            &[
                &namespace,
                &chain,
                &e.order.block_hash,
                &e.order.transaction_hash,
                &e.order.effect_index.to_string(),
                &e.asset_id,
            ],
        )
        .map_err(db_error)?
        .ok_or_else(|| conflict("applied asset effect is missing undo journal"))?;
    let undo: Undo = decode(&row.get::<_, String>(0))?;
    if undo.balances.len() > 2 {
        return Err(unavailable());
    }
    for balance in undo.balances {
        if let Some(amount) = balance.amount {
            tx.execute("UPDATE explorer.nuls_service_api_asset_balances SET amount=$5::text::numeric,incomplete=$6
                WHERE deployment_namespace=$1 AND chain_key=$2 AND asset_id=$3 AND address=$4",
                &[&namespace,&chain,&e.asset_id,&balance.address,&amount,&balance.incomplete]).map_err(db_error)?;
        } else {
            tx.execute(
                "DELETE FROM explorer.nuls_service_api_asset_balances
                WHERE deployment_namespace=$1 AND chain_key=$2 AND asset_id=$3 AND address=$4",
                &[&namespace, &chain, &e.asset_id, &balance.address],
            )
            .map_err(db_error)?;
        }
    }
    tx.execute(
        "UPDATE explorer.nuls_service_api_assets SET effect_count=$4::text::numeric,
        transfer_count=$5::text::numeric,holder_count=$6::text::numeric,supply=$7::text::numeric,
        coverage_partial=$8,nft_owner=$9,nft_mint_hash=$10
        WHERE deployment_namespace=$1 AND chain_key=$2 AND asset_id=$3",
        &[
            &namespace,
            &chain,
            &e.asset_id,
            &undo.effect_count,
            &undo.transfer_count,
            &undo.holder_count,
            &undo.supply,
            &undo.coverage_partial,
            &undo.nft_owner,
            &undo.nft_mint_hash,
        ],
    )
    .map_err(db_error)?;
    set_applied(tx, namespace, chain, e, false)
}

/// Caller supplies the displaced canonical suffix BEFORE changing inclusion
/// membership. Reverse globally by (height, transaction position, effect
/// ordinal); never replay an unaffected prefix or hydrate historical maps.
pub(crate) fn rollback_block_assets(
    tx: &mut postgres::Transaction<'_>,
    namespace: &str,
    chain: &str,
    block_hashes: &[String],
) -> NativeResult<()> {
    scope(namespace, chain)?;
    if block_hashes.len() > 10_000 {
        return Err(invalid("asset rollback exceeds block bound"));
    }
    let hashes = block_hashes
        .iter()
        .map(|s| hex(s))
        .collect::<NativeResult<Vec<_>>>()?;
    if hashes.is_empty() {
        return Ok(());
    }
    // Only suffix rollback is safe with before-images. Reject accidental
    // removal of an old block underneath later effects of the same asset.
    let unsafe_suffix: bool=tx.query_one("SELECT EXISTS(
        SELECT 1 FROM explorer.nuls_service_api_asset_effects e
        WHERE e.deployment_namespace=$1 AND e.chain_key=$2 AND e.applied AND e.block_hash=ANY($3)
        AND EXISTS(SELECT 1 FROM explorer.nuls_service_api_asset_effects later
          WHERE later.deployment_namespace=e.deployment_namespace AND later.chain_key=e.chain_key
          AND later.asset_id=e.asset_id AND later.applied AND NOT(later.block_hash=ANY($3))
          AND (later.height,later.transaction_index,later.effect_index,later.block_hash,later.transaction_hash)>
          (e.height,e.transaction_index,e.effect_index,e.block_hash,e.transaction_hash)))",
        &[&namespace,&chain,&hashes]).map_err(db_error)?.get(0);
    if unsafe_suffix {
        return Err(conflict("asset rollback must remove a canonical suffix"));
    }
    loop {
        let rows=tx.query(&format!("SELECT {EFFECT_COLUMNS} FROM explorer.nuls_service_api_asset_effects e
            WHERE deployment_namespace=$1 AND chain_key=$2 AND block_hash=ANY($3) AND applied
            ORDER BY e.height DESC,e.transaction_index DESC,e.effect_index DESC,e.asset_id DESC,e.block_hash DESC,e.transaction_hash DESC
            LIMIT $4 FOR UPDATE"),&[&namespace,&chain,&hashes,&BATCH]).map_err(db_error)?;
        if rows.is_empty() {
            break;
        }
        for row in rows {
            undo_effect(tx, namespace, chain, &effect_from_row(&row)?)?;
        }
    }
    tx.execute(
        "UPDATE explorer.nuls_service_api_asset_effects SET canonical=false
        WHERE deployment_namespace=$1 AND chain_key=$2 AND block_hash=ANY($3)",
        &[&namespace, &chain, &hashes],
    )
    .map_err(db_error)?;
    Ok(())
}

/// Coverage is separate from AssetRecord so an observed positive participant
/// count cannot be mistaken for a complete holder census by the facade.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AssetCoverage {
    pub partial: bool,
    pub observed_effect_count: String,
    pub observed_supply_delta: String,
}

pub fn asset_coverage(
    tx: &mut impl GenericClient,
    namespace: &str,
    chain: &str,
    asset_id: &str,
) -> NativeResult<AssetCoverage> {
    scope(namespace, chain)?;
    let row=tx.query_opt("SELECT coverage_partial,effect_count::text,supply::text
        FROM explorer.nuls_service_api_assets WHERE deployment_namespace=$1 AND chain_key=$2 AND asset_id=$3",
        &[&namespace,&chain,&asset_id]).map_err(db_error)?
        .ok_or_else(||NativeServiceError::not_found("asset is not indexed"))?;
    Ok(AssetCoverage {
        partial: row.get(0),
        observed_effect_count: row.get(1),
        observed_supply_delta: row.get(2),
    })
}

const ASSET_COLUMNS: &str = "asset_id,metadata_payload,holder_count::text,transfer_count::text,supply::text,coverage_partial,effect_count::text";
const VISIBLE: &str =
    "(effect_count>0 OR kind='native' OR metadata_payload::jsonb->>'metadata_attempted'='true' OR metadata_payload::jsonb->>'catalog_metadata_available'='true')";

fn asset_from_row(row: &Row) -> NativeResult<AssetRecord> {
    let mut asset: AssetRecord = decode(&row.get::<_, String>(1))?;
    if asset.id != row.get::<_, String>(0) {
        return Err(unavailable());
    }
    asset.holder_balances.clear();
    asset.snapshot_holder_balances.clear();
    asset.snapshot_supply = None;
    asset.holder_count = row.get::<_, String>(2).parse().map_err(|_| unavailable())?;
    asset.transfer_count = row.get::<_, String>(3).parse().map_err(|_| unavailable())?;
    // Event supply is independent of the separately labelled latest runtime
    // metadata observation. The facade must expose coverage alongside it.
    asset.supply = if asset.kind == "native" || row.get::<_, String>(6) == "0" {
        None
    } else {
        Some(row.get(4))
    };
    Ok(asset)
}

pub(crate) fn get_asset(
    tx: &mut impl GenericClient,
    namespace: &str,
    chain: &str,
    asset_id: &str,
) -> NativeResult<AssetRecord> {
    scope(namespace, chain)?;
    let row = tx
        .query_opt(
            &format!(
                "SELECT {ASSET_COLUMNS} FROM explorer.nuls_service_api_assets
        WHERE deployment_namespace=$1 AND chain_key=$2 AND asset_id=$3 AND {VISIBLE}"
            ),
            &[&namespace, &chain, &asset_id],
        )
        .map_err(db_error)?
        .ok_or_else(|| NativeServiceError::not_found("asset is not indexed"))?;
    asset_from_row(&row)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct Cursor {
    v: u8,
    g: i64,
    s: String,
    b: Vec<String>,
}

fn cursor_scope(namespace: &str, chain: &str, collection: &str) -> NativeResult<String> {
    // Length-delimited serialization prevents filter/namespace ambiguity.
    Ok(format!(
        "{:x}",
        Sha256::digest(encode(&(namespace, chain, collection))?.as_bytes())
    )[..16]
        .into())
}

fn generation(tx: &mut impl GenericClient, namespace: &str, chain: &str) -> NativeResult<i64> {
    // Main advances publication_generation on block/receipt hydration and
    // reorg. Standalone writers must do the same before committing deltas.
    Ok(tx
        .query_opt(
            "SELECT publication_generation FROM explorer.nuls_service_api_chain_sync_state
        WHERE deployment_namespace=$1 AND chain_key=$2",
            &[&namespace, &chain],
        )
        .map_err(db_error)?
        .map(|r| r.get(0))
        .unwrap_or(0))
}

fn read_cursor(
    request: &PageRequest,
    generation: i64,
    scope: &str,
    keys: usize,
) -> NativeResult<Option<Vec<String>>> {
    request.validate()?;
    let Some(value) = request.cursor.as_deref() else {
        return Ok(None);
    };
    let cursor: Cursor = decode_cursor(value)?;
    if cursor.v != 1 || cursor.s != scope || cursor.b.len() != keys {
        return Err(invalid("asset cursor belongs to another collection"));
    }
    if cursor.g != generation {
        return Err(conflict("asset cursor is stale; restart pagination"));
    }
    Ok(Some(cursor.b))
}

fn page<T>(
    mut items: Vec<T>,
    request: &PageRequest,
    generation: i64,
    scope: String,
    boundary: impl FnOnce(&T) -> Vec<String>,
) -> NativeResult<ServicePage<T>> {
    let more = items.len() > request.limit as usize;
    items.truncate(request.limit as usize);
    let next_cursor = if more {
        let item = items.last().ok_or_else(unavailable)?;
        let cursor = encode_cursor(&Cursor {
            v: 1,
            g: generation,
            s: scope,
            b: boundary(item),
        })?;
        if cursor.len() > nuls_api_bridge::MAX_CURSOR_BYTES {
            return Err(invalid("asset key exceeds cursor budget"));
        }
        Some(cursor)
    } else {
        None
    };
    Ok(ServicePage { items, next_cursor })
}

// Deployment IDs contain 136 bytes of address/hash data represented as 272
// hex characters. Pack those bytes losslessly; generic compression isn't
// enough to respect the bridge's 256-byte budget for random deployment IDs.
fn pack_uint(mut value: u128, bytes: &mut Vec<u8>) {
    loop {
        let byte = (value & 127) as u8;
        value >>= 7;
        bytes.push(byte | if value == 0 { 0 } else { 128 });
        if value == 0 {
            break;
        }
    }
}

fn unpack_uint(bytes: &mut &[u8]) -> NativeResult<u128> {
    let mut value = 0_u128;
    for shift in (0..=126).step_by(7) {
        let byte = *bytes
            .first()
            .ok_or_else(|| invalid("asset cursor is truncated"))?;
        *bytes = &bytes[1..];
        if shift == 126 && byte & 127 > 3 {
            return Err(invalid("asset cursor integer overflow"));
        }
        value |= u128::from(byte & 127) << shift;
        if byte & 128 == 0 {
            return Ok(value);
        }
    }
    Err(invalid("asset cursor integer overflow"))
}

fn pack_hex(value: &str, bytes: &mut Vec<u8>) -> NativeResult<()> {
    if !value.len().is_multiple_of(2) || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid("asset cursor hex is invalid"));
    }
    for i in (0..value.len()).step_by(2) {
        bytes.push(
            u8::from_str_radix(&value[i..i + 2], 16)
                .map_err(|_| invalid("asset cursor hex is invalid"))?,
        );
    }
    Ok(())
}

fn take_bytes<'a>(bytes: &mut &'a [u8], count: usize) -> NativeResult<&'a [u8]> {
    if count > bytes.len() {
        return Err(invalid("asset cursor is truncated"));
    }
    let (taken, rest) = bytes.split_at(count);
    *bytes = rest;
    Ok(taken)
}

fn unpack_hex(bytes: &mut &[u8], count: usize) -> NativeResult<String> {
    Ok(take_bytes(bytes, count)?
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

fn pack_key(key: &str, bytes: &mut Vec<u8>) -> NativeResult<()> {
    let parts = key.split(':').collect::<Vec<_>>();
    if parts.len() == 5
        && parts[0] == "vm-token"
        && parts[3] == "deployment"
        && parts[2].len() == 144
        && parts[4].len() == 128
    {
        let vm = match parts[1] {
            "evm" => 0,
            "svm" => 1,
            "move" => 2,
            "wasm" => 3,
            _ => 4,
        };
        if vm < 4 && parts[2..].iter().all(|s| *s == s.to_ascii_lowercase()) {
            bytes.extend([2, vm]);
            pack_hex(parts[2], bytes)?;
            pack_hex(parts[4], bytes)?;
            return Ok(());
        }
    }
    if !key.is_empty()
        && key.bytes().all(|b| b.is_ascii_digit())
        && (key == "0" || !key.starts_with('0'))
    {
        if let Ok(value) = key.parse::<u128>() {
            bytes.push(1);
            pack_uint(value, bytes);
            return Ok(());
        }
    }
    if parts.len() == 3 && parts[0] == "nft" && decimal(parts[2], 78).is_ok() {
        let contract = parts[1].strip_prefix("0x").unwrap_or(parts[1]);
        if matches!(contract.len(), 40 | 144)
            && contract.bytes().all(|b| b.is_ascii_hexdigit())
            && contract == contract.to_ascii_lowercase()
        {
            bytes.extend([
                3,
                (contract.len() / 2) as u8,
                u8::from(parts[1].starts_with("0x")),
            ]);
            pack_hex(contract, bytes)?;
            bytes.push(parts[2].len() as u8);
            for pair in parts[2].as_bytes().chunks(2) {
                bytes.push((pair[0] - b'0') * 16 + pair.get(1).map_or(15, |b| b - b'0'));
            }
            return Ok(());
        }
    }
    if key.len() > 512 {
        return Err(invalid("asset cursor key exceeds budget"));
    }
    bytes.push(0);
    pack_uint(key.len() as u128, bytes);
    bytes.extend(key.as_bytes());
    Ok(())
}

fn unpack_key(bytes: &mut &[u8]) -> NativeResult<String> {
    let tag = take_bytes(bytes, 1)?[0];
    match tag {
        0 => {
            let n = usize::try_from(unpack_uint(bytes)?)
                .map_err(|_| invalid("asset cursor key exceeds budget"))?;
            if n > 512 {
                return Err(invalid("asset cursor key exceeds budget"));
            }
            String::from_utf8(take_bytes(bytes, n)?.to_vec())
                .map_err(|_| invalid("asset cursor text is invalid"))
        }
        1 => Ok(unpack_uint(bytes)?.to_string()),
        2 => {
            let vm = match take_bytes(bytes, 1)?[0] {
                0 => "evm",
                1 => "svm",
                2 => "move",
                3 => "wasm",
                _ => return Err(invalid("asset cursor VM is invalid")),
            };
            Ok(format!(
                "vm-token:{vm}:{}:deployment:{}",
                unpack_hex(bytes, 72)?,
                unpack_hex(bytes, 64)?
            ))
        }
        3 => {
            let n = take_bytes(bytes, 1)?[0] as usize;
            if !matches!(n, 20 | 72) {
                return Err(invalid("asset cursor NFT address is invalid"));
            }
            let prefix = match take_bytes(bytes, 1)?[0] {
                0 => "",
                1 => "0x",
                _ => return Err(invalid("asset cursor NFT prefix is invalid")),
            };
            let contract = unpack_hex(bytes, n)?;
            let len = take_bytes(bytes, 1)?[0] as usize;
            if !(1..=78).contains(&len) {
                return Err(invalid("asset cursor NFT token is invalid"));
            }
            let packed = take_bytes(bytes, len.div_ceil(2))?;
            let mut token = String::new();
            for i in 0..len {
                let digit = if i % 2 == 0 {
                    packed[i / 2] >> 4
                } else {
                    packed[i / 2] & 15
                };
                if digit > 9 {
                    return Err(invalid("asset cursor NFT token is invalid"));
                }
                token.push((b'0' + digit) as char);
            }
            Ok(format!("nft:{prefix}{contract}:{token}"))
        }
        _ => Err(invalid("asset cursor key tag is invalid")),
    }
}

fn encode_cursor(cursor: &Cursor) -> NativeResult<String> {
    if cursor.g < 0 || cursor.s.len() != 16 || cursor.b.len() > 4 {
        return Err(invalid("asset cursor fields are invalid"));
    }
    let mut bytes = vec![cursor.v];
    pack_uint(cursor.g as u128, &mut bytes);
    pack_hex(&cursor.s, &mut bytes)?;
    bytes.push(cursor.b.len() as u8);
    for key in &cursor.b {
        pack_key(key, &mut bytes)?;
    }
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut output = String::from("p");
    let mut bits = 0_u32;
    let mut count = 0_u32;
    for byte in bytes {
        bits = (bits << 8) | u32::from(byte);
        count += 8;
        while count >= 6 {
            count -= 6;
            output.push(ALPHABET[((bits >> count) & 63) as usize] as char);
        }
    }
    if count > 0 {
        output.push(ALPHABET[((bits << (6 - count)) & 63) as usize] as char);
    }
    Ok(output)
}

fn decode_cursor(value: &str) -> NativeResult<Cursor> {
    let raw = value
        .strip_prefix('p')
        .ok_or_else(|| invalid("asset cursor is invalid"))?;
    let mut bytes = Vec::new();
    let mut bits = 0_u32;
    let mut count = 0_u32;
    for byte in raw.bytes() {
        let n = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return Err(invalid("asset cursor is invalid")),
        };
        bits = (bits << 6) | u32::from(n);
        count += 6;
        if count >= 8 {
            count -= 8;
            bytes.push(((bits >> count) & 255) as u8);
        }
    }
    if count >= 6 || (count > 0 && bits & ((1 << count) - 1) != 0) {
        return Err(invalid("asset cursor is invalid"));
    }
    if bytes.len() > 192 {
        return Err(invalid("asset cursor exceeds decoded budget"));
    }
    let mut data = bytes.as_slice();
    let v = take_bytes(&mut data, 1)?[0];
    let g = i64::try_from(unpack_uint(&mut data)?)
        .map_err(|_| invalid("asset cursor generation is invalid"))?;
    let s = unpack_hex(&mut data, 8)?;
    let count = take_bytes(&mut data, 1)?[0];
    if count > 4 {
        return Err(invalid("asset cursor key count is invalid"));
    }
    let mut b = Vec::new();
    for _ in 0..count {
        b.push(unpack_key(&mut data)?);
    }
    if !data.is_empty() {
        return Err(invalid("asset cursor has trailing data"));
    }
    Ok(Cursor { v, g, s, b })
}

pub(crate) fn list_assets(
    tx: &mut impl GenericClient,
    namespace: &str,
    chain: &str,
    request: &PageRequest,
) -> NativeResult<ServicePage<AssetRecord>> {
    list_assets_by_kind(tx, namespace, chain, "native", request)
}

pub(crate) fn list_erc20s(
    tx: &mut impl GenericClient,
    namespace: &str,
    chain: &str,
    request: &PageRequest,
) -> NativeResult<ServicePage<AssetRecord>> {
    list_assets_by_kind(tx, namespace, chain, "erc20", request)
}

/// Custom fungible fixtures use the existing catalog's `erc20` kind for API
/// compatibility, but retain their truthful VM-specific standard labels.
pub(crate) fn list_assets_by_kind(
    tx: &mut impl GenericClient,
    namespace: &str,
    chain: &str,
    kind: &str,
    request: &PageRequest,
) -> NativeResult<ServicePage<AssetRecord>> {
    scope(namespace, chain)?;
    request.validate()?;
    if !matches!(kind, "native" | "erc20" | "nft") {
        return Err(invalid("asset kind is invalid"));
    }
    let generation = generation(tx, namespace, chain)?;
    let scope = cursor_scope(namespace, chain, &format!("assets:{kind}"))?;
    let cursor = read_cursor(request, generation, &scope, 1)?.map(|k| k[0].clone());
    let rows = tx
        .query(
            &format!(
                "SELECT {ASSET_COLUMNS} FROM explorer.nuls_service_api_assets
        WHERE deployment_namespace=$1 AND chain_key=$2 AND kind=$3 AND {VISIBLE}
        AND ($4::text IS NULL OR asset_id>$4) ORDER BY asset_id LIMIT $5"
            ),
            &[
                &namespace,
                &chain,
                &kind,
                &cursor,
                &i64::from(request.limit + 1),
            ],
        )
        .map_err(db_error)?;
    let items = rows
        .iter()
        .map(asset_from_row)
        .collect::<NativeResult<Vec<_>>>()?;
    page(items, request, generation, scope, |a| vec![a.id.clone()])
}

pub(crate) fn list_asset_holders(
    tx: &mut impl GenericClient,
    namespace: &str,
    chain: &str,
    asset_id: &str,
    request: &PageRequest,
) -> NativeResult<ServicePage<AssetHolderRecord>> {
    scope(namespace, chain)?;
    request.validate()?;
    let asset = get_asset(tx, namespace, chain, asset_id)?;
    let generation = generation(tx, namespace, chain)?;
    let scope = cursor_scope(namespace, chain, &format!("holders:{asset_id}"))?;
    let cursor = read_cursor(request, generation, &scope, 1)?.map(|k| k[0].clone());
    let rows = tx
        .query(
            "SELECT address,amount::text FROM explorer.nuls_service_api_asset_balances
        WHERE deployment_namespace=$1 AND chain_key=$2 AND asset_id=$3 AND amount>0
        AND ($4::text IS NULL OR address>$4) ORDER BY address LIMIT $5",
            &[
                &namespace,
                &chain,
                &asset_id,
                &cursor,
                &i64::from(request.limit + 1),
            ],
        )
        .map_err(db_error)?;
    let items = rows
        .iter()
        .map(|row| AssetHolderRecord {
            asset_id: asset_id.into(),
            standard: asset.standard.clone(),
            decimals: asset.decimals,
            address: row.get(0),
            amount: row.get(1),
        })
        .collect();
    page(items, request, generation, scope, |h| {
        vec![h.address.clone()]
    })
}

pub(crate) fn list_account_asset_holdings(
    tx: &mut impl GenericClient,
    namespace: &str,
    chain: &str,
    address: &str,
    request: &PageRequest,
) -> NativeResult<ServicePage<AccountAssetHolding>> {
    scope(namespace, chain)?;
    request.validate()?;
    if address.is_empty() || address.len() > 512 {
        return Err(invalid("asset account address is invalid"));
    }
    let generation = generation(tx, namespace, chain)?;
    let scope = cursor_scope(namespace, chain, &format!("holdings:{address}"))?;
    let cursor = read_cursor(request, generation, &scope, 1)?.map(|k| k[0].clone());
    // Signed deficits are visible in account holdings. A negative row is NOT
    // included in positive-holder counts, and is never silently clamped to 0.
    let rows=tx.query("SELECT a.metadata_payload,b.amount::text FROM explorer.nuls_service_api_asset_balances b
        JOIN explorer.nuls_service_api_assets a USING(deployment_namespace,chain_key,asset_id)
        WHERE b.deployment_namespace=$1 AND b.chain_key=$2 AND b.address=$3 AND b.amount<>0 AND a.kind<>'nft'
        AND ($4::text IS NULL OR b.asset_id>$4) ORDER BY b.asset_id LIMIT $5",
        &[&namespace,&chain,&address,&cursor,&i64::from(request.limit+1)]).map_err(db_error)?;
    let items = rows
        .iter()
        .map(|row| {
            let a: AssetRecord = decode(&row.get::<_, String>(0))?;
            Ok(AccountAssetHolding {
                asset_id: a.id,
                standard: a.standard,
                contract: a.contract,
                name: a.name,
                symbol: a.symbol,
                decimals: a.decimals,
                amount: row.get(1),
            })
        })
        .collect::<NativeResult<Vec<_>>>()?;
    page(items, request, generation, scope, |h| {
        vec![h.asset_id.clone()]
    })
}

pub(crate) fn list_asset_transfers(
    tx: &mut impl GenericClient,
    namespace: &str,
    chain: &str,
    asset_id: &str,
    request: &PageRequest,
) -> NativeResult<ServicePage<IndexedAssetTransfer>> {
    list_transfers(tx, namespace, chain, Some(asset_id), None, request)
}

pub(crate) fn list_nft_transfers(
    tx: &mut impl GenericClient,
    namespace: &str,
    chain: &str,
    asset_id: &str,
    request: &PageRequest,
) -> NativeResult<ServicePage<IndexedAssetTransfer>> {
    list_asset_transfers(tx, namespace, chain, asset_id, request)
}

pub(crate) fn list_account_asset_transfers(
    tx: &mut impl GenericClient,
    namespace: &str,
    chain: &str,
    address: &str,
    request: &PageRequest,
) -> NativeResult<ServicePage<IndexedAssetTransfer>> {
    list_transfers(tx, namespace, chain, None, Some(address), request)
}

fn list_transfers(
    tx: &mut impl GenericClient,
    namespace: &str,
    chain: &str,
    asset_id: Option<&str>,
    address: Option<&str>,
    request: &PageRequest,
) -> NativeResult<ServicePage<IndexedAssetTransfer>> {
    scope(namespace, chain)?;
    request.validate()?;
    let generation = generation(tx, namespace, chain)?;
    let scope = cursor_scope(
        namespace,
        chain,
        &encode(&("transfers", asset_id, address))?,
    )?;
    let cursor = read_cursor(request, generation, &scope, 4)?;
    let (height, position, ordinal, key) = if let Some(k) = cursor {
        let h = decimal(&k[0], 20)?;
        let p = k[1]
            .parse::<i32>()
            .map_err(|_| invalid("asset transfer cursor position is invalid"))?;
        if p < 0 {
            return Err(invalid("asset transfer cursor position is invalid"));
        }
        (Some(h), p, decimal(&k[2], 20)?, k[3].clone())
    } else {
        (None, 0, "0".into(), String::new())
    };
    // UNION, not OR, permits an index seek on each address direction. Each
    // branch is bounded and a self-transfer is deduplicated by SQL UNION.
    let filter = if asset_id.is_some() {
        "SELECT * FROM explorer.nuls_service_api_asset_effects WHERE deployment_namespace=$1 AND chain_key=$2
         AND asset_id=$3 AND canonical AND applied AND ($5::text IS NULL OR
         (height,transaction_index,effect_index,asset_id)<($5::text::numeric,$6,$7::text::numeric,$8))
         ORDER BY height DESC,transaction_index DESC,effect_index DESC,asset_id DESC LIMIT $9"
    } else {
        "(SELECT * FROM explorer.nuls_service_api_asset_effects WHERE deployment_namespace=$1 AND chain_key=$2
         AND from_address=$4 AND canonical AND applied AND ($5::text IS NULL OR
         (height,transaction_index,effect_index,asset_id)<($5::text::numeric,$6,$7::text::numeric,$8))
         ORDER BY height DESC,transaction_index DESC,effect_index DESC,asset_id DESC LIMIT $9)
         UNION
         (SELECT * FROM explorer.nuls_service_api_asset_effects WHERE deployment_namespace=$1 AND chain_key=$2
         AND to_address=$4 AND canonical AND applied AND ($5::text IS NULL OR
         (height,transaction_index,effect_index,asset_id)<($5::text::numeric,$6,$7::text::numeric,$8))
         ORDER BY height DESC,transaction_index DESC,effect_index DESC,asset_id DESC LIMIT $9)"
    };
    // Cast otherwise-unused parameters: postgres must know every parameter's
    // type even when the chosen indexed branch does not refer to it.
    let sql=format!("WITH candidates AS ({filter})
        SELECT e.asset_id,a.standard,a.contract,a.token_id,e.from_address,e.to_address,e.amount::text,
        e.transaction_hash,e.block_hash,e.height::text,e.log_index::text,e.transaction_index,e.effect_index::text
        FROM candidates e JOIN explorer.nuls_service_api_assets a USING(deployment_namespace,chain_key,asset_id)
        JOIN explorer.nuls_service_api_transaction_inclusions i USING(deployment_namespace,chain_key,block_hash,transaction_hash)
        JOIN explorer.nuls_service_api_blocks b ON b.deployment_namespace=e.deployment_namespace
        AND b.chain_key=e.chain_key AND b.hash=e.block_hash
        WHERE i.canonical AND b.canonical AND ($3::text IS NULL OR true) AND ($4::text IS NULL OR true)
        ORDER BY e.height DESC,e.transaction_index DESC,e.effect_index DESC,e.asset_id DESC LIMIT $9");
    let rows = tx
        .query(
            &sql,
            &[
                &namespace,
                &chain,
                &asset_id,
                &address,
                &height,
                &position,
                &ordinal,
                &key,
                &i64::from(request.limit + 1),
            ],
        )
        .map_err(db_error)?;
    let mut boundaries = BTreeMap::new();
    let items = rows
        .iter()
        .map(|row| {
            let a: String = row.get(0);
            let h: String = row.get(9);
            let tx_hash: String = row.get(7);
            let block_hash: String = row.get(8);
            let log: String = row.get(10);
            boundaries.insert(
                (a.clone(), block_hash.clone(), tx_hash.clone(), log.clone()),
                vec![
                    h.clone(),
                    row.get::<_, i32>(11).to_string(),
                    row.get(12),
                    a.clone(),
                ],
            );
            Ok(IndexedAssetTransfer {
                asset_id: a,
                standard: row.get(1),
                contract: row.get(2),
                token_id: row.get(3),
                from: row
                    .get::<_, Option<String>>(4)
                    .unwrap_or_else(|| ZERO.into()),
                to: row
                    .get::<_, Option<String>>(5)
                    .unwrap_or_else(|| ZERO.into()),
                amount: row.get(6),
                transaction_hash: tx_hash,
                block_hash,
                block_height: h.parse().map_err(|_| unavailable())?,
                log_index: log.parse().map_err(|_| unavailable())?,
                canonical: true,
            })
        })
        .collect::<NativeResult<Vec<_>>>()?;
    page(items, request, generation, scope, |t| {
        boundaries
            .remove(&(
                t.asset_id.clone(),
                t.block_hash.clone(),
                t.transaction_hash.clone(),
                t.log_index.to_string(),
            ))
            .unwrap_or_default()
    })
}

fn nft_from_row(row: &Row) -> NativeResult<NftRecord> {
    let a: AssetRecord = decode(&row.get::<_, String>(1))?;
    let token: String = row.get::<_, Option<String>>(3).ok_or_else(unavailable)?;
    Ok(NftRecord {
        id: row.get(0),
        contract: row.get::<_, Option<String>>(2).ok_or_else(unavailable)?,
        token_id: token,
        collection: a.name.clone(),
        name: a.name,
        standard: a.standard,
        owner: row
            .get::<_, Option<String>>(4)
            .unwrap_or_else(|| ZERO.into()),
        mint_hash: row.get::<_, Option<String>>(5).unwrap_or_default(),
        accent: "#8b5cf6".into(),
        transfer_count: row.get::<_, String>(6).parse().map_err(|_| unavailable())?,
    })
}

const NFT_COLUMNS: &str =
    "asset_id,metadata_payload,contract,token_id,nft_owner,nft_mint_hash,transfer_count::text";

pub(crate) fn get_nft(
    tx: &mut impl GenericClient,
    namespace: &str,
    chain: &str,
    asset_id: &str,
) -> NativeResult<NftRecord> {
    scope(namespace, chain)?;
    let row=tx.query_opt(&format!("SELECT {NFT_COLUMNS} FROM explorer.nuls_service_api_assets
        WHERE deployment_namespace=$1 AND chain_key=$2 AND asset_id=$3 AND kind='nft' AND effect_count>0"),
        &[&namespace,&chain,&asset_id]).map_err(db_error)?
        .ok_or_else(||NativeServiceError::not_found("NFT is not indexed"))?;
    nft_from_row(&row)
}

pub(crate) fn list_nfts(
    tx: &mut impl GenericClient,
    namespace: &str,
    chain: &str,
    request: &PageRequest,
) -> NativeResult<ServicePage<NftRecord>> {
    scope(namespace, chain)?;
    request.validate()?;
    let generation = generation(tx, namespace, chain)?;
    let scope = cursor_scope(namespace, chain, "nfts")?;
    let cursor = read_cursor(request, generation, &scope, 1)?.map(|k| k[0].clone());
    let rows = tx
        .query(
            &format!(
                "SELECT {NFT_COLUMNS} FROM explorer.nuls_service_api_assets
        WHERE deployment_namespace=$1 AND chain_key=$2 AND kind='nft' AND effect_count>0
        AND ($3::text IS NULL OR asset_id>$3) ORDER BY asset_id LIMIT $4"
            ),
            &[&namespace, &chain, &cursor, &i64::from(request.limit + 1)],
        )
        .map_err(db_error)?;
    let items = rows
        .iter()
        .map(nft_from_row)
        .collect::<NativeResult<Vec<_>>>()?;
    page(items, request, generation, scope, |n| vec![n.id.clone()])
}

/// Bounded candidate queue, not an unbounded Vec of all historical tokens.
pub(crate) fn erc20_metadata_candidates(
    tx: &mut impl GenericClient,
    namespace: &str,
    chain: &str,
) -> NativeResult<Vec<String>> {
    scope(namespace, chain)?;
    let rows=tx.query("SELECT asset_id FROM explorer.nuls_service_api_assets
        WHERE deployment_namespace=$1 AND chain_key=$2 AND kind='erc20' AND effect_count>0
        AND metadata_payload::jsonb->>'vm_type'='evm' AND metadata_payload::jsonb->>'metadata_attempted'='false'
        AND asset_id LIKE 'erc20:%'
        ORDER BY asset_id LIMIT 128",&[&namespace,&chain]).map_err(db_error)?;
    rows.into_iter()
        .map(|row| {
            let id: String = row.get(0);
            let alias = id
                .strip_prefix("erc20:")
                .ok_or_else(|| invalid("EVM asset identity is invalid"))?;
            let raw = alias
                .strip_prefix("0x")
                .ok_or_else(|| invalid("EVM asset identity is invalid"))?;
            if raw.len() != 40 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(invalid("EVM asset identity is invalid"));
            }
            let canonical = evm_contract_alias(alias)?;
            if alias != canonical {
                return Err(invalid("EVM asset identity is not canonical"));
            }
            Ok(canonical)
        })
        .collect()
}

/// Stored contract identity may be a full NULS address, whereas eth_call
/// requires its 20-byte EVM alias. Validate all 72 bytes before deriving that
/// ABI alias; never replace/retag the stored execution address.
fn evm_contract_alias(contract: &str) -> NativeResult<String> {
    let raw = contract
        .strip_prefix("0x")
        .or_else(|| contract.strip_prefix("0X"))
        .unwrap_or(contract);
    let alias = if raw.len() == 40 && raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        format!("0x{}", raw.to_ascii_lowercase())
    } else {
        let address = if contract.starts_with(nuls_core::Address::MAINNET_PREFIX)
            || contract.starts_with(nuls_core::Address::TESTNET_PREFIX)
        {
            nuls_core::Address::from_string_address(contract)
                .map_err(|_| invalid("EVM contract address is invalid"))?
        } else {
            if raw.len() != 144 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(invalid("EVM contract address is invalid"));
            }
            let mut bytes = [0_u8; 72];
            for (index, pair) in raw.as_bytes().chunks_exact(2).enumerate() {
                let value = std::str::from_utf8(pair)
                    .map_err(|_| invalid("EVM contract address is invalid"))?;
                bytes[index] = u8::from_str_radix(value, 16)
                    .map_err(|_| invalid("EVM contract address is invalid"))?;
            }
            nuls_core::Address::try_from_slice(&bytes)
                .map_err(|_| invalid("EVM contract address is invalid"))?
        };
        if address.address_type() != nuls_core::AddressType::Contract {
            return Err(invalid("EVM contract address is invalid"));
        }
        format!(
            "0x{}",
            address.public_key_hash()[44..]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        )
    };
    Ok(alias)
}

fn evm_asset_id(contract: &str) -> NativeResult<String> {
    Ok(format!("erc20:{}", evm_contract_alias(contract)?))
}

pub(crate) fn mark_erc20_metadata_attempted(
    tx: &mut impl GenericClient,
    namespace: &str,
    chain: &str,
    contract: &str,
) -> NativeResult<()> {
    let mut asset = get_asset(tx, namespace, chain, &evm_asset_id(contract)?)?;
    asset.metadata_attempted = true;
    upsert_asset_metadata(tx, namespace, chain, &asset)
}

#[expect(
    clippy::too_many_arguments,
    reason = "preserve the shared canonical-index metadata update signature"
)]
pub(crate) fn update_erc20_metadata(
    tx: &mut impl GenericClient,
    namespace: &str,
    chain: &str,
    contract: &str,
    name: Option<String>,
    symbol: Option<String>,
    decimals: Option<u8>,
    supply: Option<String>,
) -> NativeResult<()> {
    let mut asset = get_asset(tx, namespace, chain, &evm_asset_id(contract)?)?;
    if let Some(name) = name.filter(|s| !s.trim().is_empty()) {
        asset.name = name;
    }
    if let Some(symbol) = symbol.filter(|s| !s.trim().is_empty()) {
        asset.symbol = symbol;
    }
    asset.decimals = decimals.or(asset.decimals);
    if let Some(supply) = supply {
        asset.metadata_supply = Some(decimal(&supply, 78)?);
    }
    asset.metadata_attempted = true;
    upsert_asset_metadata(tx, namespace, chain, &asset)
}

/// Compact import row: no AssetRecord clone and no holder maps per coin leg.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NativeEffectRow {
    pub asset_id: String,
    pub block_hash: String,
    pub transaction_hash: String,
    pub height: u64,
    pub transaction_index: i32,
    pub effect_index: String,
    pub log_index: u64,
    pub kind: String,
    pub amount: String,
    pub from: Option<String>,
    pub to: Option<String>,
}

/// Extraction only. Snapshot blocks may arrive in hash order: do not project
/// balances or call chronological suffix replay while staging an import.
pub(crate) fn extract_native_effect_rows(
    block: &BlockView,
    native_asset_id: &str,
) -> NativeResult<Vec<NativeEffectRow>> {
    if block.transaction_hashes.len() > 10_000
        || block
            .transactions
            .as_ref()
            .is_some_and(|t| t.len() > 10_000)
    {
        return Err(invalid("native import block exceeds extraction budget"));
    }
    let mut positions = BTreeMap::new();
    for (index, hash_value) in block.transaction_hashes.iter().enumerate() {
        if positions
            .insert(
                hex(hash_value)?,
                i32::try_from(index).map_err(|_| invalid("native position exceeds bound"))?,
            )
            .is_some()
        {
            return Err(conflict("duplicate native import transaction"));
        }
    }
    let block_hash = hex(&block.header.hash)?;
    let mut rows = Vec::new();
    for transaction in block.transactions.as_deref().unwrap_or_default() {
        let transaction_hash = hex(&transaction.hash)?;
        let position = *positions
            .get(&transaction_hash)
            .ok_or_else(|| invalid("native transaction is not in block"))?;
        let output_count = if transaction.outputs.is_empty() {
            transaction.coinbase.as_ref().map_or(0, |c| c.outputs.len())
        } else {
            transaction.outputs.len()
        };
        if transaction
            .inputs
            .len()
            .checked_add(output_count)
            .and_then(|n| n.checked_add(rows.len()))
            .is_none_or(|n| n > MAX_EFFECTS_PER_BLOCK)
        {
            return Err(invalid("native import block has too many effects"));
        }
        let mut ordinal = 0_u64;
        let mut append = |address: &str, amount: &str, debit: bool| -> NativeResult<()> {
            if address.is_empty() || address.len() > 512 {
                return Err(invalid("native coin address is invalid"));
            }
            rows.push(NativeEffectRow {
                asset_id: native_asset_id.into(),
                block_hash: block_hash.clone(),
                transaction_hash: transaction_hash.clone(),
                height: block.header.height,
                transaction_index: position,
                effect_index: (u128::from(ordinal) * 2).to_string(),
                log_index: ordinal,
                kind: if debit {
                    "native_debit"
                } else {
                    "native_credit"
                }
                .into(),
                amount: decimal(amount, 78)?,
                from: debit.then(|| address.into()),
                to: (!debit).then(|| address.into()),
            });
            ordinal += 1;
            Ok(())
        };
        for coin in &transaction.inputs {
            append(&coin.address, &coin.amount, true)?;
        }
        if transaction.outputs.is_empty() {
            if let Some(coinbase) = &transaction.coinbase {
                for coin in &coinbase.outputs {
                    append(&coin.address, &coin.amount, false)?;
                }
            }
        } else {
            for coin in &transaction.outputs {
                append(&coin.address, &coin.amount, false)?;
            }
        }
    }
    Ok(rows)
}

/// Called inside main's bounded (<=512 blocks) import transaction, AFTER core
/// rows are staged. Batches are at most 4096 native rows (~bounded megabytes).
/// No journal, balance/counter update, history query, or per-effect SQL roundtrip.
#[cfg(test)]
pub(crate) fn stage_asset_import(
    tx: &mut impl GenericClient,
    namespace: &str,
    chain: &str,
    blocks: &[BlockView],
) -> NativeResult<()> {
    scope(namespace, chain)?;
    if blocks.len() > 512 {
        return Err(invalid("native import exceeds 512-block batch"));
    }
    let native = native_asset(tx, namespace, chain)?;
    ensure_asset(tx, namespace, chain, &native, &None)?;
    let mut batch = Vec::with_capacity(4096);
    for block in blocks {
        for row in extract_native_effect_rows(block, &native.id)? {
            batch.push(row);
            if batch.len() == 4096 {
                stage_native_rows(tx, namespace, chain, &native.id, &batch)?;
                batch.clear();
            }
        }
    }
    if !batch.is_empty() {
        stage_native_rows(tx, namespace, chain, &native.id, &batch)?;
    }
    Ok(())
}

/// Stage the separate snapshot transaction stream AFTER core transaction,
/// inclusion and receipt COPY/FK writes, in their SAME transaction. Main may
/// discard block bodies: the only context read is one bounded canonical
/// inclusion lookup, never a block-payload read or a per-transaction query.
///
/// Archived forks are not promoted into canonical native history. All native
/// legs are copied once as one bounded batch; no balances/counters/undo are
/// projected here. Small EVM receipt streams use the existing receipt staging
/// path; verified custom-VM reports remain an explicit separate worker input.
pub(crate) fn stage_asset_import_transactions(
    tx: &mut postgres::Transaction<'_>,
    namespace: &str,
    chain: &str,
    transactions: &[IndexedTransaction],
) -> NativeResult<()> {
    scope(namespace, chain)?;
    if transactions.len() > 1024 {
        return Err(invalid(
            "asset transaction import exceeds 1024-record batch",
        ));
    }
    if transactions.is_empty() {
        return Ok(());
    }
    let mut hashes = Vec::with_capacity(transactions.len());
    let mut seen = BTreeSet::new();
    for indexed in transactions {
        if indexed.chain_key != chain {
            return Err(invalid("asset transaction import belongs to another chain"));
        }
        let hash = hex(&indexed.transaction.hash)?;
        if !seen.insert(hash.clone()) {
            return Err(invalid(
                "asset transaction import contains duplicate transaction",
            ));
        }
        hashes.push(hash);
    }
    let rows = tx.query(
        "SELECT i.transaction_hash,i.block_hash,b.height::text,i.transaction_index
         FROM explorer.nuls_service_api_transaction_inclusions i
         JOIN explorer.nuls_service_api_blocks b
           ON b.deployment_namespace=i.deployment_namespace AND b.chain_key=i.chain_key AND b.hash=i.block_hash
         WHERE i.deployment_namespace=$1 AND i.chain_key=$2 AND i.transaction_hash=ANY($3)
           AND i.canonical AND b.canonical LIMIT 1025",
        &[&namespace, &chain, &hashes],
    ).map_err(db_error)?;
    if rows.len() > transactions.len() {
        return Err(conflict(
            "asset transaction import has ambiguous canonical inclusions",
        ));
    }
    let mut inclusions = BTreeMap::new();
    for row in rows {
        let hash: String = row.get(0);
        let block_hash: String = row.get(1);
        let height: u64 = row.get::<_, String>(2).parse().map_err(|_| unavailable())?;
        let position: i32 = row.get(3);
        if position < 0
            || inclusions
                .insert(hash, (block_hash, height, position))
                .is_some()
        {
            return Err(conflict(
                "asset transaction import has invalid canonical position",
            ));
        }
    }
    let native = native_asset(tx, namespace, chain)?;
    ensure_asset(tx, namespace, chain, &native, &None)?;
    let mut native_rows = Vec::new();
    let mut receipts = Vec::new();
    for (indexed, hash) in transactions.iter().zip(&hashes) {
        // Snapshot transaction maps also retain fork-local facts. A record's
        // transaction hash alone is not permission to apply its orphan receipt.
        if !indexed.canonical {
            continue;
        }
        let Some((block_hash, height, position)) = inclusions.get(hash) else {
            return Err(conflict(
                "canonical asset transaction import lacks canonical inclusion",
            ));
        };
        if indexed
            .transaction
            .block_hash
            .as_deref()
            .map(hex)
            .transpose()?
            .as_deref()
            .is_some_and(|source| source != block_hash)
            || indexed
                .transaction
                .block_height
                .is_some_and(|source| source != *height)
        {
            return Err(conflict(
                "asset transaction import conflicts with canonical block identity",
            ));
        }
        let transaction = &indexed.transaction;
        let output_count = if transaction.outputs.is_empty() {
            transaction
                .coinbase
                .as_ref()
                .map_or(0, |coinbase| coinbase.outputs.len())
        } else {
            transaction.outputs.len()
        };
        if transaction
            .inputs
            .len()
            .checked_add(output_count)
            .and_then(|count| count.checked_add(native_rows.len()))
            .is_none_or(|count| count > MAX_EFFECTS_PER_BLOCK)
        {
            return Err(invalid(
                "asset transaction import exceeds native-row memory bound",
            ));
        }
        // A one-transaction wrapper avoids hydrating/copying the historical
        // block body or cloning unrelated contract code/calldata. Its local
        // position is zero ONLY during pure extraction.
        let native_transaction = nuls_api_bridge::TransactionView {
            hash: hash.clone(),
            transaction_type: transaction.transaction_type,
            timestamp: transaction.timestamp,
            size_bytes: transaction.size_bytes,
            block_hash: Some(block_hash.clone()),
            block_height: Some(*height),
            coinbase: transaction.coinbase.clone(),
            inputs: transaction.inputs.clone(),
            outputs: transaction.outputs.clone(),
            contract_address: None,
            vm_type: None,
            contract_input: None,
        };
        let block = BlockView {
            header: nuls_api_bridge::BlockHeaderView {
                hash: block_hash.clone(),
                parent_hash: String::new(),
                state_root: String::new(),
                merkle_root: String::new(),
                height: *height,
                time: 0,
                transaction_count: 1,
            },
            body_available: true,
            transaction_hashes: vec![hash.clone()],
            transactions: Some(vec![native_transaction]),
        };
        let mut extracted = extract_native_effect_rows(&block, &native.id)?;
        for row in &mut extracted {
            row.transaction_index = *position;
        }
        native_rows.extend(extracted);
        if let Some(receipt) = indexed.receipt.as_ref() {
            if hex(&receipt.transaction_hash)? != *hash
                || hex(&receipt.block_hash)? != *block_hash
                || receipt.block_height != *height
                || i32::try_from(receipt.transaction_index).ok() != Some(*position)
            {
                return Err(conflict(
                    "asset transaction import receipt conflicts with canonical inclusion",
                ));
            }
            if receipt.success
                && !receipt.logs.is_empty()
                && transaction
                    .vm_type
                    .as_deref()
                    .is_none_or(|vm| vm.eq_ignore_ascii_case("evm"))
            {
                receipts.push(receipt);
            }
        }
    }
    if !native_rows.is_empty() {
        copy_native_import_rows(tx, namespace, chain, &native.id, &native_rows)?;
    }
    for receipt in receipts {
        stage_asset_import_receipt(tx, namespace, chain, receipt)?;
    }
    Ok(())
}

fn copy_native_import_rows(
    tx: &mut postgres::Transaction<'_>,
    namespace: &str,
    chain: &str,
    asset_id: &str,
    rows: &[NativeEffectRow],
) -> NativeResult<()> {
    use postgres::binary_copy::BinaryCopyInWriter;
    use postgres::types::Type;

    // This name is module-owned and explicitly pg_temp-qualified everywhere
    // after creation. Reusing the helper in one transaction cannot collide
    // with main's block/transaction/receipt COPY buffers.
    tx.batch_execute(
        "CREATE TEMP TABLE IF NOT EXISTS nuls_service_api_native_asset_import_stage
         (block_hash TEXT NOT NULL,transaction_hash TEXT NOT NULL,height TEXT NOT NULL,
          transaction_index INTEGER NOT NULL,effect_index TEXT NOT NULL,log_index TEXT NOT NULL,
          kind TEXT NOT NULL,amount TEXT NOT NULL,from_address TEXT,to_address TEXT) ON COMMIT DROP;
         TRUNCATE pg_temp.nuls_service_api_native_asset_import_stage;",
    )
    .map_err(db_error)?;
    let copied = {
        let sink = tx.copy_in(
            "COPY pg_temp.nuls_service_api_native_asset_import_stage
             (block_hash,transaction_hash,height,transaction_index,effect_index,log_index,kind,amount,from_address,to_address)
             FROM STDIN BINARY",
        ).map_err(db_error)?;
        let mut copy = BinaryCopyInWriter::new(
            sink,
            &[
                Type::TEXT,
                Type::TEXT,
                Type::TEXT,
                Type::INT4,
                Type::TEXT,
                Type::TEXT,
                Type::TEXT,
                Type::TEXT,
                Type::TEXT,
                Type::TEXT,
            ],
        );
        for row in rows {
            copy.write(&[
                &row.block_hash,
                &row.transaction_hash,
                &row.height.to_string(),
                &row.transaction_index,
                &row.effect_index,
                &row.log_index.to_string(),
                &row.kind,
                &row.amount,
                &row.from,
                &row.to,
            ])
            .map_err(db_error)?;
        }
        copy.finish().map_err(db_error)?
    };
    if copied != rows.len() as u64 {
        return Err(unavailable());
    }
    let inserted = tx.execute(
        "INSERT INTO explorer.nuls_service_api_asset_effects
         (deployment_namespace,chain_key,asset_id,block_hash,transaction_hash,height,transaction_index,
          effect_index,log_index,source,kind,amount,from_address,to_address,canonical,applied)
         SELECT $1,$2,$3,r.block_hash,r.transaction_hash,r.height::numeric,r.transaction_index,
           r.effect_index::numeric,r.log_index::numeric,'Native_coin',r.kind,r.amount::numeric,
           r.from_address,r.to_address,true,false
         FROM pg_temp.nuls_service_api_native_asset_import_stage r
         JOIN explorer.nuls_service_api_transaction_inclusions i
           ON i.deployment_namespace=$1 AND i.chain_key=$2 AND i.block_hash=r.block_hash
           AND i.transaction_hash=r.transaction_hash AND i.transaction_index=r.transaction_index AND i.canonical
         JOIN explorer.nuls_service_api_blocks b
           ON b.deployment_namespace=$1 AND b.chain_key=$2 AND b.hash=r.block_hash AND b.height=r.height::numeric AND b.canonical
         ON CONFLICT(deployment_namespace,chain_key,block_hash,transaction_hash,effect_index,asset_id)
         DO UPDATE SET canonical=true
         WHERE nuls_service_api_asset_effects.source='Native_coin'
           AND nuls_service_api_asset_effects.height=EXCLUDED.height
           AND nuls_service_api_asset_effects.transaction_index=EXCLUDED.transaction_index
           AND nuls_service_api_asset_effects.log_index=EXCLUDED.log_index
           AND nuls_service_api_asset_effects.kind=EXCLUDED.kind
           AND nuls_service_api_asset_effects.amount=EXCLUDED.amount
           AND nuls_service_api_asset_effects.from_address IS NOT DISTINCT FROM EXCLUDED.from_address
           AND nuls_service_api_asset_effects.to_address IS NOT DISTINCT FROM EXCLUDED.to_address",
        &[&namespace, &chain, &asset_id],
    ).map_err(db_error)?;
    if inserted != rows.len() as u64 {
        return Err(conflict(
            "native COPY import changed an immutable effect or lacks canonical inclusion",
        ));
    }
    Ok(())
}

#[cfg(test)]
fn stage_native_rows(
    tx: &mut impl GenericClient,
    namespace: &str,
    chain: &str,
    asset_id: &str,
    rows: &[NativeEffectRow],
) -> NativeResult<()> {
    let blocks = rows
        .iter()
        .map(|r| r.block_hash.as_str())
        .collect::<Vec<_>>();
    let hashes = rows
        .iter()
        .map(|r| r.transaction_hash.as_str())
        .collect::<Vec<_>>();
    let heights = rows
        .iter()
        .map(|r| r.height.to_string())
        .collect::<Vec<_>>();
    let positions = rows.iter().map(|r| r.transaction_index).collect::<Vec<_>>();
    let ordinals = rows
        .iter()
        .map(|r| r.effect_index.as_str())
        .collect::<Vec<_>>();
    let logs = rows
        .iter()
        .map(|r| r.log_index.to_string())
        .collect::<Vec<_>>();
    let kinds = rows.iter().map(|r| r.kind.as_str()).collect::<Vec<_>>();
    let amounts = rows.iter().map(|r| r.amount.as_str()).collect::<Vec<_>>();
    let from = rows.iter().map(|r| r.from.as_deref()).collect::<Vec<_>>();
    let to = rows.iter().map(|r| r.to.as_deref()).collect::<Vec<_>>();
    let count=tx.execute("INSERT INTO explorer.nuls_service_api_asset_effects
        (deployment_namespace,chain_key,asset_id,block_hash,transaction_hash,height,transaction_index,
         effect_index,log_index,source,kind,amount,from_address,to_address,canonical,applied)
        SELECT $1,$2,$3,r.block_hash,r.transaction_hash,r.height::numeric,r.transaction_index,
            r.effect_index::numeric,r.log_index::numeric,'Native_coin',r.kind,r.amount::numeric,
            r.from_address,r.to_address,true,false
        FROM UNNEST($4::text[],$5::text[],$6::text[],$7::int[],$8::text[],$9::text[],
            $10::text[],$11::text[],$12::text[],$13::text[])
            r(block_hash,transaction_hash,height,transaction_index,effect_index,log_index,kind,amount,from_address,to_address)
        JOIN explorer.nuls_service_api_transaction_inclusions i
            ON i.deployment_namespace=$1 AND i.chain_key=$2 AND i.block_hash=r.block_hash
            AND i.transaction_hash=r.transaction_hash AND i.transaction_index=r.transaction_index AND i.canonical
        JOIN explorer.nuls_service_api_blocks b ON b.deployment_namespace=$1 AND b.chain_key=$2
            AND b.hash=r.block_hash AND b.height=r.height::numeric AND b.canonical
        ON CONFLICT(deployment_namespace,chain_key,block_hash,transaction_hash,effect_index,asset_id)
        DO UPDATE SET canonical=true
        WHERE nuls_service_api_asset_effects.source='Native_coin'
          AND nuls_service_api_asset_effects.height=EXCLUDED.height
          AND nuls_service_api_asset_effects.transaction_index=EXCLUDED.transaction_index
          AND nuls_service_api_asset_effects.log_index=EXCLUDED.log_index
          AND nuls_service_api_asset_effects.kind=EXCLUDED.kind
          AND nuls_service_api_asset_effects.amount=EXCLUDED.amount
          AND nuls_service_api_asset_effects.from_address IS NOT DISTINCT FROM EXCLUDED.from_address
          AND nuls_service_api_asset_effects.to_address IS NOT DISTINCT FROM EXCLUDED.to_address",
        &[&namespace,&chain,&asset_id,&blocks,&hashes,&heights,&positions,&ordinals,&logs,&kinds,&amounts,&from,&to]).map_err(db_error)?;
    if count != rows.len() as u64 {
        return Err(conflict(
            "native import changed an immutable effect or lacks canonical inclusion",
        ));
    }
    Ok(())
}

/// Receipt-by-receipt staging deliberately loads only membership for ONE
/// transaction. It never hydrates all receipts or coins in a historical block.
pub(crate) fn stage_asset_import_receipt(
    tx: &mut impl GenericClient,
    namespace: &str,
    chain: &str,
    receipt: &ReceiptView,
) -> NativeResult<()> {
    scope(namespace, chain)?;
    if receipt.logs.len() > 10_000 {
        return Err(invalid("import receipt exceeds log budget"));
    }
    if !receipt.success {
        return Ok(());
    }
    let block_hash = hex(&receipt.block_hash)?;
    let transaction_hash = hex(&receipt.transaction_hash)?;
    let position = i32::try_from(receipt.transaction_index)
        .map_err(|_| invalid("import receipt position exceeds bound"))?;
    let inclusion=tx.query_opt("SELECT b.height::text,i.transaction_index FROM explorer.nuls_service_api_transaction_inclusions i
        JOIN explorer.nuls_service_api_blocks b ON b.deployment_namespace=i.deployment_namespace
        AND b.chain_key=i.chain_key AND b.hash=i.block_hash
        WHERE i.deployment_namespace=$1 AND i.chain_key=$2 AND i.block_hash=$3 AND i.transaction_hash=$4
        AND i.canonical AND b.canonical",&[&namespace,&chain,&block_hash,&transaction_hash]).map_err(db_error)?
        .ok_or_else(||conflict("staged asset receipt lacks canonical inclusion"))?;
    if inclusion.get::<_, String>(0) != receipt.block_height.to_string()
        || inclusion.get::<_, i32>(1) != position
    {
        return Err(conflict(
            "staged asset receipt position differs from canonical inclusion",
        ));
    }
    // No body/native legs: odd receipt ordinals are stable independently.
    let block = BlockView {
        header: nuls_api_bridge::BlockHeaderView {
            hash: block_hash,
            parent_hash: String::new(),
            state_root: String::new(),
            merkle_root: String::new(),
            height: receipt.block_height,
            time: 0,
            transaction_count: 1,
        },
        body_available: false,
        transactions: None,
        transaction_hashes: vec![transaction_hash],
    };
    // Extraction's membership is index 0 here; retain authoritative position
    // on the staged effects rather than allocating a position-sized hash Vec.
    let mut projected = receipt.clone();
    projected.transaction_index = 0;
    let native = blank_asset(String::from("unused"), "native", "NATIVE", None, None);
    let mut effects = extract_block_effects(&block, &[projected], &native)?;
    for effect in &mut effects {
        effect.transaction_index = position;
    }
    stage_import_effects(tx, namespace, chain, &effects)
}

/// Small EVM/custom stream staging. Native imports must use the array-UNNEST
/// path above rather than this one-statement-per-effect compatibility helper.
pub(crate) fn stage_import_effects(
    tx: &mut impl GenericClient,
    namespace: &str,
    chain: &str,
    effects: &[AssetEffect],
) -> NativeResult<()> {
    scope(namespace, chain)?;
    if effects.len() > 10_000 {
        return Err(invalid("VM import effect batch exceeds bound"));
    }
    for effect in effects {
        let e = stored(effect)?;
        if e.source == "Native_coin" {
            return Err(invalid("native imports require bulk staging"));
        }
        ensure_asset(
            tx,
            namespace,
            chain,
            &effect.asset,
            &effect.transfer.token_id,
        )?;
        let count=tx.execute("INSERT INTO explorer.nuls_service_api_asset_effects
            (deployment_namespace,chain_key,asset_id,block_hash,transaction_hash,height,transaction_index,
             effect_index,log_index,source,kind,amount,from_address,to_address,canonical,applied)
            SELECT $1,$2,$3,$4,$5,$6::text::numeric,$7,$8::text::numeric,$9::text::numeric,$10,$11,
                $12::text::numeric,$13,$14,true,false
            FROM explorer.nuls_service_api_transaction_inclusions i
            JOIN explorer.nuls_service_api_blocks b ON b.deployment_namespace=i.deployment_namespace
              AND b.chain_key=i.chain_key AND b.hash=i.block_hash
            WHERE i.deployment_namespace=$1 AND i.chain_key=$2 AND i.block_hash=$4 AND i.transaction_hash=$5
              AND i.canonical AND b.canonical AND b.height=$6::text::numeric AND i.transaction_index=$7
            ON CONFLICT(deployment_namespace,chain_key,block_hash,transaction_hash,effect_index,asset_id)
            DO UPDATE SET canonical=true
            WHERE nuls_service_api_asset_effects.source=EXCLUDED.source
              AND nuls_service_api_asset_effects.kind=EXCLUDED.kind
              AND nuls_service_api_asset_effects.amount=EXCLUDED.amount
              AND nuls_service_api_asset_effects.height=EXCLUDED.height
              AND nuls_service_api_asset_effects.transaction_index=EXCLUDED.transaction_index
              AND nuls_service_api_asset_effects.log_index=EXCLUDED.log_index
              AND nuls_service_api_asset_effects.from_address IS NOT DISTINCT FROM EXCLUDED.from_address
              AND nuls_service_api_asset_effects.to_address IS NOT DISTINCT FROM EXCLUDED.to_address",
            &[&namespace,&chain,&e.asset_id,&e.order.block_hash,&e.order.transaction_hash,&e.order.height.to_string(),
              &e.order.transaction_index,&e.order.effect_index.to_string(),&e.log_index.to_string(),&e.source,&e.kind,
              &e.amount,&e.from,&e.to]).map_err(db_error)?;
        if count != 1 {
            return Err(conflict(
                "VM import changed an immutable effect or lacks canonical inclusion",
            ));
        }
    }
    Ok(())
}

/// OFFLINE import finalization, while publication remains recovering and main
/// holds exclusive chain-writer ownership. Never call for incremental blocks.
/// Caller supplies the actual finalized cut, not a guessed safety window.
/// Hash-ordered native staging is grouped once in SQL; ONLY the nonfinalized
/// window receives undo journals. Repeating this entire finalization is safe.
pub(crate) fn finalize_asset_import(
    tx: &mut impl GenericClient,
    namespace: &str,
    chain: &str,
    finalized_height: u64,
) -> NativeResult<()> {
    scope(namespace, chain)?;
    let state = tx
        .query_opt(
            "SELECT publication_state FROM explorer.nuls_service_api_chain_sync_state
        WHERE deployment_namespace=$1 AND chain_key=$2 FOR UPDATE",
            &[&namespace, &chain],
        )
        .map_err(db_error)?
        .ok_or_else(|| invalid("asset import chain is not registered"))?;
    if state.get::<_, String>(0) != "recovering" {
        return Err(conflict(
            "asset import finalization requires recovering publication",
        ));
    }
    let cut = finalized_height.to_string();
    let finalized: bool=tx.query_one("SELECT EXISTS(SELECT 1 FROM explorer.nuls_service_api_blocks
        WHERE deployment_namespace=$1 AND chain_key=$2 AND canonical AND height=$3::text::numeric AND finality='finalized')",
        &[&namespace,&chain,&cut]).map_err(db_error)?.get(0);
    if !finalized {
        return Err(conflict(
            "asset import cut is not an authoritative finalized block",
        ));
    }
    // Reset only this namespace/chain's derived projection; immutable source
    // effects and unrelated chains are preserved. Transaction rollback recovers
    // the prior projection if any step fails.
    tx.execute(
        "DELETE FROM explorer.nuls_service_api_asset_reconciliations
        WHERE deployment_namespace=$1 AND chain_key=$2",
        &[&namespace, &chain],
    )
    .map_err(db_error)?;
    tx.execute(
        "DELETE FROM explorer.nuls_service_api_asset_balances
        WHERE deployment_namespace=$1 AND chain_key=$2",
        &[&namespace, &chain],
    )
    .map_err(db_error)?;
    tx.execute("UPDATE explorer.nuls_service_api_assets SET effect_count=0,transfer_count=0,holder_count=0,
        supply=0,coverage_partial=true,nft_owner=NULL,nft_mint_hash=NULL
        WHERE deployment_namespace=$1 AND chain_key=$2",&[&namespace,&chain]).map_err(db_error)?;
    tx.execute("UPDATE explorer.nuls_service_api_asset_effects e SET applied=false,canonical=i.canonical AND b.canonical
        FROM explorer.nuls_service_api_transaction_inclusions i,explorer.nuls_service_api_blocks b
        WHERE e.deployment_namespace=$1 AND e.chain_key=$2
        AND i.deployment_namespace=e.deployment_namespace AND i.chain_key=e.chain_key
        AND i.block_hash=e.block_hash AND i.transaction_hash=e.transaction_hash
        AND b.deployment_namespace=e.deployment_namespace AND b.chain_key=e.chain_key AND b.hash=e.block_hash
        AND (e.applied OR e.canonical IS DISTINCT FROM (i.canonical AND b.canonical))",
        &[&namespace,&chain]).map_err(db_error)?;
    // Unobserved inputs remain negative. We do not seed arbitrary opening
    // money, reject canonical effects, or claim this is a complete ledger.
    tx.execute("INSERT INTO explorer.nuls_service_api_asset_balances
        (deployment_namespace,chain_key,asset_id,address,amount,incomplete)
        SELECT $1,$2,asset_id,CASE kind WHEN 'native_debit' THEN from_address ELSE to_address END,
            SUM(CASE kind WHEN 'native_debit' THEN -amount ELSE amount END),true
        FROM explorer.nuls_service_api_asset_effects
        WHERE deployment_namespace=$1 AND chain_key=$2 AND canonical AND source='Native_coin'
          AND height<=$3::text::numeric GROUP BY asset_id,CASE kind WHEN 'native_debit' THEN from_address ELSE to_address END",
        &[&namespace,&chain,&cut]).map_err(db_error)?;
    tx.execute("UPDATE explorer.nuls_service_api_assets a SET effect_count=s.effects,transfer_count=s.effects,
        supply=s.supply,coverage_partial=true,holder_count=(SELECT count(*) FROM explorer.nuls_service_api_asset_balances h
            WHERE h.deployment_namespace=a.deployment_namespace AND h.chain_key=a.chain_key AND h.asset_id=a.asset_id AND h.amount>0)
        FROM (SELECT asset_id,count(*) AS effects,SUM(CASE kind WHEN 'native_debit' THEN -amount ELSE amount END) AS supply
            FROM explorer.nuls_service_api_asset_effects WHERE deployment_namespace=$1 AND chain_key=$2
              AND canonical AND source='Native_coin' AND height<=$3::text::numeric GROUP BY asset_id) s
        WHERE a.deployment_namespace=$1 AND a.chain_key=$2 AND a.asset_id=s.asset_id",
        &[&namespace,&chain,&cut]).map_err(db_error)?;
    publish_native_import_prefix(tx, namespace, chain, &cut)?;
    loop {
        let rows=tx.query(&format!("SELECT {EFFECT_COLUMNS} FROM explorer.nuls_service_api_asset_effects e
                WHERE deployment_namespace=$1 AND chain_key=$2 AND canonical AND NOT applied
                AND source<>'Native_coin' AND height<=$3::text::numeric
                ORDER BY e.height,e.transaction_index,e.effect_index,e.asset_id,e.block_hash,e.transaction_hash LIMIT $4 FOR UPDATE"),
                &[&namespace,&chain,&cut,&BATCH]).map_err(db_error)?;
        if rows.is_empty() {
            break;
        }
        for row in rows {
            apply_effect_inner(tx, namespace, chain, &effect_from_row(&row)?, false)?;
        }
    }
    // Canonical height index -> individual block effect index. No repeated
    // full-table sort/scan of the six-million-row native prefix per VM batch.
    let mut boundary = cut.clone();
    loop {
        let blocks=tx.query("SELECT b.hash,b.height::text AS height_text FROM explorer.nuls_service_api_blocks b
            WHERE deployment_namespace=$1 AND chain_key=$2 AND canonical AND height>$3::text::numeric
            ORDER BY b.height LIMIT $4",&[&namespace,&chain,&boundary,&BATCH]).map_err(db_error)?;
        if blocks.is_empty() {
            break;
        }
        for block in blocks {
            let hash: String = block.get(0);
            boundary = block.get(1);
            loop {
                let rows=tx.query(&format!("SELECT {EFFECT_COLUMNS} FROM explorer.nuls_service_api_asset_effects e
                    WHERE deployment_namespace=$1 AND chain_key=$2 AND block_hash=$3 AND canonical AND NOT applied
                    ORDER BY e.height,e.transaction_index,e.effect_index,e.asset_id,e.transaction_hash LIMIT $4 FOR UPDATE"),
                    &[&namespace,&chain,&hash,&BATCH]).map_err(db_error)?;
                if rows.is_empty() {
                    break;
                }
                for row in rows {
                    apply_effect_inner(tx, namespace, chain, &effect_from_row(&row)?, true)?;
                }
            }
        }
    }
    // Standalone import helper invalidates asset keyset cursors itself.
    tx.execute("UPDATE explorer.nuls_service_api_chain_sync_state SET publication_generation=publication_generation+1
        WHERE deployment_namespace=$1 AND chain_key=$2",&[&namespace,&chain]).map_err(db_error)?;
    Ok(())
}

/// Visit the existing asset/height index in keyset order, so publishing a large
/// imported prefix does not rewrite every index in random hash/heap order.
/// All batches remain in the caller's ONE transaction: neither intermediate
/// balances nor flags are published if a batch fails. No new schema/index.
fn publish_native_import_prefix(
    tx: &mut impl GenericClient,
    namespace: &str,
    chain: &str,
    cut: &str,
) -> NativeResult<()> {
    let started = std::time::Instant::now();
    // A stalled batch cannot consume the whole offline publication deadline.
    // This SET is transaction-local and serving queries keep their 5s budget.
    tx.batch_execute("SET LOCAL statement_timeout='60s';")
        .map_err(db_error)?;
    let mut key = (
        String::new(),
        "0".to_owned(),
        0i32,
        "0".to_owned(),
        String::new(),
        String::new(),
    );
    let mut published = 0usize;
    loop {
        if started.elapsed() > std::time::Duration::from_secs(1800) {
            return Err(conflict(
                "native import publication exceeded its offline budget",
            ));
        }
        let rows=tx.query("SELECT e.asset_id,e.height::text,e.transaction_index,e.effect_index::text,e.block_hash,e.transaction_hash
            FROM explorer.nuls_service_api_asset_effects e
            WHERE e.deployment_namespace=$1 AND e.chain_key=$2 AND e.canonical AND e.source='Native_coin'
              AND e.height<=$3::text::numeric AND NOT e.applied
              AND (e.asset_id,e.height,e.transaction_index,e.effect_index,e.block_hash,e.transaction_hash)
                > ($4,$5::text::numeric,$6,$7::text::numeric,$8,$9)
            ORDER BY e.asset_id,e.height,e.transaction_index,e.effect_index,e.block_hash,e.transaction_hash
            LIMIT 1024 FOR UPDATE",&[&namespace,&chain,&cut,&key.0,&key.1,&key.2,&key.3,&key.4,&key.5]).map_err(db_error)?;
        if rows.is_empty() {
            break;
        }
        let mut blocks = Vec::with_capacity(rows.len());
        let mut transactions = Vec::with_capacity(rows.len());
        let mut ordinals = Vec::with_capacity(rows.len());
        let mut assets = Vec::with_capacity(rows.len());
        for row in &rows {
            assets.push(row.get::<_, String>(0));
            ordinals.push(row.get::<_, String>(3));
            blocks.push(row.get::<_, String>(4));
            transactions.push(row.get::<_, String>(5));
        }
        let updated=tx.execute("UPDATE explorer.nuls_service_api_asset_effects e SET applied=true
            FROM UNNEST($4::text[],$5::text[],$6::text[],$7::text[]) k(block_hash,transaction_hash,effect_index,asset_id)
            WHERE e.deployment_namespace=$1 AND e.chain_key=$2 AND e.canonical AND e.source='Native_coin'
              AND e.height<=$3::text::numeric AND NOT e.applied
              AND e.block_hash=k.block_hash AND e.transaction_hash=k.transaction_hash
              AND e.effect_index=k.effect_index::numeric AND e.asset_id=k.asset_id",
            &[&namespace,&chain,&cut,&blocks,&transactions,&ordinals,&assets]).map_err(db_error)?;
        if updated != rows.len() as u64 {
            return Err(conflict("native import publication scope changed"));
        }
        let last = rows.last().expect("nonempty bounded native import batch");
        key = (
            last.get(0),
            last.get(1),
            last.get(2),
            last.get(3),
            last.get(4),
            last.get(5),
        );
        published += rows.len();
        if published.is_multiple_of(65536) {
            eprintln!("native import publication progress: effects={published}");
        }
    }
    tx.batch_execute("SET LOCAL statement_timeout='20min';")
        .map_err(db_error)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nuls_api_bridge::{BlockHeaderView, ReceiptLogView, TransactionCoinView, TransactionView};

    fn canonical_hash(byte: u8) -> String {
        format!("0x{}", format!("{byte:02x}").repeat(64))
    }

    fn transaction(byte: u8) -> TransactionView {
        TransactionView {
            hash: canonical_hash(byte),
            transaction_type: 2,
            timestamp: 0,
            size_bytes: 0,
            block_hash: None,
            block_height: None,
            coinbase: None,
            inputs: Vec::new(),
            outputs: Vec::new(),
            contract_address: None,
            vm_type: Some("evm".into()),
            contract_input: None,
        }
    }

    fn block(height: u64, byte: u8, transactions: Vec<TransactionView>) -> BlockView {
        BlockView {
            header: BlockHeaderView {
                hash: canonical_hash(byte),
                parent_hash: canonical_hash(0),
                state_root: canonical_hash(0),
                merkle_root: canonical_hash(0),
                height,
                time: 0,
                transaction_count: transactions.len() as u32,
            },
            body_available: true,
            transaction_hashes: transactions.iter().map(|t| t.hash.clone()).collect(),
            transactions: Some(transactions),
        }
    }

    fn native() -> AssetRecord {
        blank_asset("native:1:0".into(), "native", "NATIVE", None, None)
    }

    fn coin(address: &str, amount: &str) -> TransactionCoinView {
        TransactionCoinView {
            address: address.into(),
            amount: amount.into(),
        }
    }

    fn log(ordinal: u64, from: u8, to: u8, amount: u64) -> ReceiptLogView {
        ReceiptLogView {
            address: format!("0x{}", "ab".repeat(20)),
            topics: vec![
                "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef".into(),
                format!("{}{}", "00".repeat(12), format!("{from:02x}").repeat(20)),
                format!("{}{}", "00".repeat(12), format!("{to:02x}").repeat(20)),
            ],
            data_hex: format!("{amount:064x}"),
            log_index: ordinal,
        }
    }

    fn receipt(block: &BlockView, logs: Vec<ReceiptLogView>) -> ReceiptView {
        ReceiptView {
            transaction_hash: block.transaction_hashes[0].clone(),
            block_hash: block.header.hash.clone(),
            block_height: block.header.height,
            transaction_index: 0,
            success: true,
            gas_used: 0,
            effective_gas_price: "0".into(),
            contract_address: None,
            log_count: logs.len() as u32,
            logs,
        }
    }

    #[test]
    fn exact_amount_and_unsigned_ordinal_validation() {
        assert_eq!(decimal("000", 78).unwrap(), "0");
        assert_eq!(decimal(&"9".repeat(78), 78).unwrap(), "9".repeat(78));
        for value in ["", "-1", "1.5", "1e10", " 1", "NaN"] {
            assert!(decimal(value, 78).is_err());
        }
        assert!(decimal(&"1".repeat(79), 78).is_err());
        assert!(decimal(&"1".repeat(21), 20).is_err());
    }

    #[test]
    fn evm_metadata_alias_accepts_valid_nuls_contract_forms_without_retagging() {
        use nuls_core::{Address, AddressType, ChainId, CryptoSuite};
        let alias = format!("0x{}", "ab".repeat(20));
        let expected = format!("erc20:{alias}");
        for suite in [CryptoSuite::PqHigh, CryptoSuite::Ed25519] {
            let contract = Address::from_public_key_hash(
                ChainId::new(2).unwrap(),
                AddressType::Contract,
                suite,
                [0xab; 64],
            );
            let bare = contract
                .as_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            let before = contract.into_bytes();
            for value in [
                alias.clone(),
                alias.trim_start_matches("0x").into(),
                bare.clone(),
                format!("0x{bare}"),
                format!("0X{}", bare.to_ascii_uppercase()),
                contract.to_string_address(),
            ] {
                assert_eq!(evm_contract_alias(&value).unwrap(), alias);
                assert_eq!(evm_asset_id(&value).unwrap(), expected);
            }
            assert_eq!(contract.into_bytes(), before);
            let mut damaged = before;
            damaged[71] ^= 1;
            let damaged = damaged
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            assert!(evm_contract_alias(&damaged).is_err());
        }
        let external = Address::from_public_key_hash(
            ChainId::new(2).unwrap(),
            AddressType::External,
            CryptoSuite::PqHigh,
            [0xab; 64],
        );
        let external_hex = external
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        assert!(evm_asset_id(&external_hex).is_err());
        assert!(evm_asset_id(&external.to_string_address()).is_err());
        for invalid in ["", "0x00", "0xnothex", "0000", " tNULSbad"] {
            assert!(evm_asset_id(invalid).is_err());
        }
    }

    #[test]
    fn native_rows_have_stable_ordinals_and_no_coinbase_double_count() {
        let mut t = transaction(1);
        t.inputs = vec![coin("alice", "12")];
        t.outputs = vec![coin("bob", "7")];
        t.coinbase = Some(nuls_api_bridge::CoinbaseRewardView {
            height: 1,
            unlock_height: 1,
            total_amount: "7".into(),
            outputs: vec![nuls_api_bridge::CoinbaseOutputView {
                address: "bob".into(),
                amount: "7".into(),
            }],
        });
        let b = block(1, 11, vec![t]);
        let rows = extract_native_effect_rows(&b, &native().id).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].effect_index, "0");
        assert_eq!(rows[1].effect_index, "2");
        assert_eq!(rows[0].kind, "native_debit");
        assert_eq!(rows[1].kind, "native_credit");
        assert_eq!(rows[0].from.as_deref(), Some("alice"));
        assert_eq!(rows[1].to.as_deref(), Some("bob"));
    }

    #[test]
    fn receipt_first_body_later_cannot_shift_or_double_apply_log_identity() {
        let mut t = transaction(1);
        t.outputs = vec![coin("alice", "7")];
        let body = block(1, 11, vec![t]);
        let r = receipt(&body, vec![log(99, 0, 1, 100)]);
        let mut pruned = body.clone();
        pruned.transactions = None;
        pruned.body_available = false;
        let before = extract_block_effects(&pruned, std::slice::from_ref(&r), &native()).unwrap();
        let after = extract_block_effects(&body, &[r], &native()).unwrap();
        assert_eq!(before.len(), 1);
        assert_eq!(after.len(), 2);
        assert_eq!(before[0].effect_index, "199");
        assert_eq!(after[1].effect_index, "199");
        assert_eq!(before[0].transfer, after[1].transfer);
    }

    #[test]
    fn receipt_logs_sort_real_ordinals_and_failed_or_other_vm_are_excluded() {
        let b = block(1, 11, vec![transaction(1)]);
        let r = receipt(&b, vec![log(19, 1, 2, 5), log(2, 0, 1, 100)]);
        let effects = extract_block_effects(&b, std::slice::from_ref(&r), &native()).unwrap();
        assert_eq!(
            effects
                .iter()
                .map(|e| e.transfer.log_index)
                .collect::<Vec<_>>(),
            vec![2, 19]
        );
        let mut failed = r.clone();
        failed.success = false;
        assert!(extract_block_effects(&b, &[failed], &native())
            .unwrap()
            .is_empty());
        let mut unknown = b.clone();
        unknown.transactions.as_mut().unwrap()[0].vm_type = Some("move".into());
        assert!(
            extract_block_effects(&unknown, std::slice::from_ref(&r), &native())
                .unwrap()
                .is_empty()
        );
        let mut duplicate = r;
        duplicate.logs.push(duplicate.logs[0].clone());
        assert!(extract_block_effects(&b, &[duplicate], &native()).is_err());
    }

    #[test]
    fn malformed_nft_and_zero_to_zero_logs_do_not_invent_effects() {
        let b = block(1, 11, vec![transaction(1)]);
        let mut nft = log(0, 0, 1, 0);
        nft.topics.push(format!("{:064x}", 1));
        let r = receipt(&b, vec![nft.clone(), log(1, 0, 0, 10)]);
        assert!(extract_block_effects(&b, &[r], &native())
            .unwrap()
            .is_empty());
        nft.data_hex.clear();
        let r = receipt(&b, vec![nft]);
        let effects = extract_block_effects(&b, &[r], &native()).unwrap();
        assert_eq!(effects.len(), 1);
        assert_eq!(effects[0].kind, "mint");
        assert_eq!(effects[0].transfer.token_id.as_deref(), Some("1"));
    }

    #[test]
    fn metadata_is_separate_from_live_counters_and_holder_maps() {
        let mut asset = native();
        asset.holder_balances.insert("alice".into(), "1".into());
        asset
            .snapshot_holder_balances
            .insert("bob".into(), "2".into());
        asset.holder_count = 9;
        asset.transfer_count = 10;
        asset.supply = Some("999".into());
        asset.metadata_supply = Some("00042".into());
        let asset = clean_metadata(asset).unwrap();
        assert!(asset.holder_balances.is_empty());
        assert!(asset.snapshot_holder_balances.is_empty());
        assert_eq!(asset.holder_count, 0);
        assert_eq!(asset.transfer_count, 0);
        assert!(asset.supply.is_none());
        assert_eq!(asset.metadata_supply.as_deref(), Some("42"));
    }

    #[test]
    fn keyset_cursors_are_filter_namespace_and_generation_bound() {
        let scope = cursor_scope("one", "mars-testnet", "holders:x").unwrap();
        assert_ne!(
            scope,
            cursor_scope("two", "mars-testnet", "holders:x").unwrap()
        );
        assert_ne!(
            scope,
            cursor_scope("one", "mars-testnet", "holders:y").unwrap()
        );
        let p = page(
            vec!["alice".to_owned(), "bob".into()],
            &PageRequest {
                limit: 1,
                cursor: None,
            },
            4,
            scope.clone(),
            |s| vec![s.clone()],
        )
        .unwrap();
        assert_eq!(p.items, vec!["alice"]);
        let request = PageRequest {
            limit: 1,
            cursor: p.next_cursor,
        };
        assert_eq!(
            read_cursor(&request, 4, &scope, 1).unwrap(),
            Some(vec!["alice".into()])
        );
        assert_eq!(
            read_cursor(&request, 5, &scope, 1).unwrap_err().code,
            NativeErrorCode::Conflict
        );
        assert!(read_cursor(&request, 4, "wrong", 1).is_err());
        assert!(read_cursor(&request, 4, &scope, 4).is_err());
        assert!(decode_cursor("z!").is_err());
    }

    #[test]
    fn packed_deployment_cursor_is_bounded_and_oversized_keys_are_rejected() {
        let address = format!(
            "{:x}{:x}{:x}",
            Sha256::digest(b"a"),
            Sha256::digest(b"b"),
            Sha256::digest(b"c")
        );
        let hash = format!("{:x}{:x}", Sha256::digest(b"d"), Sha256::digest(b"e"));
        let id = format!("vm-token:svm:{}:deployment:{hash}", &address[..144]);
        let cursor = Cursor {
            v: 1,
            g: 4,
            s: "abcdef123456abcd".into(),
            b: vec![id],
        };
        let encoded = encode_cursor(&cursor).unwrap();
        assert!(encoded.len() <= 256, "cursor is {} bytes", encoded.len());
        assert_eq!(decode_cursor(&encoded).unwrap(), cursor);
        let mut transfers = cursor.clone();
        transfers.b = vec![
            u64::MAX.to_string(),
            "9999".into(),
            (u128::from(u64::MAX) * 2 + 1).to_string(),
            cursor.b[0].clone(),
        ];
        let encoded = encode_cursor(&transfers).unwrap();
        assert!(encoded.len() <= 256);
        assert_eq!(decode_cursor(&encoded).unwrap(), transfers);
        let nft = Cursor {
            b: vec![format!("nft:{}:{}", &address[..144], "9".repeat(78))],
            ..cursor
        };
        let encoded = encode_cursor(&nft).unwrap();
        assert!(encoded.len() <= 256);
        assert_eq!(decode_cursor(&encoded).unwrap(), nft);
        let bomb = Cursor {
            v: 1,
            g: 0,
            s: "x".into(),
            b: vec!["x".repeat(3000)],
        };
        assert!(encode_cursor(&bomb).is_err());
    }

    #[test]
    fn schema_has_authoritative_fk_signed_deficits_and_small_vm_index() {
        assert!(REQUIRED_SCHEMA.contains("nuls_service_api_transaction_inclusions"));
        assert!(REQUIRED_SCHEMA.contains("GREATEST(-amount,0)"));
        assert!(REQUIRED_SCHEMA.contains("NUMERIC(78,0)"));
        assert!(REQUIRED_SCHEMA.contains("WHERE canonical AND source<>'Native_coin'"));
        assert!(!REQUIRED_SCHEMA.contains("holder_balances"));
        assert!(!REQUIRED_SCHEMA.contains("CREATE EXTENSION"));
    }

    // Opt-in integration test, matching the crate's existing real-postgres
    // convention. All DDL/data are rolled back; only use an EMPTY disposable DB.
    // NULS_SERVICE_API_TEST_DATABASE_URL=... cargo test -p nuls-service-api
    //   --lib postgres_assets::tests::postgres_ -- --ignored --test-threads=1
    fn test_client() -> postgres::Client {
        let url = std::env::var("NULS_SERVICE_API_TEST_DATABASE_URL")
            .expect("explicit disposable test database required");
        postgres::Client::connect(&url, postgres::NoTls).expect("local test database unavailable")
    }

    fn setup(tx: &mut postgres::Transaction<'_>) {
        tx.batch_execute("CREATE SCHEMA explorer").unwrap();
        tx.batch_execute(crate::migration_plan()[0].sql).unwrap();
        // Actual M2 code-cache contract used by metadata availability reads.
        tx.batch_execute("CREATE TABLE explorer.nuls_service_api_contract_code (
            deployment_namespace TEXT NOT NULL,chain_key TEXT NOT NULL,address TEXT NOT NULL,
            code_payload TEXT NOT NULL CHECK(octet_length(code_payload)<=16777216),
            observed_at TIMESTAMPTZ NOT NULL DEFAULT now(),PRIMARY KEY(deployment_namespace,chain_key,address),
            FOREIGN KEY(deployment_namespace,chain_key) REFERENCES explorer.nuls_service_api_chains(deployment_namespace,chain_key))").unwrap();
        tx.batch_execute(REQUIRED_SCHEMA).unwrap();
        tx.execute("INSERT INTO explorer.nuls_service_api_chains
            (deployment_namespace,chain_key,manifest_fingerprint,adapter_id,expected_chain_id,finality_policy,capabilities,status)
            VALUES('assets-test','mars-testnet','test','test',1,'{}','{}','active')",&[]).unwrap();
        tx.execute("INSERT INTO explorer.nuls_service_api_chain_sync_state
            (deployment_namespace,chain_key,publication_state) VALUES('assets-test','mars-testnet','recovering')",&[]).unwrap();
    }

    fn authoritative(tx: &mut postgres::Transaction<'_>, block: &BlockView, finality: &str) {
        tx.execute("INSERT INTO explorer.nuls_service_api_blocks
            (deployment_namespace,chain_key,hash,height,parent_hash,state_root,merkle_root,block_time,
             transaction_count,finality,source_api_version)
            VALUES('assets-test','mars-testnet',$1,$2::text::numeric,$5,$6,$7,$8::text::numeric,$3,$4,'v1')",
            &[&block.header.hash,&block.header.height.to_string(),&(block.transaction_hashes.len() as i32),&finality,
              &block.header.parent_hash,&block.header.state_root,&block.header.merkle_root,&block.header.time.to_string()]).unwrap();
        for (position, hash) in block.transaction_hashes.iter().enumerate() {
            tx.execute("INSERT INTO explorer.nuls_service_api_transactions
                (deployment_namespace,chain_key,hash,transaction_type,transaction_time,size_bytes,source_api_version)
                VALUES('assets-test','mars-testnet',$1,2,0,0,'v1') ON CONFLICT DO NOTHING",&[&hash]).unwrap();
            tx.execute("INSERT INTO explorer.nuls_service_api_transaction_inclusions
                (deployment_namespace,chain_key,block_hash,transaction_hash,transaction_index,availability)
                VALUES('assets-test','mars-testnet',$1,$2,$3,'available')",
                &[&block.header.hash,&hash,&(position as i32)]).unwrap();
        }
    }

    fn balance(
        tx: &mut postgres::Transaction<'_>,
        asset: &str,
        address: &str,
    ) -> Option<(String, bool, String)> {
        tx.query_opt("SELECT amount::text,incomplete,deficit::text FROM explorer.nuls_service_api_asset_balances
            WHERE deployment_namespace='assets-test' AND chain_key='mars-testnet' AND asset_id=$1 AND address=$2",
            &[&asset,&address]).unwrap().map(|r|(r.get(0),r.get(1),r.get(2)))
    }

    #[test]
    #[ignore = "requires an explicit empty disposable local PostgreSQL database"]
    fn postgres_replay_dedup_hydration_deficits_pages_and_exact_undo() {
        let mut client = test_client();
        let mut tx = client.transaction().unwrap();
        setup(&mut tx);
        let mut t1 = transaction(1);
        t1.outputs = vec![coin("native-alice", "7")];
        let b1 = block(1, 11, vec![t1]);
        let b2 = block(2, 12, vec![transaction(2)]);
        authoritative(&mut tx, &b1, "observed");
        authoritative(&mut tx, &b2, "observed");
        let r1 = receipt(&b1, vec![log(2, 0, 1, 100)]);
        let r2 = receipt(&b2, vec![log(7, 1, 2, 10)]);
        let id = format!("erc20:0x{}", "ab".repeat(20));
        let alice = format!("0x{}", "01".repeat(20));
        let bob = format!("0x{}", "02".repeat(20));
        apply_block_assets(
            &mut tx,
            "assets-test",
            "mars-testnet",
            &b2,
            std::slice::from_ref(&r2),
        )
        .unwrap();
        assert_eq!(
            balance(&mut tx, &id, &alice),
            Some(("-10".into(), true, "10".into()))
        );
        let mut pruned = b1.clone();
        pruned.transactions = None;
        pruned.body_available = false;
        apply_block_assets(
            &mut tx,
            "assets-test",
            "mars-testnet",
            &pruned,
            std::slice::from_ref(&r1),
        )
        .unwrap();
        assert_eq!(
            balance(&mut tx, &id, &alice),
            Some(("90".into(), true, "0".into()))
        );
        assert_eq!(
            balance(&mut tx, &id, &bob),
            Some(("10".into(), true, "0".into()))
        );
        apply_block_assets(
            &mut tx,
            "assets-test",
            "mars-testnet",
            &b1,
            std::slice::from_ref(&r1),
        )
        .unwrap();
        apply_block_assets(&mut tx, "assets-test", "mars-testnet", &b2, &[r2]).unwrap();
        let asset = get_asset(&mut tx, "assets-test", "mars-testnet", &id).unwrap();
        assert_eq!(asset.transfer_count, 2);
        assert_eq!(asset.holder_count, 2);
        assert_eq!(asset.supply.as_deref(), Some("100"));
        assert!(asset.holder_balances.is_empty());
        assert!(
            asset_coverage(&mut tx, "assets-test", "mars-testnet", &id)
                .unwrap()
                .partial
        );
        let p = list_asset_transfers(
            &mut tx,
            "assets-test",
            "mars-testnet",
            &id,
            &PageRequest {
                limit: 1,
                cursor: None,
            },
        )
        .unwrap();
        assert_eq!(p.items[0].block_height, 2);
        let p2 = list_asset_transfers(
            &mut tx,
            "assets-test",
            "mars-testnet",
            &id,
            &PageRequest {
                limit: 1,
                cursor: p.next_cursor,
            },
        )
        .unwrap();
        assert_eq!(p2.items[0].block_height, 1);
        assert!(p2.next_cursor.is_none());
        assert_eq!(
            list_account_asset_transfers(
                &mut tx,
                "assets-test",
                "mars-testnet",
                &alice,
                &PageRequest::default()
            )
            .unwrap()
            .items
            .len(),
            2
        );
        assert_eq!(
            list_asset_holders(
                &mut tx,
                "assets-test",
                "mars-testnet",
                &id,
                &PageRequest::default()
            )
            .unwrap()
            .items
            .len(),
            2
        );
        assert_eq!(
            list_account_asset_holdings(
                &mut tx,
                "assets-test",
                "mars-testnet",
                &alice,
                &PageRequest::default()
            )
            .unwrap()
            .items[0]
                .amount,
            "90"
        );
        assert_eq!(
            rollback_block_assets(
                &mut tx,
                "assets-test",
                "mars-testnet",
                std::slice::from_ref(&b1.header.hash)
            )
            .unwrap_err()
            .code,
            NativeErrorCode::Conflict
        );
        rollback_block_assets(
            &mut tx,
            "assets-test",
            "mars-testnet",
            std::slice::from_ref(&b2.header.hash),
        )
        .unwrap();
        assert_eq!(
            balance(&mut tx, &id, &alice),
            Some(("100".into(), true, "0".into()))
        );
        assert!(balance(&mut tx, &id, &bob).is_none());
        rollback_block_assets(
            &mut tx,
            "assets-test",
            "mars-testnet",
            std::slice::from_ref(&b1.header.hash),
        )
        .unwrap();
        assert!(balance(&mut tx, &id, &alice).is_none());
        assert!(balance(&mut tx, "native:1:0", "native-alice").is_none());
        assert_eq!(
            get_asset(&mut tx, "assets-test", "mars-testnet", &id)
                .unwrap_err()
                .code,
            NativeErrorCode::NotFound
        );
        // Archived effects can be safely promoted, with one fresh delta each.
        apply_block_assets(&mut tx, "assets-test", "mars-testnet", &b1, &[r1]).unwrap();
        assert_eq!(
            get_asset(&mut tx, "assets-test", "mars-testnet", &id)
                .unwrap()
                .transfer_count,
            1
        );
        tx.rollback().unwrap();
    }

    #[test]
    #[ignore = "requires an explicit empty disposable local PostgreSQL database"]
    fn postgres_hash_order_import_groups_prefix_and_journals_only_recent_suffix() {
        let mut client = test_client();
        let mut tx = client.transaction().unwrap();
        setup(&mut tx);
        let mut t1 = transaction(1);
        t1.inputs = vec![coin("unseen", "5")];
        t1.outputs = vec![coin("alice", "100")];
        let mut t2 = transaction(2);
        t2.inputs = vec![coin("alice", "10")];
        t2.outputs = (0..140)
            .map(|i| coin(&format!("holder-{i:03}"), "1"))
            .collect();
        let b1 = block(1, 250, vec![t1]);
        let b2 = block(2, 1, vec![t2]);
        authoritative(&mut tx, &b1, "finalized");
        authoritative(&mut tx, &b2, "observed");
        // Deliberately stage hash order, the opposite of chronological order.
        stage_asset_import(
            &mut tx,
            "assets-test",
            "mars-testnet",
            &[b2.clone(), b1.clone()],
        )
        .unwrap();
        stage_asset_import(
            &mut tx,
            "assets-test",
            "mars-testnet",
            std::slice::from_ref(&b1),
        )
        .unwrap();
        let r1 = receipt(&b1, vec![log(1, 0, 1, 100)]);
        let r2 = receipt(&b2, vec![log(8, 1, 2, 10)]);
        stage_asset_import_receipt(&mut tx, "assets-test", "mars-testnet", &r2).unwrap();
        stage_asset_import_receipt(&mut tx, "assets-test", "mars-testnet", &r1).unwrap();
        assert!(balance(&mut tx, "native:1:0", "alice").is_none());
        assert_eq!(
            tx.query_one(
                "SELECT count(*) FROM explorer.nuls_service_api_asset_reconciliations",
                &[]
            )
            .unwrap()
            .get::<_, i64>(0),
            0
        );
        finalize_asset_import(&mut tx, "assets-test", "mars-testnet", 1).unwrap();
        assert_eq!(
            balance(&mut tx, "native:1:0", "alice"),
            Some(("90".into(), true, "0".into()))
        );
        assert_eq!(
            balance(&mut tx, "native:1:0", "unseen"),
            Some(("-5".into(), true, "5".into()))
        );
        let asset = get_asset(&mut tx, "assets-test", "mars-testnet", "native:1:0").unwrap();
        assert_eq!(asset.transfer_count, 143);
        assert_eq!(asset.holder_count, 141);
        assert!(asset.supply.is_none());
        assert_eq!(
            tx.query_one(
                "SELECT count(*) FROM explorer.nuls_service_api_asset_reconciliations",
                &[]
            )
            .unwrap()
            .get::<_, i64>(0),
            142
        );
        assert_eq!(tx.query_one("SELECT count(*) FROM explorer.nuls_service_api_asset_reconciliations WHERE block_hash=$1",
            &[&b1.header.hash]).unwrap().get::<_,i64>(0),0);
        // Replay finalization is a reset/group/fold, never another additive delta.
        finalize_asset_import(&mut tx, "assets-test", "mars-testnet", 1).unwrap();
        assert_eq!(balance(&mut tx, "native:1:0", "alice").unwrap().0, "90");
        rollback_block_assets(
            &mut tx,
            "assets-test",
            "mars-testnet",
            std::slice::from_ref(&b2.header.hash),
        )
        .unwrap();
        assert_eq!(balance(&mut tx, "native:1:0", "alice").unwrap().0, "100");
        assert!(balance(&mut tx, "native:1:0", "holder-000").is_none());
        assert_eq!(
            get_asset(&mut tx, "assets-test", "mars-testnet", "native:1:0")
                .unwrap()
                .transfer_count,
            2
        );
        assert_eq!(
            rollback_block_assets(
                &mut tx,
                "assets-test",
                "mars-testnet",
                std::slice::from_ref(&b1.header.hash)
            )
            .unwrap_err()
            .code,
            NativeErrorCode::Conflict
        );
        tx.rollback().unwrap();
    }

    #[test]
    #[ignore = "requires an explicit empty disposable local PostgreSQL database"]
    fn postgres_exact_uint256_metadata_event_supply_nfts_and_namespace_isolation() {
        let mut client = test_client();
        let mut tx = client.transaction().unwrap();
        setup(&mut tx);
        let maximum =
            "115792089237316195423570985008687907853269984665640564039457584007913129639935";
        let mut t = transaction(1);
        t.outputs = vec![coin("rich", maximum)];
        let b1 = block(1, 11, vec![t]);
        let b2 = block(2, 12, vec![transaction(2)]);
        let b3 = block(3, 13, vec![transaction(3)]);
        authoritative(&mut tx, &b1, "observed");
        authoritative(&mut tx, &b2, "observed");
        authoritative(&mut tx, &b3, "observed");
        assert_eq!(
            upsert_native_asset(&mut tx, "assets-test", "mars-testnet", 1, "NULS", 8).unwrap(),
            "native:1:0"
        );
        let mut mint = log(1, 0, 1, 0);
        mint.data_hex = "ff".repeat(32);
        apply_block_assets(
            &mut tx,
            "assets-test",
            "mars-testnet",
            &b1,
            &[receipt(&b1, vec![mint])],
        )
        .unwrap();
        assert_eq!(balance(&mut tx, "native:1:0", "rich").unwrap().0, maximum);
        let id = format!("erc20:0x{}", "ab".repeat(20));
        let mut declared = get_asset(&mut tx, "assets-test", "mars-testnet", &id).unwrap();
        declared.supply = Some("999".into());
        declared.metadata_supply = Some("999".into());
        upsert_seed_metadata(&mut tx, "assets-test", "mars-testnet", &declared).unwrap();
        let a = get_asset(&mut tx, "assets-test", "mars-testnet", &id).unwrap();
        assert_eq!(a.supply.as_deref(), Some(maximum));
        assert!(a.metadata_supply.is_none());
        update_erc20_metadata(
            &mut tx,
            "assets-test",
            "mars-testnet",
            a.contract.as_deref().unwrap(),
            Some("Runtime name".into()),
            Some("RT".into()),
            Some(18),
            Some("777".into()),
        )
        .unwrap();
        upsert_seed_metadata(&mut tx, "assets-test", "mars-testnet", &declared).unwrap();
        let a = get_asset(&mut tx, "assets-test", "mars-testnet", &id).unwrap();
        assert_eq!(a.supply.as_deref(), Some(maximum));
        assert_eq!(a.metadata_supply.as_deref(), Some("777"));
        assert!(
            erc20_metadata_candidates(&mut tx, "assets-test", "mars-testnet")
                .unwrap()
                .is_empty()
        );
        let mut nft1 = log(3, 0, 1, 0);
        nft1.data_hex.clear();
        nft1.topics.push(format!("{:064x}", 1));
        let mut nft_max = nft1.clone();
        nft_max.log_index = 7;
        nft_max.topics[3] = "ff".repeat(32);
        apply_block_assets(
            &mut tx,
            "assets-test",
            "mars-testnet",
            &b2,
            &[receipt(&b2, vec![nft_max, nft1.clone()])],
        )
        .unwrap();
        let first = list_nfts(
            &mut tx,
            "assets-test",
            "mars-testnet",
            &PageRequest {
                limit: 1,
                cursor: None,
            },
        )
        .unwrap();
        assert_eq!(first.items.len(), 1);
        let first_id = first.items[0].id.clone();
        let second = list_nfts(
            &mut tx,
            "assets-test",
            "mars-testnet",
            &PageRequest {
                limit: 1,
                cursor: first.next_cursor,
            },
        )
        .unwrap();
        assert_eq!(second.items.len(), 1);
        assert_ne!(first_id, second.items[0].id);
        assert!(second.next_cursor.is_none());
        let contract = first.items[0].contract.clone();
        let nft_id = format!("nft:{contract}:1");
        assert_eq!(
            get_nft(&mut tx, "assets-test", "mars-testnet", &nft_id)
                .unwrap()
                .mint_hash,
            b2.transaction_hashes[0]
        );
        let mut moved = log(0, 1, 2, 0);
        moved.data_hex.clear();
        moved.topics.push(format!("{:064x}", 1));
        let mut burned = log(1, 1, 0, 0);
        burned.data_hex.clear();
        burned.topics.push("ff".repeat(32));
        apply_block_assets(
            &mut tx,
            "assets-test",
            "mars-testnet",
            &b3,
            &[receipt(&b3, vec![burned, moved])],
        )
        .unwrap();
        assert_eq!(
            get_nft(&mut tx, "assets-test", "mars-testnet", &nft_id)
                .unwrap()
                .owner,
            format!("0x{}", "02".repeat(20))
        );
        assert_eq!(
            get_asset(
                &mut tx,
                "assets-test",
                "mars-testnet",
                &format!("nft:{contract}:{maximum}")
            )
            .unwrap()
            .supply
            .as_deref(),
            Some("0")
        );
        assert_eq!(
            list_nft_transfers(
                &mut tx,
                "assets-test",
                "mars-testnet",
                &nft_id,
                &PageRequest::default()
            )
            .unwrap()
            .items
            .len(),
            2
        );
        assert!(list_erc20s(
            &mut tx,
            "different",
            "mars-testnet",
            &PageRequest::default()
        )
        .unwrap()
        .items
        .is_empty());
        assert!(list_nfts(
            &mut tx,
            "assets-test",
            "another-chain",
            &PageRequest::default()
        )
        .unwrap()
        .items
        .is_empty());
        assert_eq!(
            list_assets(
                &mut tx,
                "assets-test",
                "mars-testnet",
                &PageRequest::default()
            )
            .unwrap()
            .items[0]
                .symbol,
            "NULS"
        );
        rollback_block_assets(&mut tx, "assets-test", "mars-testnet", &[b3.header.hash]).unwrap();
        assert_eq!(
            get_nft(&mut tx, "assets-test", "mars-testnet", &nft_id)
                .unwrap()
                .owner,
            format!("0x{}", "01".repeat(20))
        );
        tx.rollback().unwrap();
    }

    #[test]
    #[ignore = "requires an explicit empty disposable local PostgreSQL database"]
    fn postgres_separate_transaction_stream_copies_native_once_with_real_positions() {
        let mut client = test_client();
        let mut tx = client.transaction().unwrap();
        setup(&mut tx);
        stage_asset_import_transactions(&mut tx, "assets-test", "mars-testnet", &[]).unwrap();
        assert_eq!(
            tx.query_one("SELECT count(*) FROM explorer.nuls_service_api_assets", &[])
                .unwrap()
                .get::<_, i64>(0),
            0
        );

        let mut funded = transaction(1);
        funded.outputs = vec![coin("alice", "100")];
        let mut opening = transaction(2);
        opening.inputs = vec![coin("unseen", "5")];
        opening.outputs = vec![coin("bob", "5")];
        let evm = transaction(3);
        let mut recent = transaction(4);
        recent.inputs = vec![coin("alice", "10")];
        recent.outputs = (0..140)
            .map(|i| coin(&format!("holder-{i:03}"), "1"))
            .collect();
        let mut text = transaction(5);
        let escaped_address = "COPY-test-\t-\\-\n";
        text.outputs = vec![coin(escaped_address, "1")];
        let mut custom = transaction(6);
        custom.vm_type = Some("move".into());
        custom.contract_input = Some("unverified-fixture-input".into());
        custom.outputs = vec![coin("carol", "7")];
        let prefix = block(10, 250, vec![funded, opening, evm]);
        let suffix = block(11, 1, vec![recent, text, custom]);
        // No serialized block bodies or core-002 payload columns exist in
        // this fixture: the helper must use only canonical inclusion context.
        authoritative(&mut tx, &prefix, "finalized");
        authoritative(&mut tx, &suffix, "observed");
        let mut mint = receipt(&prefix, vec![log(9, 0, 1, 100)]);
        mint.transaction_hash = prefix.transaction_hashes[2].clone();
        mint.transaction_index = 2;
        let mut custom_receipt = receipt(&suffix, vec![log(1, 0, 1, 999)]);
        custom_receipt.transaction_hash = suffix.transaction_hashes[2].clone();
        custom_receipt.transaction_index = 2;

        let indexed = |block: &BlockView, position: usize, receipt: Option<ReceiptView>| {
            let mut transaction = block.transactions.as_ref().unwrap()[position].clone();
            transaction.block_hash = Some(block.header.hash.clone());
            transaction.block_height = Some(block.header.height);
            IndexedTransaction {
                chain_key: "mars-testnet".into(),
                transaction,
                canonical: true,
                receipt,
            }
        };
        let evm = indexed(&prefix, 2, Some(mint));
        let transactions = vec![
            indexed(&suffix, 1, None),
            evm.clone(),
            indexed(&prefix, 1, None),
            indexed(&suffix, 0, None),
            indexed(&prefix, 0, None),
            indexed(&suffix, 2, Some(custom_receipt)),
            IndexedTransaction {
                chain_key: "mars-testnet".into(),
                transaction: transaction(7),
                canonical: false,
                receipt: None,
            },
        ];
        stage_asset_import_transactions(&mut tx, "assets-test", "mars-testnet", &transactions)
            .unwrap();
        // One complete native COPY buffer, despite nonchronological source
        // order, includes both SQL NULL endpoints and arbitrary escaped TEXT.
        assert_eq!(
            tx.query_one(
                "SELECT count(*) FROM pg_temp.nuls_service_api_native_asset_import_stage",
                &[]
            )
            .unwrap()
            .get::<_, i64>(0),
            146
        );
        assert_eq!(
            tx.query_one(
                "SELECT count(*) FROM explorer.nuls_service_api_asset_effects",
                &[]
            )
            .unwrap()
            .get::<_, i64>(0),
            147
        );
        assert_eq!(
            tx.query_one(
                "SELECT count(*) FROM explorer.nuls_service_api_asset_effects WHERE applied",
                &[]
            )
            .unwrap()
            .get::<_, i64>(0),
            0
        );
        assert_eq!(
            tx.query_one(
                "SELECT count(*) FROM explorer.nuls_service_api_asset_balances",
                &[]
            )
            .unwrap()
            .get::<_, i64>(0),
            0
        );
        assert_eq!(
            tx.query_one(
                "SELECT count(*) FROM explorer.nuls_service_api_asset_reconciliations",
                &[]
            )
            .unwrap()
            .get::<_, i64>(0),
            0
        );
        assert_eq!(
            tx.query_one(
                "SELECT sum(effect_count)::text FROM explorer.nuls_service_api_assets",
                &[]
            )
            .unwrap()
            .get::<_, String>(0),
            "0"
        );
        assert_eq!(tx.query_one("SELECT count(*) FROM explorer.nuls_service_api_asset_effects e
            JOIN explorer.nuls_service_api_transaction_inclusions i USING(deployment_namespace,chain_key,block_hash,transaction_hash)
            JOIN explorer.nuls_service_api_blocks b ON b.deployment_namespace=e.deployment_namespace AND b.chain_key=e.chain_key AND b.hash=e.block_hash
            WHERE e.transaction_index<>i.transaction_index OR e.height<>b.height", &[]).unwrap().get::<_,i64>(0), 0);
        assert_eq!(tx.query_one("SELECT transaction_index FROM explorer.nuls_service_api_asset_effects WHERE source='receipt_log'", &[]).unwrap().get::<_,i32>(0), 2);
        assert_eq!(
            tx.query_one(
                "SELECT count(*) FROM explorer.nuls_service_api_asset_effects WHERE to_address=$1",
                &[&escaped_address]
            )
            .unwrap()
            .get::<_, i64>(0),
            1
        );

        // Reusing the transaction-local COPY buffer and importing the same
        // batch again is idempotent. An archived receipt cannot be promoted.
        stage_asset_import_transactions(&mut tx, "assets-test", "mars-testnet", &transactions)
            .unwrap();
        let mut archived = evm.clone();
        archived.canonical = false;
        archived.receipt.as_mut().unwrap().logs[0].data_hex = format!("{:064x}", 999);
        stage_asset_import_transactions(&mut tx, "assets-test", "mars-testnet", &[archived])
            .unwrap();
        assert_eq!(
            tx.query_one(
                "SELECT count(*) FROM explorer.nuls_service_api_asset_effects",
                &[]
            )
            .unwrap()
            .get::<_, i64>(0),
            147
        );

        assert_eq!(
            stage_asset_import_transactions(
                &mut tx,
                "assets-test",
                "mars-testnet",
                &vec![evm.clone(); 1025]
            )
            .unwrap_err()
            .code,
            NativeErrorCode::InvalidParams
        );
        assert_eq!(
            stage_asset_import_transactions(
                &mut tx,
                "assets-test",
                "mars-testnet",
                &[evm.clone(), evm.clone()]
            )
            .unwrap_err()
            .code,
            NativeErrorCode::InvalidParams
        );
        let mut wrong_chain = evm.clone();
        wrong_chain.chain_key = "other-chain".into();
        assert_eq!(
            stage_asset_import_transactions(&mut tx, "assets-test", "mars-testnet", &[wrong_chain])
                .unwrap_err()
                .code,
            NativeErrorCode::InvalidParams
        );
        let missing = IndexedTransaction {
            chain_key: "mars-testnet".into(),
            transaction: transaction(8),
            canonical: true,
            receipt: None,
        };
        assert_eq!(
            stage_asset_import_transactions(&mut tx, "assets-test", "mars-testnet", &[missing])
                .unwrap_err()
                .code,
            NativeErrorCode::Conflict
        );
        let mut wrong_position = evm.clone();
        wrong_position.receipt.as_mut().unwrap().transaction_index = 0;
        assert_eq!(
            stage_asset_import_transactions(
                &mut tx,
                "assets-test",
                "mars-testnet",
                &[wrong_position]
            )
            .unwrap_err()
            .code,
            NativeErrorCode::Conflict
        );
        let mut wrong_fork = evm.clone();
        wrong_fork.transaction.block_hash = Some(canonical_hash(0xee));
        assert_eq!(
            stage_asset_import_transactions(&mut tx, "assets-test", "mars-testnet", &[wrong_fork])
                .unwrap_err()
                .code,
            NativeErrorCode::Conflict
        );
        let mut changed_coin = transactions[0].clone();
        changed_coin.transaction.outputs[0].amount = "2".into();
        assert_eq!(
            stage_asset_import_transactions(
                &mut tx,
                "assets-test",
                "mars-testnet",
                &[changed_coin]
            )
            .unwrap_err()
            .code,
            NativeErrorCode::Conflict
        );
        assert_eq!(tx.query_one("SELECT amount::text FROM explorer.nuls_service_api_asset_effects WHERE to_address=$1", &[&escaped_address]).unwrap().get::<_,String>(0), "1");

        // The normal grouped-prefix finalizer can consume these staged rows
        // directly; only suffix effects get journals, all with real positions.
        finalize_asset_import(&mut tx, "assets-test", "mars-testnet", 10).unwrap();
        assert_eq!(balance(&mut tx, "native:1:0", "alice").unwrap().0, "90");
        assert_eq!(balance(&mut tx, "native:1:0", "unseen").unwrap().2, "5");
        assert_eq!(
            balance(&mut tx, "native:1:0", escaped_address).unwrap().0,
            "1"
        );
        assert_eq!(
            get_asset(&mut tx, "assets-test", "mars-testnet", "native:1:0")
                .unwrap()
                .transfer_count,
            146
        );
        assert_eq!(
            tx.query_one(
                "SELECT count(*) FROM explorer.nuls_service_api_asset_reconciliations",
                &[]
            )
            .unwrap()
            .get::<_, i64>(0),
            143
        );
        let token = format!("erc20:0x{}", "ab".repeat(20));
        assert_eq!(
            get_asset(&mut tx, "assets-test", "mars-testnet", &token)
                .unwrap()
                .supply
                .as_deref(),
            Some("100")
        );
        rollback_block_assets(
            &mut tx,
            "assets-test",
            "mars-testnet",
            &[suffix.header.hash],
        )
        .unwrap();
        assert_eq!(balance(&mut tx, "native:1:0", "alice").unwrap().0, "100");
        assert!(balance(&mut tx, "native:1:0", escaped_address).is_none());
        tx.rollback().unwrap();
        assert!(client
            .query_one(
                "SELECT to_regclass('pg_temp.nuls_service_api_native_asset_import_stage')::text",
                &[]
            )
            .unwrap()
            .get::<_, Option<String>>(0)
            .is_none());
    }

    fn native_prefix_publication_fixture(tx: &mut postgres::Transaction<'_>) {
        setup(tx);
        for suffix in 0..3 {
            let asset = blank_asset(format!("native:1:{suffix}"), "native", "NATIVE", None, None);
            ensure_asset(tx, "assets-test", "mars-testnet", &asset, &None).unwrap();
        }
        let first = block(1, 11, vec![transaction(1), transaction(2)]);
        let second = block(2, 12, vec![transaction(3), transaction(4)]);
        let tenth = block(10, 15, vec![transaction(7), transaction(8)]);
        let recent = block(11, 13, vec![transaction(5)]);
        authoritative(tx, &first, "finalized");
        authoritative(tx, &second, "finalized");
        authoritative(tx, &tenth, "finalized");
        authoritative(tx, &recent, "observed");
        // Reverse physical insertion order, while the helper must use the
        // numeric height/index/ordinal keyset and all four effect PK columns.
        for suffix in (0..3).rev() {
            let asset = format!("native:1:{suffix}");
            tx.execute("INSERT INTO explorer.nuls_service_api_asset_effects
                (deployment_namespace,chain_key,asset_id,block_hash,transaction_hash,height,transaction_index,
                 effect_index,log_index,source,kind,amount,from_address,to_address,canonical,applied)
                SELECT 'assets-test','mars-testnet',$1,
                    CASE WHEN g<=200 THEN $2 WHEN g<=400 THEN $3 ELSE $8 END,
                    CASE WHEN g<=200 AND g%2=0 THEN $4 WHEN g<=200 THEN $5
                         WHEN g<=400 AND g%2=0 THEN $6 WHEN g<=400 THEN $7
                         WHEN g%2=0 THEN $9 ELSE $10 END,
                    CASE WHEN g<=200 THEN 1 WHEN g<=400 THEN 2 ELSE 10 END,(g%2)::int,
                    (g-1)/2,(g-1)/2,'Native_coin',
                    CASE WHEN g%2=0 THEN 'native_debit' ELSE 'native_credit' END,1,
                    CASE WHEN g%2=0 THEN 'fixture-input' ELSE NULL END,
                    CASE WHEN g%2=0 THEN NULL ELSE 'fixture-output' END,true,false
                FROM generate_series(1,700) g ORDER BY g DESC",
                &[&asset,&first.header.hash,&second.header.hash,&first.transaction_hashes[0],&first.transaction_hashes[1],
                  &second.transaction_hashes[0],&second.transaction_hashes[1],&tenth.header.hash,
                  &tenth.transaction_hashes[0],&tenth.transaction_hashes[1]]).unwrap();
        }
        let fork = canonical_hash(14);
        let fork_tx = canonical_hash(6);
        tx.execute("INSERT INTO explorer.nuls_service_api_blocks
            (deployment_namespace,chain_key,hash,height,parent_hash,state_root,merkle_root,block_time,
             transaction_count,canonical,finality,source_api_version)
            VALUES('assets-test','mars-testnet',$1,1,$2,$2,$2,0,1,false,'observed','v1')",
            &[&fork,&canonical_hash(0)]).unwrap();
        tx.execute("INSERT INTO explorer.nuls_service_api_transactions
            (deployment_namespace,chain_key,hash,transaction_type,transaction_time,size_bytes,source_api_version)
            VALUES('assets-test','mars-testnet',$1,2,0,0,'v1')",&[&fork_tx]).unwrap();
        tx.execute("INSERT INTO explorer.nuls_service_api_transaction_inclusions
            (deployment_namespace,chain_key,block_hash,transaction_hash,transaction_index,canonical,availability)
            VALUES('assets-test','mars-testnet',$1,$2,0,false,'available')",&[&fork,&fork_tx]).unwrap();
        // Fork, non-native receipt, verified-fixture, beyond-cut, and already
        // applied records share genuine FK facts and must stay untouched.
        for (block_hash, transaction_hash, height, ordinal, source, canonical, applied) in [
            (fork, fork_tx, 1, "9000", "Native_coin", false, false),
            (
                first.header.hash.clone(),
                first.transaction_hashes[0].clone(),
                1,
                "9001",
                "receipt_log",
                true,
                false,
            ),
            (
                first.header.hash.clone(),
                first.transaction_hashes[0].clone(),
                1,
                "9002",
                "verifiedfixture",
                true,
                false,
            ),
            (
                recent.header.hash.clone(),
                recent.transaction_hashes[0].clone(),
                11,
                "9003",
                "Native_coin",
                true,
                false,
            ),
            (
                first.header.hash.clone(),
                first.transaction_hashes[0].clone(),
                1,
                "9004",
                "Native_coin",
                true,
                true,
            ),
        ] {
            tx.execute("INSERT INTO explorer.nuls_service_api_asset_effects
                (deployment_namespace,chain_key,asset_id,block_hash,transaction_hash,height,transaction_index,
                 effect_index,log_index,source,kind,amount,to_address,canonical,applied)
                VALUES('assets-test','mars-testnet','native:1:0',$1,$2,$3::int,0,$4::text::numeric,
                    $4::text::numeric,$5,'native_credit',1,'excluded',$6,$7)",
                &[&block_hash,&transaction_hash,&height,&ordinal,&source,&canonical,&applied]).unwrap();
        }
        for (namespace, chain, chain_id) in [
            ("other-test", "mars-testnet", 1),
            ("assets-test", "other-chain", 2),
        ] {
            tx.execute("INSERT INTO explorer.nuls_service_api_chains
                (deployment_namespace,chain_key,manifest_fingerprint,adapter_id,expected_chain_id,finality_policy,capabilities,status)
                VALUES($1,$2,'test','test',$3,'{}','{}','active')",&[&namespace,&chain,&chain_id]).unwrap();
            tx.execute("INSERT INTO explorer.nuls_service_api_assets
                (deployment_namespace,chain_key,asset_id,kind,standard,metadata_payload)
                SELECT $1,$2,asset_id,kind,standard,metadata_payload FROM explorer.nuls_service_api_assets
                WHERE deployment_namespace='assets-test' AND chain_key='mars-testnet' AND asset_id='native:1:0'",
                &[&namespace,&chain]).unwrap();
            tx.execute("INSERT INTO explorer.nuls_service_api_blocks
                (deployment_namespace,chain_key,hash,height,parent_hash,state_root,merkle_root,block_time,
                 transaction_count,canonical,finality,source_api_version)
                VALUES($1,$2,$3,1,$4,$4,$4,0,1,true,'finalized','v1')",
                &[&namespace,&chain,&first.header.hash,&canonical_hash(0)]).unwrap();
            tx.execute("INSERT INTO explorer.nuls_service_api_transactions
                (deployment_namespace,chain_key,hash,transaction_type,transaction_time,size_bytes,source_api_version)
                VALUES($1,$2,$3,2,0,0,'v1')",&[&namespace,&chain,&first.transaction_hashes[0]]).unwrap();
            tx.execute("INSERT INTO explorer.nuls_service_api_transaction_inclusions
                (deployment_namespace,chain_key,block_hash,transaction_hash,transaction_index,canonical,availability)
                VALUES($1,$2,$3,$4,0,true,'available')",
                &[&namespace,&chain,&first.header.hash,&first.transaction_hashes[0]]).unwrap();
            tx.execute("INSERT INTO explorer.nuls_service_api_asset_effects
                (deployment_namespace,chain_key,asset_id,block_hash,transaction_hash,height,transaction_index,
                 effect_index,log_index,source,kind,amount,to_address,canonical,applied)
                VALUES($1,$2,'native:1:0',$3,$4,1,0,9005,9005,'Native_coin','native_credit',1,'other-scope',true,false)",
                &[&namespace,&chain,&first.header.hash,&first.transaction_hashes[0]]).unwrap();
        }
        tx.execute(
            "INSERT INTO explorer.nuls_service_api_asset_balances
            (deployment_namespace,chain_key,asset_id,address,amount,incomplete)
            VALUES('assets-test','mars-testnet','native:1:0','rollback-sentinel',-3,true)",
            &[],
        )
        .unwrap();
        // Transition tables see real UPDATE statements, not mocked batches.
        // Every audit object is test-only and is rolled back with the fixture.
        tx.batch_execute("CREATE TEMP TABLE native_prefix_batch_audit
                (batch_number BIGSERIAL,rows_updated INTEGER NOT NULL) ON COMMIT DROP;
            CREATE FUNCTION pg_temp.record_native_prefix_batch() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                INSERT INTO pg_temp.native_prefix_batch_audit(rows_updated) SELECT count(*) FROM published_flags;
                RETURN NULL;
            END $$;
            CREATE TRIGGER native_prefix_batch_audit AFTER UPDATE ON explorer.nuls_service_api_asset_effects
                REFERENCING NEW TABLE AS published_flags FOR EACH STATEMENT
                EXECUTE FUNCTION pg_temp.record_native_prefix_batch();").unwrap();
    }

    fn prefix_flag_snapshot(
        tx: &mut postgres::Transaction<'_>,
    ) -> Vec<(String, String, String, String, String, bool)> {
        tx.query("SELECT deployment_namespace,chain_key,asset_id,block_hash,
                transaction_hash||':'||effect_index::text,applied FROM explorer.nuls_service_api_asset_effects
            ORDER BY deployment_namespace,chain_key,asset_id,block_hash,transaction_hash,effect_index",&[]).unwrap()
            .into_iter().map(|r|(r.get(0),r.get(1),r.get(2),r.get(3),r.get(4),r.get(5))).collect()
    }

    #[test]
    #[ignore = "requires an explicit empty disposable local PostgreSQL database"]
    fn postgres_publish_native_prefix_multiple_keyset_batches_scope_and_idempotence() {
        let mut client = test_client();
        let mut tx = client.transaction().unwrap();
        native_prefix_publication_fixture(&mut tx);
        let excluded=tx.query("SELECT deployment_namespace,chain_key,asset_id,block_hash,transaction_hash,effect_index::text,applied
            FROM explorer.nuls_service_api_asset_effects WHERE effect_index>=9000
            ORDER BY deployment_namespace,chain_key,effect_index",&[]).unwrap().iter().map(|r|
                (r.get::<_,String>(0),r.get::<_,String>(1),r.get::<_,String>(2),r.get::<_,String>(3),
                 r.get::<_,String>(4),r.get::<_,String>(5),r.get::<_,bool>(6))).collect::<Vec<_>>();
        publish_native_import_prefix(&mut tx, "assets-test", "mars-testnet", "10").unwrap();
        let batches = tx
            .query(
                "SELECT rows_updated FROM pg_temp.native_prefix_batch_audit ORDER BY batch_number",
                &[],
            )
            .unwrap()
            .iter()
            .map(|r| r.get::<_, i32>(0))
            .collect::<Vec<_>>();
        assert_eq!(batches, vec![1024, 1024, 52]);
        let counts=tx.query("SELECT asset_id,count(*) FROM explorer.nuls_service_api_asset_effects
            WHERE deployment_namespace='assets-test' AND chain_key='mars-testnet' AND effect_index<9000 AND applied
            GROUP BY asset_id ORDER BY asset_id",&[]).unwrap().iter().map(|r|(r.get::<_,String>(0),r.get::<_,i64>(1))).collect::<Vec<_>>();
        assert_eq!(
            counts,
            vec![
                ("native:1:0".into(), 700),
                ("native:1:1".into(), 700),
                ("native:1:2".into(), 700)
            ]
        );
        let actual=tx.query("SELECT deployment_namespace,chain_key,asset_id,block_hash,transaction_hash,effect_index::text,applied
            FROM explorer.nuls_service_api_asset_effects WHERE effect_index>=9000
            ORDER BY deployment_namespace,chain_key,effect_index",&[]).unwrap().iter().map(|r|
                (r.get::<_,String>(0),r.get::<_,String>(1),r.get::<_,String>(2),r.get::<_,String>(3),
                 r.get::<_,String>(4),r.get::<_,String>(5),r.get::<_,bool>(6))).collect::<Vec<_>>();
        assert_eq!(actual, excluded);
        let once = prefix_flag_snapshot(&mut tx);
        publish_native_import_prefix(&mut tx, "assets-test", "mars-testnet", "10").unwrap();
        assert_eq!(prefix_flag_snapshot(&mut tx), once);
        assert_eq!(
            tx.query_one(
                "SELECT count(*) FROM pg_temp.native_prefix_batch_audit",
                &[]
            )
            .unwrap()
            .get::<_, i64>(0),
            3
        );
        assert_eq!(
            balance(&mut tx, "native:1:0", "rollback-sentinel"),
            Some(("-3".into(), true, "3".into()))
        );
        assert_eq!(
            tx.query_one(
                "SELECT count(*) FROM explorer.nuls_service_api_asset_reconciliations",
                &[]
            )
            .unwrap()
            .get::<_, i64>(0),
            0
        );
        assert_eq!(
            tx.query_one(
                "SELECT sum(effect_count)::text FROM explorer.nuls_service_api_assets",
                &[]
            )
            .unwrap()
            .get::<_, String>(0),
            "0"
        );
        assert_eq!(
            tx.query_one(
                "SELECT publication_state FROM explorer.nuls_service_api_chain_sync_state
            WHERE deployment_namespace='assets-test' AND chain_key='mars-testnet'",
                &[]
            )
            .unwrap()
            .get::<_, String>(0),
            "recovering"
        );
        tx.rollback().unwrap();
    }

    fn prefix_publication_failed_batch_rolls_back(skip_row: bool) {
        let mut client = test_client();
        let mut tx = client.transaction().unwrap();
        native_prefix_publication_fixture(&mut tx);
        let before = prefix_flag_snapshot(&mut tx);
        tx.batch_execute("CREATE TEMP SEQUENCE native_prefix_fault_seen START 1;
            CREATE FUNCTION pg_temp.inject_native_prefix_fault() RETURNS trigger LANGUAGE plpgsql AS $$
            DECLARE skip_row BOOLEAN;
            BEGIN
                skip_row := TG_ARGV[0]::boolean;
                IF NEW.applied AND NOT OLD.applied
                    AND EXISTS(SELECT 1 FROM pg_temp.native_prefix_batch_audit WHERE rows_updated=1024)
                    AND NOT (SELECT is_called FROM pg_temp.native_prefix_fault_seen) THEN
                    PERFORM nextval('pg_temp.native_prefix_fault_seen');
                    IF skip_row THEN RETURN NULL; END IF;
                    RAISE EXCEPTION 'injected native prefix failure after completed 1024-row batch';
                END IF;
                RETURN NEW;
            END $$;").unwrap();
        tx.batch_execute(if skip_row {
            "CREATE TRIGGER native_prefix_fault BEFORE UPDATE OF applied ON explorer.nuls_service_api_asset_effects
             FOR EACH ROW EXECUTE FUNCTION pg_temp.inject_native_prefix_fault('true');"
        } else {
            "CREATE TRIGGER native_prefix_fault BEFORE UPDATE OF applied ON explorer.nuls_service_api_asset_effects
             FOR EACH ROW EXECUTE FUNCTION pg_temp.inject_native_prefix_fault('false');"
        }).unwrap();
        {
            // Real PG savepoint contains the entire caller operation, never
            // per-batch commits. Sequence nextval survives rollback so the test
            // proves the injected fault occurred AFTER a completed first batch.
            let mut caller = tx.transaction().unwrap();
            caller.execute("UPDATE explorer.nuls_service_api_assets SET effect_count=123,transfer_count=123,supply=123
                WHERE deployment_namespace='assets-test' AND chain_key='mars-testnet'",&[]).unwrap();
            caller
                .execute(
                    "UPDATE explorer.nuls_service_api_asset_balances SET amount=6
                WHERE deployment_namespace='assets-test' AND chain_key='mars-testnet'",
                    &[],
                )
                .unwrap();
            caller
                .execute(
                    "UPDATE explorer.nuls_service_api_chain_sync_state SET writer_epoch=99
                WHERE deployment_namespace='assets-test' AND chain_key='mars-testnet'",
                    &[],
                )
                .unwrap();
            let error =
                publish_native_import_prefix(&mut caller, "assets-test", "mars-testnet", "10")
                    .unwrap_err();
            assert_eq!(
                error.code,
                if skip_row {
                    NativeErrorCode::Conflict
                } else {
                    NativeErrorCode::Unavailable
                }
            );
            if skip_row {
                let batches=caller.query("SELECT rows_updated FROM pg_temp.native_prefix_batch_audit ORDER BY batch_number",&[]).unwrap()
                    .iter().map(|r|r.get::<_,i32>(0)).collect::<Vec<_>>();
                assert_eq!(batches, vec![1024, 1023]);
            }
            caller.rollback().unwrap();
        }
        assert!(tx
            .query_one(
                "SELECT is_called FROM pg_temp.native_prefix_fault_seen",
                &[]
            )
            .unwrap()
            .get::<_, bool>(0));
        assert_eq!(prefix_flag_snapshot(&mut tx), before);
        assert_eq!(
            balance(&mut tx, "native:1:0", "rollback-sentinel"),
            Some(("-3".into(), true, "3".into()))
        );
        assert_eq!(
            tx.query_one(
                "SELECT sum(effect_count)::text FROM explorer.nuls_service_api_assets",
                &[]
            )
            .unwrap()
            .get::<_, String>(0),
            "0"
        );
        assert_eq!(
            tx.query_one(
                "SELECT sum(transfer_count)::text FROM explorer.nuls_service_api_assets",
                &[]
            )
            .unwrap()
            .get::<_, String>(0),
            "0"
        );
        assert_eq!(
            tx.query_one(
                "SELECT sum(supply)::text FROM explorer.nuls_service_api_assets",
                &[]
            )
            .unwrap()
            .get::<_, String>(0),
            "0"
        );
        let state=tx.query_one("SELECT publication_state,writer_epoch FROM explorer.nuls_service_api_chain_sync_state
            WHERE deployment_namespace='assets-test' AND chain_key='mars-testnet'",&[]).unwrap();
        assert_eq!(state.get::<_, String>(0), "recovering");
        assert_eq!(state.get::<_, i64>(1), 0);
        assert_eq!(
            tx.query_one(
                "SELECT count(*) FROM pg_temp.native_prefix_batch_audit",
                &[]
            )
            .unwrap()
            .get::<_, i64>(0),
            0
        );
        tx.rollback().unwrap();
    }

    #[test]
    #[ignore = "requires an explicit empty disposable local PostgreSQL database"]
    fn postgres_publish_native_prefix_second_batch_failure_rolls_back_all_caller_work() {
        prefix_publication_failed_batch_rolls_back(false);
    }

    #[test]
    #[ignore = "requires an explicit empty disposable local PostgreSQL database"]
    fn postgres_publish_native_prefix_second_batch_count_mismatch_is_rejected_and_rolled_back() {
        prefix_publication_failed_batch_rolls_back(true);
    }

    #[test]
    #[ignore = "requires an explicit empty disposable local PostgreSQL database"]
    fn postgres_numeric_height_and_effect_order_transfer_pages_and_finalized_suffix() {
        let mut client = test_client();
        let mut tx = client.transaction().unwrap();
        setup(&mut tx);
        let first = block(1, 21, vec![transaction(21)]);
        let ninth = block(9, 22, vec![transaction(22)]);
        let tenth = block(10, 23, vec![transaction(23)]);
        let hundredth = block(100, 24, vec![transaction(24)]);
        authoritative(&mut tx, &first, "finalized");
        for block in [&ninth, &tenth, &hundredth] {
            authoritative(&mut tx, block, "observed");
        }
        let nft_log = |ordinal, from, to| {
            let mut entry = log(ordinal, from, to, 0);
            entry.data_hex.clear();
            entry.topics.push(format!("{:064x}", 1));
            entry
        };
        let receipts = [
            receipt(&first, vec![log(0, 0, 1, 100), nft_log(1, 0, 1)]),
            // Numeric ordinals 2 then 10 are causal: B gets funds before
            // spending. Text sort of stored effect indexes 5/21 reverses them.
            receipt(
                &ninth,
                vec![log(10, 2, 3, 3), log(2, 1, 2, 10), nft_log(11, 1, 2)],
            ),
            receipt(&tenth, vec![log(5, 2, 1, 2), nft_log(6, 2, 3)]),
            receipt(&hundredth, vec![log(7, 3, 2, 1), nft_log(8, 3, 1)]),
        ];
        // Receipt-first hash order cannot dictate projection order.
        for index in [3, 1, 0, 2] {
            stage_asset_import_receipt(&mut tx, "assets-test", "mars-testnet", &receipts[index])
                .unwrap();
        }
        finalize_asset_import(&mut tx, "assets-test", "mars-testnet", 1).unwrap();
        let id = format!("erc20:0x{}", "ab".repeat(20));
        let alice = format!("0x{}", "01".repeat(20));
        let bob = format!("0x{}", "02".repeat(20));
        let carol = format!("0x{}", "03".repeat(20));
        assert_eq!(balance(&mut tx, &id, &alice).unwrap().0, "92");
        assert_eq!(balance(&mut tx, &id, &bob).unwrap().0, "6");
        assert_eq!(balance(&mut tx, &id, &carol).unwrap().0, "2");
        let nft = list_nfts(
            &mut tx,
            "assets-test",
            "mars-testnet",
            &PageRequest::default(),
        )
        .unwrap()
        .items
        .remove(0);
        assert_eq!(nft.owner, alice);
        assert_eq!(nft.transfer_count, 4);
        assert_eq!(tx.query_one("SELECT count(*) FROM explorer.nuls_service_api_asset_reconciliations
            WHERE deployment_namespace='assets-test' AND chain_key='mars-testnet' AND reason='unobserved_opening_balance_or_debit_deficit'",&[])
            .unwrap().get::<_,i64>(0),0);
        let expected = vec![(100, 7), (10, 5), (9, 10), (9, 2), (1, 0)];
        let mut actual = Vec::new();
        let mut cursor = None;
        loop {
            let page = list_asset_transfers(
                &mut tx,
                "assets-test",
                "mars-testnet",
                &id,
                &PageRequest { limit: 1, cursor },
            )
            .unwrap();
            assert_eq!(page.items.len(), 1);
            actual.push((page.items[0].block_height, page.items[0].log_index));
            cursor = page.next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        assert_eq!(actual, expected);
        let account = list_account_asset_transfers(
            &mut tx,
            "assets-test",
            "mars-testnet",
            &bob,
            &PageRequest::default(),
        )
        .unwrap();
        assert_eq!(
            account
                .items
                .iter()
                .filter(|t| t.asset_id == id)
                .map(|t| (t.block_height, t.log_index))
                .collect::<Vec<_>>(),
            vec![(100, 7), (10, 5), (9, 10), (9, 2)]
        );
        // Reverse across decimal digit boundaries must restore chronological
        // before-images, including NFT ownership and per-holder amounts.
        rollback_block_assets(
            &mut tx,
            "assets-test",
            "mars-testnet",
            &[ninth.header.hash, tenth.header.hash, hundredth.header.hash],
        )
        .unwrap();
        assert_eq!(balance(&mut tx, &id, &alice).unwrap().0, "100");
        assert!(balance(&mut tx, &id, &bob).is_none());
        assert!(balance(&mut tx, &id, &carol).is_none());
        assert_eq!(
            get_nft(&mut tx, "assets-test", "mars-testnet", &nft.id)
                .unwrap()
                .owner,
            alice
        );
        tx.rollback().unwrap();
    }

    #[test]
    #[ignore = "requires an explicit empty disposable local PostgreSQL database"]
    fn postgres_evm_metadata_candidate_uses_asset_alias_and_preserves_full_contract() {
        use nuls_core::{Address, AddressType, ChainId, CryptoSuite};
        let mut client = test_client();
        let mut tx = client.transaction().unwrap();
        setup(&mut tx);
        let contract = Address::from_public_key_hash(
            ChainId::new(1).unwrap(),
            AddressType::Contract,
            CryptoSuite::PqHigh,
            [0xab; 64],
        );
        let bare = contract
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let full = format!("0x{bare}");
        let alias = format!("0x{}", "ab".repeat(20));
        let id = format!("erc20:{alias}");
        let b = block(1, 31, vec![transaction(31)]);
        authoritative(&mut tx, &b, "observed");
        let mut entry = log(0, 0, 1, 100);
        entry.address = full.clone();
        apply_block_assets(
            &mut tx,
            "assets-test",
            "mars-testnet",
            &b,
            &[receipt(&b, vec![entry])],
        )
        .unwrap();
        let original = get_asset(&mut tx, "assets-test", "mars-testnet", &id).unwrap();
        // Fixture represents the PG cache's full NULS contract string, while
        // the queue is an eth_call address boundary, not an execution rewrite.
        tx.execute("UPDATE explorer.nuls_service_api_assets SET contract=$4,
            metadata_payload=jsonb_set(metadata_payload::jsonb,'{contract}',to_jsonb($4::text))::text
            WHERE deployment_namespace=$1 AND chain_key=$2 AND asset_id=$3",
            &[&"assets-test",&"mars-testnet",&id,&full]).unwrap();
        assert_eq!(
            erc20_metadata_candidates(&mut tx, "assets-test", "mars-testnet").unwrap(),
            vec![alias.clone()]
        );
        // Candidate identity is authoritative even if cached metadata's
        // contract differs; do not invent a second token alias from that cache.
        let unrelated = Address::from_public_key_hash(
            ChainId::new(1).unwrap(),
            AddressType::Contract,
            CryptoSuite::PqHigh,
            [0xcd; 64],
        );
        let unrelated = unrelated
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        tx.execute(
            "UPDATE explorer.nuls_service_api_assets SET contract=$4
            WHERE deployment_namespace=$1 AND chain_key=$2 AND asset_id=$3",
            &[&"assets-test", &"mars-testnet", &id, &unrelated],
        )
        .unwrap();
        assert_eq!(
            erc20_metadata_candidates(&mut tx, "assets-test", "mars-testnet").unwrap(),
            vec![alias.clone()]
        );
        tx.execute(
            "UPDATE explorer.nuls_service_api_assets SET contract=$4
            WHERE deployment_namespace=$1 AND chain_key=$2 AND asset_id=$3",
            &[&"assets-test", &"mars-testnet", &id, &full],
        )
        .unwrap();
        mark_erc20_metadata_attempted(&mut tx, "assets-test", "mars-testnet", &bare).unwrap();
        assert!(
            erc20_metadata_candidates(&mut tx, "assets-test", "mars-testnet")
                .unwrap()
                .is_empty()
        );
        update_erc20_metadata(
            &mut tx,
            "assets-test",
            "mars-testnet",
            &contract.to_string_address(),
            Some("Validated token".into()),
            Some("VT".into()),
            Some(8),
            Some("777".into()),
        )
        .unwrap();
        let updated = get_asset(&mut tx, "assets-test", "mars-testnet", &id).unwrap();
        assert_eq!(updated.contract.as_deref(), Some(full.as_str()));
        assert_eq!(updated.id, id);
        assert_eq!(updated.transfer_count, original.transfer_count);
        assert_eq!(updated.holder_count, original.holder_count);
        assert_eq!(updated.supply.as_deref(), Some("100"));
        assert_eq!(updated.metadata_supply.as_deref(), Some("777"));
        assert_eq!(updated.name, "Validated token");
        assert!(updated.metadata_attempted);
        tx.rollback().unwrap();
    }

    #[test]
    #[ignore = "requires an explicit empty disposable local PostgreSQL database"]
    fn postgres_declared_vm_catalog_with_observed_code_is_visible_without_fabricated_ledger() {
        use nuls_core::{Address, AddressType, ChainId, CryptoSuite};
        let mut client = test_client();
        let mut tx = client.transaction().unwrap();
        setup(&mut tx);
        for (index, vm) in ["move", "svm", "wasm"].iter().enumerate() {
            let address = Address::from_public_key_hash(
                ChainId::new(1).unwrap(),
                AddressType::Contract,
                CryptoSuite::PqHigh,
                [(index + 10) as u8; 64],
            );
            let contract = format!(
                "0x{}",
                address
                    .as_bytes()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            );
            let mut asset = blank_asset(
                format!("vm-token:{vm}:{contract}"),
                "erc20",
                vm_token_standard(vm).unwrap(),
                Some(vm),
                Some(contract.clone()),
            );
            asset.name = format!("Declared {vm} token");
            asset.symbol = vm.to_ascii_uppercase();
            asset.decimals = Some(8);
            asset.supply = Some("999999".into());
            asset
                .holder_balances
                .insert("untrusted-snapshot".into(), "123".into());
            // A declaration alone does not grant catalog verification.
            upsert_asset_metadata(&mut tx, "assets-test", "mars-testnet", &asset).unwrap();
            assert_eq!(
                get_asset(&mut tx, "assets-test", "mars-testnet", &asset.id)
                    .unwrap_err()
                    .code,
                NativeErrorCode::NotFound
            );
            let code = nuls_api_bridge::ContractCodeView {
                address: contract.clone(),
                code_hex: "00010203".into(),
                vm_type: Some((*vm).into()),
            };
            tx.execute("INSERT INTO explorer.nuls_service_api_contract_code
                (deployment_namespace,chain_key,address,code_payload) VALUES('assets-test','mars-testnet',$1,$2)",
                &[&contract,&encode(&code).unwrap()]).unwrap();
            // Main's real update_vm_token_metadata path calls this helper,
            // not the cfg(test)-only declaration convenience wrapper.
            upsert_asset_metadata(&mut tx, "assets-test", "mars-testnet", &asset).unwrap();
            let saved = get_asset(&mut tx, "assets-test", "mars-testnet", &asset.id).unwrap();
            assert_eq!(saved.contract.as_deref(), Some(contract.as_str()));
            assert_eq!(saved.name, asset.name);
            assert_eq!(saved.standard, vm_token_standard(vm).unwrap());
            assert!(!saved.metadata_attempted);
            assert!(saved.supply.is_none());
            assert!(saved.metadata_supply.is_none());
            assert_eq!(saved.holder_count, 0);
            assert_eq!(saved.transfer_count, 0);
            assert!(saved.holder_balances.is_empty());
            assert!(saved.snapshot_holder_balances.is_empty());
            let coverage =
                asset_coverage(&mut tx, "assets-test", "mars-testnet", &asset.id).unwrap();
            assert!(coverage.partial);
            assert_eq!(coverage.observed_effect_count, "0");
            assert!(list_asset_holders(
                &mut tx,
                "assets-test",
                "mars-testnet",
                &asset.id,
                &PageRequest::default()
            )
            .unwrap()
            .items
            .is_empty());
            let payload=tx.query_one("SELECT metadata_payload FROM explorer.nuls_service_api_assets
                WHERE deployment_namespace='assets-test' AND chain_key='mars-testnet' AND asset_id=$1",&[&asset.id]).unwrap().get::<_,String>(0);
            let evidence: serde_json::Value = serde_json::from_str(&payload).unwrap();
            assert_eq!(evidence["catalog_metadata_available"], true);
            assert_eq!(
                evidence["catalog_metadata_evidence"]["historicalCodeVerified"],
                false
            );
        }
        let page = list_erc20s(
            &mut tx,
            "assets-test",
            "mars-testnet",
            &PageRequest::default(),
        )
        .unwrap();
        assert_eq!(page.items.len(), 3);
        assert_eq!(
            tx.query_one(
                "SELECT count(*) FROM explorer.nuls_service_api_asset_effects",
                &[]
            )
            .unwrap()
            .get::<_, i64>(0),
            0
        );
        assert_eq!(
            tx.query_one(
                "SELECT count(*) FROM explorer.nuls_service_api_asset_balances",
                &[]
            )
            .unwrap()
            .get::<_, i64>(0),
            0
        );
        tx.rollback().unwrap();
    }

    #[test]
    #[ignore = "requires an explicit empty disposable local PostgreSQL database"]
    fn postgres_undeclared_svm_catalog_preserves_separate_creations_without_snapshot_ledger() {
        use nuls_core::{Address, AddressType, ChainId, CryptoSuite};
        let mut client = test_client();
        let mut tx = client.transaction().unwrap();
        tx.batch_execute("CREATE SCHEMA explorer").unwrap();
        for migration in crate::migration_plan() {
            tx.batch_execute(migration.sql).unwrap();
        }
        tx.execute("INSERT INTO explorer.nuls_service_api_chains
            (deployment_namespace,chain_key,manifest_fingerprint,adapter_id,expected_chain_id,finality_policy,capabilities,status)
            VALUES('assets-test','mars-testnet','test','test',2,'{}','{}','active')",&[]).unwrap();
        tx.execute("INSERT INTO explorer.nuls_service_api_chain_sync_state
            (deployment_namespace,chain_key,publication_state) VALUES('assets-test','mars-testnet','recovering')",&[]).unwrap();
        // Represent the five existing entries; discovery must not change any
        // presentation, counters, supply or metadata of these rows.
        for i in 0..5 {
            let mut a = blank_asset(
                format!("existing-{i}"),
                "erc20",
                "existing",
                Some("svm"),
                None,
            );
            a.name = format!("Preserved token {i}");
            a.symbol = format!("P{i}");
            a.metadata_attempted = true;
            upsert_asset_metadata(&mut tx, "assets-test", "mars-testnet", &a).unwrap();
        }
        let existing: Vec<(String,String)>=tx.query("SELECT asset_id,metadata_payload FROM explorer.nuls_service_api_assets
            WHERE deployment_namespace='assets-test' AND chain_key='mars-testnet' ORDER BY asset_id",&[]).unwrap()
            .into_iter().map(|r|(r.get(0),r.get(1))).collect();
        let mut fixtures = Vec::new();
        for (i, decimals, supply) in [(0u8, 6u8, 1_000_000_000_000u64), (1, 0, 1)] {
            let raw = Address::from_public_key_hash(
                ChainId::new(2).unwrap(),
                AddressType::Contract,
                CryptoSuite::Ed25519,
                [(i + 20); 64],
            );
            let execution = raw
                .as_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            let canonical = crate::nuls_mars_rpc::normalized_contract_address(&execution).unwrap();
            assert_ne!(
                execution, canonical,
                "original suite bytes must not be substituted"
            );
            let mut original = transaction(i + 60);
            original.transaction_type = 15;
            original.vm_type = Some("svm".into());
            original.contract_address = Some(execution.clone());
            let b = block(u64::from(i) + 179, i + 70, vec![original.clone()]);
            original.block_hash = Some(b.header.hash.clone());
            original.block_height = Some(b.header.height);
            authoritative(&mut tx, &b, "finalized");
            let mut projected = original.clone();
            projected.contract_address = Some(canonical.clone());
            tx.execute(
                "UPDATE explorer.nuls_service_api_transactions SET transaction_type=15
                WHERE deployment_namespace='assets-test' AND chain_key='mars-testnet' AND hash=$1",
                &[&original.hash],
            )
            .unwrap();
            tx.execute("UPDATE explorer.nuls_service_api_transaction_inclusions SET transaction_type=15,vm_type='svm',
                contract_address=$1,transaction_payload=$2,block_height=$3::text::numeric
                WHERE deployment_namespace='assets-test' AND chain_key='mars-testnet' AND transaction_hash=$4",
                &[&canonical,&encode(&projected).unwrap(),&b.header.height.to_string(),&original.hash]).unwrap();
            let mut r = receipt(&b, vec![]);
            r.contract_address = Some(canonical.clone());
            tx.execute("INSERT INTO explorer.nuls_service_api_receipts
                (deployment_namespace,chain_key,block_hash,transaction_hash,success,gas_used,effective_gas_price,
                 contract_address,log_count,availability,source_api_version,receipt_payload)
                VALUES('assets-test','mars-testnet',$1,$2,true,0,'0',$3,0,'available','v1',$4)",
                &[&b.header.hash,&original.hash,&canonical,&encode(&r).unwrap()]).unwrap();
            let code = nuls_api_bridge::ContractCodeView {
                address: canonical.clone(),
                vm_type: Some("svm".into()),
                code_hex: "4e53564d310095000000aac9eb63b7000000000000009d00000000000000".into(),
            };
            let mut bytes = b"NSTK1\0".to_vec();
            bytes.push(decimals);
            bytes.extend([7; 32]);
            bytes.extend(supply.to_le_bytes());
            bytes.extend(1u32.to_le_bytes());
            bytes.extend([8; 32]);
            bytes.extend(supply.to_le_bytes());
            let snapshot = nuls_api_bridge::SvmAccountDataView {
                address: canonical.clone(),
                data_hex: bytes.iter().map(|b| format!("{b:02x}")).collect(),
            };
            let id = format!("vm-token:svm:{canonical}");
            // Failed/missing creation receipts must never grant visibility.
            tx.execute("UPDATE explorer.nuls_service_api_receipts SET success=false WHERE transaction_hash=$1",&[&original.hash]).unwrap();
            assert!(!upsert_current_svm_catalog(
                &mut tx,
                "assets-test",
                "mars-testnet",
                &original,
                &code,
                &snapshot
            )
            .unwrap());
            tx.execute("UPDATE explorer.nuls_service_api_receipts SET success=true WHERE transaction_hash=$1",&[&original.hash]).unwrap();
            tx.execute("UPDATE explorer.nuls_service_api_receipts SET availability='pruned' WHERE transaction_hash=$1",&[&original.hash]).unwrap();
            assert!(!upsert_current_svm_catalog(
                &mut tx,
                "assets-test",
                "mars-testnet",
                &original,
                &code,
                &snapshot
            )
            .unwrap());
            tx.execute("UPDATE explorer.nuls_service_api_receipts SET availability='available' WHERE transaction_hash=$1",&[&original.hash]).unwrap();
            let mut wrong = original.clone();
            wrong.block_height = Some(999);
            assert!(!upsert_current_svm_catalog(
                &mut tx,
                "assets-test",
                "mars-testnet",
                &wrong,
                &code,
                &snapshot
            )
            .unwrap());
            let mut unknown = code.clone();
            unknown.code_hex.push_str("00");
            assert!(!upsert_current_svm_catalog(
                &mut tx,
                "assets-test",
                "mars-testnet",
                &original,
                &unknown,
                &snapshot
            )
            .unwrap());
            assert!(upsert_current_svm_catalog(
                &mut tx,
                "assets-test",
                "mars-testnet",
                &original,
                &code,
                &snapshot
            )
            .unwrap());
            assert!(!upsert_current_svm_catalog(
                &mut tx,
                "assets-test",
                "mars-testnet",
                &original,
                &code,
                &snapshot
            )
            .unwrap());
            let saved = get_asset(&mut tx, "assets-test", "mars-testnet", &id).unwrap();
            assert_eq!(saved.id, id);
            assert_eq!(saved.contract.as_deref(), Some(canonical.as_str()));
            assert_eq!(saved.name, "SVM token");
            assert_eq!(saved.symbol, "SVM-TOKEN");
            assert_eq!(saved.decimals, Some(decimals));
            assert_eq!(saved.standard, crate::index::vm_token_standard("svm"));
            assert!(saved.supply.is_none());
            assert!(saved.metadata_supply.is_none());
            assert!(saved.snapshot_supply.is_none());
            assert!(saved.holder_balances.is_empty());
            assert!(saved.snapshot_holder_balances.is_empty());
            assert_eq!(saved.holder_count, 0);
            assert_eq!(saved.transfer_count, 0);
            let coverage = asset_coverage(&mut tx, "assets-test", "mars-testnet", &id).unwrap();
            assert!(coverage.partial);
            assert_eq!(coverage.observed_effect_count, "0");
            let payload: String=tx.query_one("SELECT metadata_payload FROM explorer.nuls_service_api_assets WHERE asset_id=$1",&[&id]).unwrap().get(0);
            let payload: serde_json::Value = decode(&payload).unwrap();
            assert_eq!(
                payload["catalog_metadata_evidence"]["executionAddress"],
                execution
            );
            assert_eq!(
                payload["catalog_metadata_evidence"]["verificationScope"],
                "current_state_unanchored"
            );
            assert_eq!(
                payload["catalog_metadata_evidence"]["historicalCodeVerified"],
                false
            );
            fixtures.push((original, code, snapshot, id));
        }
        assert_eq!(
            list_erc20s(
                &mut tx,
                "assets-test",
                "mars-testnet",
                &PageRequest::default()
            )
            .unwrap()
            .items
            .len(),
            7
        );
        for table in ["asset_effects", "asset_balances", "asset_reconciliations"] {
            let count: i64 = tx
                .query_one(
                    &format!("SELECT count(*) FROM explorer.nuls_service_api_{table}"),
                    &[],
                )
                .unwrap()
                .get(0);
            assert_eq!(count, 0, "catalog discovery wrote {table}");
        }
        let after: Vec<(String, String)> = tx
            .query(
                "SELECT asset_id,metadata_payload FROM explorer.nuls_service_api_assets
            WHERE asset_id LIKE 'existing-%' ORDER BY asset_id",
                &[],
            )
            .unwrap()
            .into_iter()
            .map(|r| (r.get(0), r.get(1)))
            .collect();
        assert_eq!(existing, after);
        observe_existing_svm_catalog_metadata(
            &mut tx,
            "assets-test",
            "mars-testnet",
            fixtures[0].2.address.as_str(),
            6,
        )
        .unwrap();
        assert!(
            asset_coverage(&mut tx, "assets-test", "mars-testnet", &fixtures[0].3)
                .unwrap()
                .partial
        );
        tx.rollback().unwrap();
    }
}
