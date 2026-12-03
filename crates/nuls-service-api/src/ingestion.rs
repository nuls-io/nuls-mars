//! Private ingestion boundary between the public service and raw nuls-api/RPC.
//!
//! `RawChainSource` is intentionally not an HTTP handler. Production will
//! implement it with authenticated `nuls-api` calls; tests use a deterministic
//! source. The public service observes only the canonical read model.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nuls_api_bridge::{
    AccountView, BlockView, ChainInfo, ContractCodeView, ContractSimulationRequest,
    ContractSimulationView, ContractStorageView, NativeErrorCode, NativeResult, NativeServiceError,
    PrivacyShieldedTotalView, ReceiptView, SvmAccountDataView,
};

use crate::index::hex_uint_decimal;
use crate::{CanonicalIndex, IndexFinality};

// NULS Mars exposes the first canonical block at height 1. Height 0 is the
// pre-chain sentinel in node state, not a block resource that can be indexed.
const FIRST_CANONICAL_BLOCK_HEIGHT: u64 = 1;

pub trait RawChainSource: Send + Sync {
    fn chain_info(&self) -> NativeResult<ChainInfo>;
    fn block_by_height(&self, height: u64, include_transactions: bool) -> NativeResult<BlockView>;
    fn receipt_by_hash(&self, hash: &str) -> NativeResult<ReceiptView>;
    fn account(&self, address: &str) -> NativeResult<AccountView>;
    fn contract_code(&self, address: &str) -> NativeResult<ContractCodeView>;
    fn contract_storage(&self, address: &str, slot: &str) -> NativeResult<ContractStorageView>;
    fn svm_account_data(&self, _address: &str) -> NativeResult<SvmAccountDataView> {
        Err(NativeServiceError::not_found(
            "SVM account data is not indexed",
        ))
    }
    fn contract_simulate(
        &self,
        _request: ContractSimulationRequest,
    ) -> NativeResult<ContractSimulationView> {
        Err(NativeServiceError::not_found(
            "contract simulation is not indexed",
        ))
    }
    fn evm_call(&self, _to: &str, _data: &str) -> NativeResult<String> {
        Err(NativeServiceError::not_found("EVM calls are not indexed"))
    }
    fn privacy_shielded_total(&self) -> NativeResult<PrivacyShieldedTotalView> {
        Err(NativeServiceError::not_found(
            "privacy shielded total is not indexed",
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestionReport {
    pub chain_key: String,
    pub height: u64,
    pub indexed_transactions: u32,
    pub indexed_receipts: u32,
}

/// Outcome of one bounded catch-up pass. A pass is intentionally resumable:
/// each height is atomically published by `ingest_height`, and the caller can
/// repeat a later pass after a transient upstream failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestionSyncReport {
    pub chain_key: String,
    pub source_best_height: u64,
    pub source_best_hash: String,
    pub indexed_height: Option<u64>,
    pub from_height: Option<u64>,
    pub through_height: Option<u64>,
    pub indexed_blocks: u32,
    pub indexed_transactions: u64,
    pub indexed_receipts: u64,
    /// True only when this pass indexed and hash-checked the source tip.
    /// A bounded partial catch-up cannot make a chain ready for public reads.
    pub source_tip_reconciled: bool,
}

pub struct IngestionWorker<S> {
    chain_key: String,
    source: S,
    index: Arc<CanonicalIndex>,
    verified_chain_id: Option<u16>,
    verified_chain_info: Option<ChainInfo>,
    fetch_concurrency: usize,
    last_vm_refresh: Mutex<Option<Instant>>,
}

impl<S> IngestionWorker<S>
where
    S: RawChainSource,
{
    pub fn new(
        chain_key: impl Into<String>,
        source: S,
        index: Arc<CanonicalIndex>,
    ) -> NativeResult<Self> {
        let chain_key = chain_key.into();
        if !crate::is_valid_chain_key(&chain_key) {
            return Err(NativeServiceError::invalid_params("chain key is invalid"));
        }
        Ok(Self {
            chain_key,
            source,
            index,
            verified_chain_id: None,
            verified_chain_info: None,
            fetch_concurrency: 8,
            last_vm_refresh: Mutex::new(None),
        })
    }

    /// Creates a worker only after its raw source proves the chain identity
    /// declared by the manifest. Production startup must use this constructor;
    /// the unverified constructor remains for isolated deterministic tests.
    pub fn new_verified(
        chain_key: impl Into<String>,
        expected_chain_id: u16,
        source: S,
        index: Arc<CanonicalIndex>,
    ) -> NativeResult<Self> {
        let chain_info = source.chain_info()?;
        if chain_info.api_version != crate::RAW_API_VERSION {
            return Err(NativeServiceError::invalid_params(
                "nuls-api version does not match the service contract",
            ));
        }
        if chain_info.chain_id != expected_chain_id {
            return Err(NativeServiceError::invalid_params(
                "nuls-api chain identity does not match the manifest",
            ));
        }
        let mut worker = Self::new(chain_key, source, index)?;
        worker.verified_chain_id = Some(chain_info.chain_id);
        worker.verified_chain_info = Some(chain_info);
        Ok(worker)
    }

    pub const fn verified_chain_id(&self) -> Option<u16> {
        self.verified_chain_id
    }

    pub fn with_fetch_concurrency(mut self, concurrency: usize) -> NativeResult<Self> {
        if !(1..=16).contains(&concurrency) {
            return Err(NativeServiceError::invalid_params(
                "fetch concurrency must be between 1 and 16",
            ));
        }
        self.fetch_concurrency = concurrency;
        Ok(self)
    }

    pub fn verified_chain_info(&self) -> Option<&ChainInfo> {
        self.verified_chain_info.as_ref()
    }

    /// Exposes the private source only to the Rust service composition root;
    /// it is never part of a browser DTO or public route parameter.
    pub fn source(&self) -> &S {
        &self.source
    }

    /// Bounded historical repair, independent of the canonical-tip lookback.
    /// Never turns incomplete coverage into a verified-history claim.
    pub fn repair_missing_vm_receipts(
        &self,
        max_blocks: usize,
        max_receipts: usize,
    ) -> NativeResult<usize> {
        if !(1..=8).contains(&max_blocks) || !(1..=200).contains(&max_receipts) {
            return Err(NativeServiceError::invalid_params(
                "receipt repair budget is invalid",
            ));
        }
        let Some(store) = self.index.query_store() else {
            return Ok(0);
        };
        let rows = store.with_read(|tx| tx.query(
            "SELECT i.block_height::text FROM explorer.nuls_service_api_transaction_inclusions i \
             WHERE i.deployment_namespace=$1 AND i.chain_key=$2 AND i.canonical AND i.vm_type IS NOT NULL \
             AND NOT EXISTS(SELECT 1 FROM explorer.nuls_service_api_receipts r \
                 WHERE r.deployment_namespace=i.deployment_namespace AND r.chain_key=i.chain_key \
                 AND r.block_hash=i.block_hash AND r.transaction_hash=i.transaction_hash) \
             ORDER BY i.block_height,i.transaction_index,i.transaction_hash LIMIT $3",
            &[&store.namespace(), &self.chain_key, &(max_blocks as i64)],
        ).map_err(|_| NativeServiceError::internal("receipt backlog unavailable")))?;
        let mut heights = std::collections::BTreeSet::new();
        for row in rows {
            heights.insert(
                row.get::<_, String>(0)
                    .parse::<u64>()
                    .map_err(|_| NativeServiceError::internal("receipt backlog height invalid"))?,
            );
        }
        let mut repaired = 0;
        let mut remaining = max_receipts;
        for height in heights {
            if remaining == 0 {
                break;
            }
            let existing = self.index.get_block_at_height(&self.chain_key, height)?;
            let source = self.source.block_by_height(height, true)?;
            if !same_hex(&existing.block.header.hash, &source.header.hash) {
                return Err(NativeServiceError::invalid_params(
                    "receipt repair canonical source changed",
                ));
            }
            // Reserve a strict total RPC budget even when receipts are absent.
            let budget = remaining.min(25);
            remaining -= budget;
            repaired += self
                .ingest_block(height, source, existing.finality, budget)?
                .indexed_receipts as usize;
        }
        Ok(repaired)
    }

    pub fn ingest_height(
        &self,
        height: u64,
        finality: IndexFinality,
        max_receipts: usize,
    ) -> NativeResult<IngestionReport> {
        let block = self.source.block_by_height(height, true)?;
        self.ingest_block(height, block, finality, max_receipts)
    }

    fn ingest_block(
        &self,
        height: u64,
        block: BlockView,
        finality: IndexFinality,
        max_receipts: usize,
    ) -> NativeResult<IngestionReport> {
        if block.header.height != height {
            return Err(NativeServiceError::invalid_params(
                "raw source returned a block at a different height",
            ));
        }
        // Reconciliation verifies headers again, but canonical replay must
        // not replay all asset history or re-request already known receipts.
        if let Ok(existing) = self.index.get_block_at_height(&self.chain_key, height) {
            let receipts_complete = if let Some(store) = self.index.query_store() {
                store.with_read(|tx|{
                    tx.query_one("SELECT NOT EXISTS(SELECT 1 FROM explorer.nuls_service_api_transaction_inclusions i LEFT JOIN explorer.nuls_service_api_receipts r USING(deployment_namespace,chain_key,block_hash,transaction_hash) WHERE i.deployment_namespace=$1 AND i.chain_key=$2 AND i.canonical AND i.block_height=$3::text::numeric AND i.vm_type IS NOT NULL AND r.transaction_hash IS NULL)",&[&store.namespace(),&self.chain_key,&height.to_string()]).map(|row|row.get::<_,bool>(0)).map_err(|_| nuls_api_bridge::NativeServiceError::internal("receipt coverage check unavailable"))
                })?
            } else {
                true
            };
            if same_hex(&existing.block.header.hash, &block.header.hash)
                && existing.block.body_available
                && block.body_available
                && existing.block.header.transaction_count == block.header.transaction_count
                && receipts_complete
            {
                self.index.insert_block(&self.chain_key, block, finality)?;
                return Ok(IngestionReport {
                    chain_key: self.chain_key.clone(),
                    height,
                    indexed_transactions: 0,
                    indexed_receipts: 0,
                });
            }
        }
        let transaction_hashes = block
            .transactions
            .as_ref()
            .map(|transactions| {
                transactions
                    .iter()
                    .map(|transaction| transaction.hash.clone())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let indexed_transactions = u32::try_from(transaction_hashes.len()).map_err(|_| {
            NativeServiceError::invalid_params("block transaction count exceeds service limits")
        })?;

        // Stage bounded receipt reads before the canonical block becomes
        // visible. A timeout, rate limit or malformed association therefore
        // cannot publish a half-hydrated canonical block.
        let mut receipts = Vec::new();
        let mut receipt_transactions = block
            .transactions
            .as_ref()
            .into_iter()
            .flat_map(|transactions| transactions.iter())
            // Coinbase is executed by the ledger and has no VM receipt.
            .filter(|transaction| transaction.transaction_type != 1)
            .collect::<Vec<_>>();
        // Native transactions cannot exhaust the receipt budget before VM work.
        receipt_transactions.sort_by_key(|transaction| transaction.vm_type.is_none());
        let mut attempted = 0;
        for transaction in receipt_transactions {
            let hash = &transaction.hash;
            if let Ok(known) = self.index.get_transaction(&self.chain_key, hash) {
                if known
                    .receipt
                    .as_ref()
                    .is_some_and(|receipt| same_hex(&receipt.block_hash, &block.header.hash))
                {
                    continue;
                }
            }
            if attempted == max_receipts {
                break;
            }
            attempted += 1;
            match self.source.receipt_by_hash(hash) {
                Ok(receipt) => {
                    if receipt.block_height != height
                        || !same_hex(&receipt.block_hash, &block.header.hash)
                        || !same_hex(&receipt.transaction_hash, hash)
                    {
                        return Err(NativeServiceError {
                            code: NativeErrorCode::Conflict,
                            message: "raw receipt does not match the source block".to_owned(),
                            requested_height: Some(height),
                            available_from: None,
                            retryable: false,
                        });
                    }
                    receipts.push(receipt);
                }
                Err(error) if error.code == NativeErrorCode::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        let contract_transaction_hashes = block
            .transactions
            .as_ref()
            .into_iter()
            .flat_map(|transactions| transactions.iter())
            .filter(|transaction| transaction.contract_address.is_some())
            .map(|transaction| transaction.hash.clone())
            .collect::<Vec<_>>();
        if let Some(store) = self.index.query_store() {
            store.commit_block(&self.chain_key, block, finality, receipts.clone())?;
        } else {
            self.index.insert_block(&self.chain_key, block, finality)?;
        }
        for hash in contract_transaction_hashes {
            let transaction = self.index.get_transaction(&self.chain_key, &hash)?;
            self.index
                .upsert_contract_transaction(&self.chain_key, &transaction)?;

            // Hydrate code at creation time so the canonical contract index
            // is useful for every runtime, not only after a browser performs
            // a lazy code lookup. The node exposes EVM, SVM, Move and WASM
            // code through the same VM-aware ContractCodeView contract.
            if transaction.transaction.transaction_type
                == nuls_core::protocol::tx_type::CREATE_CONTRACT
            {
                if let Some(address) = transaction.transaction.contract_address.as_deref() {
                    match self.source.contract_code(address) {
                        Ok(code) => self.index.upsert_contract_code(&self.chain_key, code)?,
                        Err(error) if error.code == NativeErrorCode::NotFound => {}
                        Err(_) => {
                            eprintln!("contract enrichment deferred; canonical commit retained")
                        }
                    }
                }
            }
            if transaction.transaction.vm_type.as_deref() == Some("svm") {
                if let Some(address) = transaction.transaction.contract_address.as_deref() {
                    match self.source.svm_account_data(address) {
                        Ok(data) => {
                            self.index.observe_svm_account_data(
                                &self.chain_key,
                                address,
                                &data.data_hex,
                            )?;
                        }
                        Err(error) if error.code == NativeErrorCode::NotFound => {}
                        Err(error) => return Err(error),
                    }
                }
            }
        }
        for hash in &transaction_hashes {
            let indexed = self.index.get_transaction(&self.chain_key, hash)?;
            self.index
                .observe_native_transaction(&self.chain_key, &indexed)?;
        }
        let indexed_receipts = u32::try_from(receipts.len())
            .map_err(|_| NativeServiceError::internal("receipt count overflow"))?;
        for receipt in receipts
            .into_iter()
            .filter(|_| self.index.query_store().is_none())
        {
            self.index
                .observe_receipt_assets(&self.chain_key, &receipt)?;
            self.index.insert_receipt(&self.chain_key, receipt)?;
        }
        // Names/decimals/latest eth_call observations are optional enrichment,
        // not canonical block/receipt facts. Their failure must not stall the
        // already committed chain or masquerade as a transactional rollback.
        if self.refresh_observed_erc20_metadata().is_err() {
            eprintln!("ERC-20 metadata enrichment deferred; canonical facts retained");
        }
        Ok(IngestionReport {
            chain_key: self.chain_key.clone(),
            height,
            indexed_transactions,
            indexed_receipts,
        })
    }

    /// Replays a bounded canonical window through the source's currently
    /// verified tip. On every pass the trailing window is intentionally read
    /// again so finality can advance and a short reorg is observed before it
    /// becomes public. The worker never guesses a start point: a fresh index
    /// begins at the last `max_blocks` heights and an existing index starts
    /// from `reorg_lookback` heights before its observed tip.
    pub fn sync_to_tip<F>(
        &self,
        reorg_lookback: u64,
        max_blocks: u32,
        max_receipts: usize,
        mut finality_for: F,
    ) -> NativeResult<IngestionSyncReport>
    where
        F: FnMut(&ChainInfo, u64) -> IndexFinality,
    {
        if max_blocks == 0 {
            return Err(NativeServiceError::invalid_params(
                "sync max_blocks must be at least one",
            ));
        }
        let chain_info = self.current_verified_chain_info()?;
        let observed_height = self.index.summary(&self.chain_key)?.observed_height;
        if observed_height.is_some_and(|height| chain_info.best_height < height) {
            return Err(NativeServiceError {
                code: NativeErrorCode::Unavailable,
                message: "raw source tip regressed below the canonical index".to_owned(),
                requested_height: None,
                available_from: None,
                retryable: false,
            });
        }
        let first_height = observed_height
            .map_or_else(
                || {
                    chain_info
                        .best_height
                        .saturating_sub(u64::from(max_blocks).saturating_sub(1))
                },
                |height| height.saturating_sub(reorg_lookback),
            )
            .max(FIRST_CANONICAL_BLOCK_HEIGHT);
        if first_height > chain_info.best_height {
            return Ok(IngestionSyncReport {
                chain_key: self.chain_key.clone(),
                source_best_height: chain_info.best_height,
                source_best_hash: chain_info.best_hash,
                indexed_height: observed_height,
                from_height: None,
                through_height: None,
                indexed_blocks: 0,
                indexed_transactions: 0,
                indexed_receipts: 0,
                source_tip_reconciled: false,
            });
        }
        let through_height = first_height
            .saturating_add(u64::from(max_blocks).saturating_sub(1))
            .min(chain_info.best_height);
        let mut indexed_transactions = 0_u64;
        let mut indexed_receipts = 0_u64;
        let mut indexed_blocks = 0_u32;
        let mut next_height = first_height;
        while next_height <= through_height {
            // Fetch a small bounded batch concurrently, but commit strictly
            // in height order. A failed fetch cannot publish later heights or
            // bypass parent/finality checks. This overlaps local HTTP latency.
            let batch_end = next_height
                .saturating_add(self.fetch_concurrency as u64 - 1)
                .min(through_height);
            let fetched = std::thread::scope(|scope| {
                (next_height..=batch_end)
                    .map(|height| {
                        (
                            height,
                            scope.spawn(move || self.source.block_by_height(height, true)),
                        )
                    })
                    .collect::<Vec<_>>()
                    .into_iter()
                    .map(|(height, handle)| {
                        (
                            height,
                            handle.join().unwrap_or_else(|_| {
                                Err(NativeServiceError::internal("block fetch worker failed"))
                            }),
                        )
                    })
                    .collect::<Vec<_>>()
            });
            for (height, block) in fetched {
                let report = self.ingest_block(
                    height,
                    block?,
                    finality_for(&chain_info, height),
                    max_receipts,
                )?;
                indexed_blocks = indexed_blocks
                    .checked_add(1)
                    .ok_or_else(|| NativeServiceError::internal("sync block count overflow"))?;
                indexed_transactions = indexed_transactions
                    .checked_add(u64::from(report.indexed_transactions))
                    .ok_or_else(|| {
                        NativeServiceError::internal("sync transaction count overflow")
                    })?;
                indexed_receipts = indexed_receipts
                    .checked_add(u64::from(report.indexed_receipts))
                    .ok_or_else(|| NativeServiceError::internal("sync receipt count overflow"))?;
            }
            if batch_end == through_height {
                break;
            }
            next_height = batch_end + 1;
        }
        self.refresh_vm_asset_snapshots()?;
        let indexed_height = self.index.summary(&self.chain_key)?.observed_height;
        let source_tip_reconciled = through_height == chain_info.best_height;
        if source_tip_reconciled {
            let indexed_tip = self
                .index
                .get_block_at_height(&self.chain_key, chain_info.best_height)?;
            if !same_hex(&indexed_tip.block.header.hash, &chain_info.best_hash) {
                return Err(NativeServiceError {
                    code: NativeErrorCode::Unavailable,
                    message: "canonical tip does not match the verified raw source".to_owned(),
                    requested_height: Some(chain_info.best_height),
                    available_from: None,
                    retryable: false,
                });
            }
        }
        Ok(IngestionSyncReport {
            chain_key: self.chain_key.clone(),
            source_best_height: chain_info.best_height,
            source_best_hash: chain_info.best_hash,
            indexed_height,
            from_height: Some(first_height),
            through_height: Some(through_height),
            indexed_blocks,
            indexed_transactions,
            indexed_receipts,
            source_tip_reconciled,
        })
    }

    pub fn refresh_account(&self, address: &str) -> NativeResult<AccountView> {
        let account = self.source.account(address)?;
        self.index
            .upsert_account(&self.chain_key, account.clone())?;
        Ok(account)
    }

    pub fn refresh_contract_code(&self, address: &str) -> NativeResult<ContractCodeView> {
        let code = self.source.contract_code(address)?;
        self.index
            .upsert_contract_code(&self.chain_key, code.clone())?;
        Ok(code)
    }

    pub fn refresh_contract_storage(
        &self,
        address: &str,
        slot: &str,
    ) -> NativeResult<ContractStorageView> {
        let storage = self.source.contract_storage(address, slot)?;
        self.index
            .upsert_contract_storage(&self.chain_key, storage.clone())?;
        Ok(storage)
    }

    fn refresh_observed_erc20_metadata(&self) -> NativeResult<()> {
        for contract in self.index.erc20_metadata_candidates(&self.chain_key)? {
            // Mark before network calls so a node that does not expose EVM
            // eth_call cannot cause the same four probes on every poll.
            self.index
                .mark_erc20_metadata_attempted(&self.chain_key, &contract)?;
            let name = self
                .source
                .evm_call(&contract, "0x06fdde03")
                .ok()
                .and_then(|value| decode_abi_string(&value));
            let symbol = self
                .source
                .evm_call(&contract, "0x95d89b41")
                .ok()
                .and_then(|value| decode_abi_string(&value));
            let decimals = self
                .source
                .evm_call(&contract, "0x313ce567")
                .ok()
                .and_then(|value| hex_uint_decimal(&value))
                .and_then(|value| value.parse::<u8>().ok())
                .filter(|value| *value <= 38);
            let supply = self
                .source
                .evm_call(&contract, "0x18160ddd")
                .ok()
                .and_then(|value| hex_uint_decimal(&value));
            self.index.update_erc20_metadata(
                &self.chain_key,
                &contract,
                name,
                symbol,
                decimals,
                supply,
            )?;
        }
        Ok(())
    }

    fn refresh_vm_asset_snapshots(&self) -> NativeResult<()> {
        let mut last = self
            .last_vm_refresh
            .lock()
            .map_err(|_| NativeServiceError::internal("VM metadata refresh lock unavailable"))?;
        if last.is_some_and(|time| time.elapsed() < Duration::from_secs(60)) {
            return Ok(());
        }
        *last = Some(Instant::now());
        for address in self
            .index
            .contract_addresses_by_vm(&self.chain_key, "svm")?
        {
            match self.source.svm_account_data(&address) {
                Ok(data) => {
                    self.index.observe_svm_account_data(
                        &self.chain_key,
                        &address,
                        &data.data_hex,
                    )?;
                }
                Err(error) if error.code == NativeErrorCode::NotFound => {}
                Err(error) => {
                    // Optional current-state enrichment cannot stall block
                    // reconciliation; retain the previous explicitly unanchored snapshot.
                    eprintln!(
                        "nuls-service-api: SVM enrichment deferred: {:?}",
                        error.code
                    );
                }
            }
        }
        Ok(())
    }

    fn current_verified_chain_info(&self) -> NativeResult<ChainInfo> {
        let expected_chain_id = self.verified_chain_id.ok_or_else(|| {
            NativeServiceError::invalid_params(
                "continuous sync requires a chain-identity-verified worker",
            )
        })?;
        let chain_info = self.source.chain_info()?;
        if chain_info.api_version != crate::RAW_API_VERSION
            || chain_info.chain_id != expected_chain_id
        {
            return Err(NativeServiceError::invalid_params(
                "raw source identity changed after verification",
            ));
        }
        Ok(chain_info)
    }
}

fn same_hex(left: &str, right: &str) -> bool {
    left.strip_prefix("0x")
        .unwrap_or(left)
        .eq_ignore_ascii_case(right.strip_prefix("0x").unwrap_or(right))
}

fn decode_abi_string(value: &str) -> Option<String> {
    let raw = value.strip_prefix("0x").unwrap_or(value);
    if raw.is_empty()
        || !raw.len().is_multiple_of(2)
        || !raw.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return None;
    }
    let bytes = (0..raw.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&raw[index..index + 2], 16).ok())
        .collect::<Option<Vec<_>>>()?;
    if bytes.len() == 32 {
        return String::from_utf8(bytes.into_iter().take_while(|byte| *byte != 0).collect())
            .ok()
            .filter(|value| !value.trim().is_empty());
    }
    if bytes.len() < 64 {
        return None;
    }
    let offset = usize::try_from(u64::from_str_radix(&raw[..64], 16).ok()?).ok()?;
    let length_position = offset.checked_add(32)?;
    if length_position > bytes.len() {
        return None;
    }
    let length = usize::try_from(
        u64::from_str_radix(&raw[length_position * 2..length_position * 2 + 64], 16).ok()?,
    )
    .ok()?;
    let start = length_position.checked_add(32)?;
    let end = start.checked_add(length)?;
    if end > bytes.len() {
        return None;
    }
    String::from_utf8(bytes[start..end].to_vec())
        .ok()
        .filter(|value| !value.trim().is_empty())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use nuls_api_bridge::{BlockHeaderView, TransactionView};
    use nuls_core::{Address, AddressType, ChainId, CryptoSuite};

    struct FixtureSource {
        blocks: BTreeMap<u64, BlockView>,
        receipts: BTreeMap<String, ReceiptView>,
        contract_codes: BTreeMap<String, ContractCodeView>,
        chain_info: ChainInfo,
    }

    impl Default for FixtureSource {
        fn default() -> Self {
            Self {
                blocks: BTreeMap::new(),
                receipts: BTreeMap::new(),
                contract_codes: BTreeMap::new(),
                chain_info: ChainInfo {
                    api_version: crate::RAW_API_VERSION.to_owned(),
                    chain_id: 2,
                    best_height: 9,
                    best_hash: "aa".to_owned(),
                    consensus_confirmed_height: 8,
                    network_confirmed_height: 8,
                    execution_light: false,
                },
            }
        }
    }

    impl RawChainSource for FixtureSource {
        fn chain_info(&self) -> NativeResult<ChainInfo> {
            Ok(self.chain_info.clone())
        }

        fn block_by_height(
            &self,
            height: u64,
            _include_transactions: bool,
        ) -> NativeResult<BlockView> {
            self.blocks
                .get(&height)
                .cloned()
                .ok_or_else(|| NativeServiceError::not_found("block missing"))
        }

        fn receipt_by_hash(&self, hash: &str) -> NativeResult<ReceiptView> {
            self.receipts
                .get(hash)
                .cloned()
                .ok_or_else(|| NativeServiceError::not_found("receipt missing"))
        }

        fn account(&self, _address: &str) -> NativeResult<AccountView> {
            unreachable!("account is not read by this fixture")
        }

        fn contract_code(&self, address: &str) -> NativeResult<ContractCodeView> {
            self.contract_codes
                .get(address)
                .cloned()
                .ok_or_else(|| NativeServiceError::not_found("code missing"))
        }

        fn contract_storage(
            &self,
            _address: &str,
            _slot: &str,
        ) -> NativeResult<ContractStorageView> {
            unreachable!("storage is not read by this fixture")
        }
    }

    fn block_at(height: u64, hash: &str, parent_hash: &str) -> BlockView {
        BlockView {
            header: BlockHeaderView {
                hash: hash.to_owned(),
                parent_hash: parent_hash.to_owned(),
                state_root: "00".repeat(32),
                merkle_root: "11".repeat(32),
                height,
                time: height,
                transaction_count: 2,
            },
            body_available: true,
            transaction_hashes: vec!["10".to_owned(), "20".to_owned()],
            transactions: Some(vec![
                TransactionView {
                    hash: "10".to_owned(),
                    transaction_type: 2,
                    timestamp: 9,
                    size_bytes: 1,
                    block_hash: None,
                    block_height: None,
                    coinbase: None,
                    inputs: Vec::new(),
                    outputs: Vec::new(),
                    contract_address: None,
                    vm_type: None,
                    contract_input: None,
                },
                TransactionView {
                    hash: "20".to_owned(),
                    transaction_type: 2,
                    timestamp: 9,
                    size_bytes: 1,
                    block_hash: None,
                    block_height: None,
                    coinbase: None,
                    inputs: Vec::new(),
                    outputs: Vec::new(),
                    contract_address: None,
                    vm_type: None,
                    contract_input: None,
                },
            ]),
        }
    }

    fn block() -> BlockView {
        block_at(9, "aa", "00")
    }

    fn contract_address() -> String {
        Address::from_public_key(
            ChainId::new(2).unwrap(),
            AddressType::Contract,
            CryptoSuite::Ed25519,
            b"nuls-service-api/ingestion-contract",
        )
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
    }

    #[test]
    fn worker_hydrates_created_contract_code_for_native_vms() {
        let address = contract_address();
        let move_address = Address::from_public_key(
            ChainId::new(2).unwrap(),
            AddressType::Contract,
            CryptoSuite::Ed25519,
            b"nuls-service-api/ingestion-move-contract",
        )
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
        let mut created = block();
        let transactions = created.transactions.as_mut().unwrap();
        let transaction = transactions.first_mut().unwrap();
        transaction.transaction_type = nuls_core::protocol::tx_type::CREATE_CONTRACT;
        transaction.contract_address = Some(address.clone());
        transaction.vm_type = Some("wasm".to_owned());
        let transaction = transactions.get_mut(1).unwrap();
        transaction.transaction_type = nuls_core::protocol::tx_type::CREATE_CONTRACT;
        transaction.contract_address = Some(move_address.clone());
        transaction.vm_type = Some("move".to_owned());

        let mut source = FixtureSource::default();
        source.blocks.insert(9, created);
        let address = crate::nuls_mars_rpc::normalized_contract_address(&address).unwrap();
        let move_address =
            crate::nuls_mars_rpc::normalized_contract_address(&move_address).unwrap();
        source.contract_codes.insert(
            address.clone(),
            ContractCodeView {
                address: address.clone(),
                code_hex: "0061736d".to_owned(),
                vm_type: Some("wasm".to_owned()),
            },
        );
        source.contract_codes.insert(
            move_address.clone(),
            ContractCodeView {
                address: move_address.clone(),
                code_hex: "a11ce0".to_owned(),
                vm_type: Some("move".to_owned()),
            },
        );
        let index = Arc::new(CanonicalIndex::default());
        let worker = IngestionWorker::new("mars-testnet", source, Arc::clone(&index)).unwrap();

        worker.ingest_height(9, IndexFinality::Observed, 0).unwrap();

        assert_eq!(
            index
                .get_contract_code("mars-testnet", &address)
                .unwrap()
                .vm_type
                .as_deref(),
            Some("wasm")
        );
        let contracts = index
            .list_contracts(
                "mars-testnet",
                &nuls_api_bridge::PageRequest {
                    limit: 10,
                    cursor: None,
                },
            )
            .unwrap()
            .items;
        assert_eq!(contracts.len(), 2);
        assert_eq!(
            contracts
                .iter()
                .find(|contract| contract.address == address)
                .and_then(|contract| contract.vm_type.as_deref()),
            Some("wasm")
        );
        assert_eq!(
            contracts
                .iter()
                .find(|contract| contract.address == move_address)
                .and_then(|contract| contract.vm_type.as_deref()),
            Some("move")
        );
    }

    #[test]
    fn vm_receipts_take_priority_over_native_transactions_with_a_small_budget() {
        let mut block = block();
        block.transactions.as_mut().unwrap()[1].vm_type = Some("evm".into());
        let mut source = FixtureSource::default();
        source.blocks.insert(9, block);
        source.receipts.insert(
            "20".into(),
            ReceiptView {
                transaction_hash: "20".into(),
                block_hash: "aa".into(),
                block_height: 9,
                transaction_index: 1,
                success: true,
                gas_used: 21000,
                effective_gas_price: "1".into(),
                contract_address: None,
                log_count: 0,
                logs: Vec::new(),
            },
        );
        let index = Arc::new(CanonicalIndex::default());
        let worker = IngestionWorker::new("mars-testnet", source, Arc::clone(&index)).unwrap();
        assert_eq!(
            worker
                .ingest_height(9, IndexFinality::Safe, 1)
                .unwrap()
                .indexed_receipts,
            1
        );
        assert!(index
            .get_transaction("mars-testnet", "20")
            .unwrap()
            .receipt
            .is_some());
        assert!(index
            .get_transaction("mars-testnet", "10")
            .unwrap()
            .receipt
            .is_none());
        assert!(worker.repair_missing_vm_receipts(0, 200).is_err());
        assert!(worker.repair_missing_vm_receipts(8, 201).is_err());
        assert_eq!(worker.repair_missing_vm_receipts(8, 200).unwrap(), 0);
    }

    #[test]
    fn worker_bounds_receipt_fanout_and_only_exposes_canonical_results() {
        let mut source = FixtureSource::default();
        source.blocks.insert(9, block());
        source.receipts.insert(
            "10".to_owned(),
            ReceiptView {
                transaction_hash: "10".to_owned(),
                block_hash: "aa".to_owned(),
                block_height: 9,
                transaction_index: 0,
                success: true,
                gas_used: 21_000,
                effective_gas_price: "1".to_owned(),
                contract_address: None,
                log_count: 0,
                logs: Vec::new(),
            },
        );
        let index = Arc::new(CanonicalIndex::default());
        let worker = IngestionWorker::new("mars-testnet", source, Arc::clone(&index)).unwrap();

        let report = worker.ingest_height(9, IndexFinality::Safe, 1).unwrap();
        assert_eq!(report.indexed_transactions, 2);
        assert_eq!(report.indexed_receipts, 1);
        assert!(index
            .get_transaction("mars-testnet", "10")
            .unwrap()
            .receipt
            .is_some());
        assert!(index
            .get_transaction("mars-testnet", "20")
            .unwrap()
            .receipt
            .is_none());
    }

    #[test]
    fn worker_rejects_an_upstream_block_at_the_wrong_height() {
        let mut source = FixtureSource::default();
        source.blocks.insert(8, block());
        let worker =
            IngestionWorker::new("mars-testnet", source, Arc::new(CanonicalIndex::default()))
                .unwrap();

        let error = worker
            .ingest_height(8, IndexFinality::Observed, 0)
            .unwrap_err();
        assert_eq!(error.code, NativeErrorCode::InvalidParams);
    }

    #[test]
    fn concurrent_fetch_commits_in_order_and_stops_at_invalid_height() {
        let mut source = FixtureSource::default();
        source.chain_info.best_height = 10;
        source.chain_info.best_hash = "44".to_owned();
        for (height, hash, parent) in [
            (7, "11", "00"),
            (8, "22", "11"),
            (9, "33", "22"),
            (10, "44", "33"),
        ] {
            source.blocks.insert(height, block_at(height, hash, parent));
        }
        source.blocks.get_mut(&9).unwrap().header.height = 99;
        let index = Arc::new(CanonicalIndex::default());
        let mut worker =
            IngestionWorker::new_verified("mars-testnet", 2, source, Arc::clone(&index)).unwrap();
        let error = worker
            .sync_to_tip(1, 4, 0, |_, _| IndexFinality::Observed)
            .unwrap_err();
        assert_eq!(error.code, NativeErrorCode::InvalidParams);
        assert_eq!(
            index.summary("mars-testnet").unwrap().observed_height,
            Some(8)
        );
        assert!(index.get_block_at_height("mars-testnet", 10).is_err());
        worker.source.blocks.get_mut(&9).unwrap().header.height = 9;
        let report = worker
            .sync_to_tip(1, 4, 0, |_, _| IndexFinality::Observed)
            .unwrap();
        assert!(report.source_tip_reconciled);
        assert_eq!(report.indexed_height, Some(10));
    }

    #[test]
    fn worker_rejects_a_bad_receipt_before_exposing_its_block() {
        let mut source = FixtureSource::default();
        source.blocks.insert(9, block());
        source.receipts.insert(
            "10".to_owned(),
            ReceiptView {
                transaction_hash: "10".to_owned(),
                block_hash: "bb".to_owned(),
                block_height: 9,
                transaction_index: 0,
                success: true,
                gas_used: 0,
                effective_gas_price: "0".to_owned(),
                contract_address: None,
                log_count: 0,
                logs: Vec::new(),
            },
        );
        let index = Arc::new(CanonicalIndex::default());
        let worker = IngestionWorker::new("mars-testnet", source, Arc::clone(&index)).unwrap();

        let error = worker.ingest_height(9, IndexFinality::Safe, 1).unwrap_err();
        assert_eq!(error.code, NativeErrorCode::Conflict);
        assert!(index.get_block_at_height("mars-testnet", 9).is_err());
    }

    #[test]
    fn verified_worker_refuses_a_raw_source_from_a_different_chain() {
        let source = FixtureSource::default();
        let error = match IngestionWorker::new_verified(
            "mars-testnet",
            3,
            source,
            Arc::new(CanonicalIndex::default()),
        ) {
            Ok(_) => panic!("a mismatched chain identity must be rejected"),
            Err(error) => error,
        };
        assert_eq!(error.code, NativeErrorCode::InvalidParams);
    }

    #[test]
    fn verified_worker_replays_a_bounded_window_to_the_current_tip() {
        let mut source = FixtureSource::default();
        source.blocks.insert(8, block_at(8, "bb", "00"));
        source.blocks.insert(9, block_at(9, "aa", "bb"));
        let index = Arc::new(CanonicalIndex::default());
        let worker =
            IngestionWorker::new_verified("mars-testnet", 2, source, Arc::clone(&index)).unwrap();

        let report = worker
            .sync_to_tip(1, 2, 0, |chain_info, height| {
                if height <= chain_info.network_confirmed_height {
                    IndexFinality::Safe
                } else {
                    IndexFinality::Observed
                }
            })
            .unwrap();
        assert_eq!(report.from_height, Some(8));
        assert_eq!(report.through_height, Some(9));
        assert_eq!(report.indexed_blocks, 2);
        assert!(report.source_tip_reconciled);
        assert_eq!(
            index.summary("mars-testnet").unwrap().observed_height,
            Some(9)
        );
        assert_eq!(
            index
                .get_block_at_height("mars-testnet", 8)
                .unwrap()
                .finality,
            IndexFinality::Safe
        );
    }

    #[test]
    fn verified_worker_skips_the_non_block_zero_height_on_a_fresh_chain() {
        let mut source = FixtureSource::default();
        source.chain_info.best_height = 1;
        source.chain_info.best_hash = "aa".to_owned();
        source.chain_info.consensus_confirmed_height = 1;
        source.chain_info.network_confirmed_height = 0;
        source.blocks.insert(1, block_at(1, "aa", "00"));
        let index = Arc::new(CanonicalIndex::default());
        let worker =
            IngestionWorker::new_verified("mars-testnet", 2, source, Arc::clone(&index)).unwrap();

        let report = worker
            .sync_to_tip(12, 128, 0, |_, _| IndexFinality::Observed)
            .unwrap();

        assert_eq!(report.from_height, Some(1));
        assert_eq!(report.through_height, Some(1));
        assert_eq!(report.indexed_blocks, 1);
        assert!(report.source_tip_reconciled);
        assert_eq!(
            index.summary("mars-testnet").unwrap().observed_height,
            Some(1)
        );
    }

    #[test]
    fn verified_worker_refuses_a_source_tip_that_regresses_below_the_index() {
        let index = Arc::new(CanonicalIndex::default());
        index
            .insert_block(
                "mars-testnet",
                block_at(10, "cc", "aa"),
                IndexFinality::Observed,
            )
            .unwrap();
        let worker =
            IngestionWorker::new_verified("mars-testnet", 2, FixtureSource::default(), index)
                .unwrap();

        let error = worker
            .sync_to_tip(1, 2, 0, |_, _| IndexFinality::Observed)
            .unwrap_err();
        assert_eq!(error.code, NativeErrorCode::Unavailable);
        assert!(error.message.contains("regressed"));
    }

    #[test]
    fn sync_requires_a_worker_with_a_verified_raw_chain_identity() {
        let worker = IngestionWorker::new(
            "mars-testnet",
            FixtureSource::default(),
            Arc::new(CanonicalIndex::default()),
        )
        .unwrap();
        let error = worker
            .sync_to_tip(1, 1, 0, |_, _| IndexFinality::Observed)
            .unwrap_err();
        assert_eq!(error.code, NativeErrorCode::InvalidParams);
    }
}
