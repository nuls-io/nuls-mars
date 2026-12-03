//! Chain-scoped canonical read model used by the public service.
//!
//! The in-memory implementation is deliberately deterministic and is the
//! service contract for a later durable Redb/PostgreSQL implementation. It
//! never shares state across chain keys and removes canonical visibility from
//! a displaced fork before exposing a replacement branch.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::sync::RwLock;

use nuls_api_bridge::{
    AccountView, BlockView, ContractCodeView, ContractStorageView, NativeResult,
    NativeServiceError, PageRequest, ReceiptLogView, ReceiptView, TransactionView,
};
use nuls_core::Address;
use serde::{Deserialize, Serialize};

use crate::is_valid_chain_key;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndexFinality {
    Observed,
    Safe,
    Finalized,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedBlock {
    pub chain_key: String,
    pub block: BlockView,
    pub canonical: bool,
    pub finality: IndexFinality,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedTransaction {
    pub chain_key: String,
    pub transaction: TransactionView,
    pub canonical: bool,
    pub receipt: Option<ReceiptView>,
}

/// Canonical contract discovery data derived from contract transactions. The
/// hash set keeps repeated poll/replay ingestion idempotent and lets reorg
/// handling remove displaced activity precisely.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractRecord {
    pub address: String,
    #[serde(default)]
    pub vm_type: Option<String>,
    pub creator: Option<String>,
    pub created_transaction_hash: Option<String>,
    pub created_height: Option<u64>,
    pub created_timestamp: Option<u64>,
    pub last_activity_height: Option<u64>,
    pub last_activity_transaction_hash: Option<String>,
    #[serde(default)]
    pub transaction_hashes: BTreeSet<String>,
    /// A durable counter avoids loading every historical contract hash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transaction_count: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractState {
    pub code: ContractCodeView,
    pub storage: BTreeMap<String, String>,
    #[serde(default)]
    pub record: ContractRecord,
}

/// A chain-scoped asset discovered from canonical native transfers or VM
/// receipt events. Contract metadata remains optional because a token can be
/// observed before its optional name/symbol/decimals calls are available.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetRecord {
    pub id: String,
    pub kind: String,
    pub standard: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contract: Option<String>,
    pub name: String,
    pub symbol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decimals: Option<u8>,
    #[serde(default)]
    pub holder_count: u64,
    #[serde(default)]
    pub transfer_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supply: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_supply: Option<String>,
    #[serde(default)]
    pub holder_balances: BTreeMap<String, String>,
    /// Current VM-native balance snapshot. Unlike transfer-derived balances,
    /// this is populated from a VM state adapter (currently SVM NSTK1).
    #[serde(default)]
    pub snapshot_holder_balances: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_supply: Option<String>,
    #[serde(default)]
    pub metadata_attempted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedAssetTransfer {
    pub asset_id: String,
    pub standard: String,
    pub contract: Option<String>,
    pub token_id: Option<String>,
    pub from: String,
    pub to: String,
    pub amount: String,
    pub transaction_hash: String,
    pub block_hash: String,
    pub block_height: u64,
    pub log_index: u64,
    pub canonical: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetHolderRecord {
    pub asset_id: String,
    pub standard: String,
    pub decimals: Option<u8>,
    pub address: String,
    pub amount: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountAssetHolding {
    pub asset_id: String,
    pub standard: String,
    pub contract: Option<String>,
    pub name: String,
    pub symbol: String,
    pub decimals: Option<u8>,
    pub amount: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NftRecord {
    pub id: String,
    pub contract: String,
    pub token_id: String,
    pub collection: String,
    pub name: String,
    pub standard: String,
    pub owner: String,
    pub mint_hash: String,
    pub accent: String,
    pub transfer_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ServicePage<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<String>,
}

/// A chain-scoped snapshot for aggregate explorer presentation. These values
/// are derived solely from the canonical read model and deliberately avoid
/// estimating unindexed protocol data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ChainIndexSummary {
    pub observed_height: Option<u64>,
    pub safe_height: Option<u64>,
    pub finalized_height: Option<u64>,
    pub canonical_block_count: u64,
    pub canonical_transaction_count: u64,
}

#[derive(Debug, Default)]
pub struct CanonicalIndex {
    chains: RwLock<BTreeMap<String, ChainIndex>>,
    query_store: Option<std::sync::Arc<crate::postgres_index::PgQueryStore>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ChainIndex {
    blocks: BTreeMap<String, IndexedBlock>,
    canonical_heights: BTreeMap<u64, String>,
    transactions: BTreeMap<String, IndexedTransaction>,
    accounts: BTreeMap<String, AccountView>,
    contracts: BTreeMap<String, ContractState>,
    #[serde(default)]
    assets: BTreeMap<String, AssetRecord>,
    #[serde(default)]
    asset_transfers: BTreeMap<String, IndexedAssetTransfer>,
    // Derived bookkeeping is rebuilt on restore, never added to the snapshot contract.
    #[serde(skip)]
    canonical_transaction_count: u64,
    #[serde(skip)]
    native_transfer_tip: Option<NativeTransferOrder>,
    #[cfg(test)]
    #[serde(skip)]
    asset_summary_rebuilds: u64,
}

// Height, transaction position in its canonical block, hash fallback, leg ordinal.
type NativeTransferOrder = (u64, usize, String, u64);

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CanonicalIndexSnapshot {
    schema_version: u16,
    chains: BTreeMap<String, ChainIndex>,
}

#[derive(Serialize)]
struct CanonicalIndexSnapshotRef<'a> {
    schema_version: u16,
    chains: &'a BTreeMap<String, ChainIndex>,
}

fn canonical_contract_address(value: String) -> String {
    crate::nuls_mars_rpc::normalized_contract_address(&value).unwrap_or(value)
}

fn canonicalize_transaction(transaction: &mut TransactionView) {
    transaction.contract_address = transaction
        .contract_address
        .take()
        .map(canonical_contract_address);
}

fn canonicalize_receipt(receipt: &mut ReceiptView) {
    receipt.contract_address = receipt
        .contract_address
        .take()
        .map(canonical_contract_address);
    for log in &mut receipt.logs {
        log.address = canonical_contract_address(std::mem::take(&mut log.address));
    }
}

fn canonicalize_indexed_transaction(transaction: &mut IndexedTransaction) {
    canonicalize_transaction(&mut transaction.transaction);
    if let Some(receipt) = transaction.receipt.as_mut() {
        canonicalize_receipt(receipt);
    }
}

fn canonicalize_chain_index(mut chain: ChainIndex) -> ChainIndex {
    for block in chain.blocks.values_mut() {
        if let Some(transactions) = block.block.transactions.as_mut() {
            for transaction in transactions {
                canonicalize_transaction(transaction);
            }
        }
    }
    for transaction in chain.transactions.values_mut() {
        canonicalize_indexed_transaction(transaction);
    }
    for asset in chain.assets.values_mut() {
        asset.contract = asset.contract.take().map(canonical_contract_address);
    }
    for transfer in chain.asset_transfers.values_mut() {
        transfer.contract = transfer.contract.take().map(canonical_contract_address);
    }

    let old_contracts = std::mem::take(&mut chain.contracts);
    let mut contracts: BTreeMap<String, ContractState> = BTreeMap::new();
    for (old_key, mut state) in old_contracts {
        let address = canonical_contract_address(old_key);
        state.code.address = canonical_contract_address(state.code.address);
        state.record.address = address.clone();
        if let Some(existing) = contracts.get_mut(&address) {
            if existing.code.code_hex == "0x" && state.code.code_hex != "0x" {
                existing.code = state.code.clone();
            }
            existing.storage.extend(state.storage.clone());
            existing
                .record
                .transaction_hashes
                .extend(state.record.transaction_hashes.clone());
            if existing.record.vm_type.is_none() {
                existing.record.vm_type = state.record.vm_type.clone();
            }
            if existing.record.creator.is_none() {
                existing.record.creator = state.record.creator.clone();
            }
            if existing.record.created_transaction_hash.is_none() {
                existing.record.created_transaction_hash =
                    state.record.created_transaction_hash.clone();
                existing.record.created_height = state.record.created_height;
                existing.record.created_timestamp = state.record.created_timestamp;
            }
            if existing.record.last_activity_height.is_none_or(|height| {
                state
                    .record
                    .last_activity_height
                    .is_some_and(|other| other > height)
            }) {
                existing.record.last_activity_height = state.record.last_activity_height;
                existing.record.last_activity_transaction_hash =
                    state.record.last_activity_transaction_hash.clone();
            }
        } else {
            state.code.address = address.clone();
            state.record.address = address.clone();
            contracts.insert(address, state);
        }
    }
    chain.contracts = contracts;
    chain
}

struct CountingWriter<W> {
    inner: W,
    bytes: u64,
}

impl<W: Write> Write for CountingWriter<W> {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        let written = self.inner.write(buffer)?;
        self.bytes = self.bytes.saturating_add(written as u64);
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

const SNAPSHOT_SCHEMA_VERSION: u16 = 1;

impl CanonicalIndex {
    /// Production SQL mode never hydrates the historical memory maps.
    pub fn with_query_store(store: std::sync::Arc<crate::postgres_index::PgQueryStore>) -> Self {
        Self {
            chains: RwLock::new(BTreeMap::new()),
            query_store: Some(store),
        }
    }

    pub fn query_store(&self) -> Option<&std::sync::Arc<crate::postgres_index::PgQueryStore>> {
        self.query_store.as_ref()
    }

    /// Serializes the complete canonical read model for the explicitly
    /// configured state store. The durable writer owns atomic replacement;
    /// this method only captures a lock-consistent snapshot.
    pub fn snapshot_json(&self) -> NativeResult<Vec<u8>> {
        let mut bytes = Vec::new();
        self.write_snapshot_json(&mut bytes)?;
        Ok(bytes)
    }

    /// Streams a lock-consistent snapshot without cloning the complete read
    /// model or allocating a second full JSON buffer.
    pub fn write_snapshot_json<W: Write>(&self, writer: W) -> NativeResult<u64> {
        if self.query_store.is_some() {
            return Err(NativeServiceError::invalid_params(
                "SQL history cannot be exported as a memory snapshot; use a database backup",
            ));
        }
        let chains = self.read_chains()?;
        let mut writer = CountingWriter {
            inner: writer,
            bytes: 0,
        };
        serde_json::to_writer(
            &mut writer,
            &CanonicalIndexSnapshotRef {
                schema_version: SNAPSHOT_SCHEMA_VERSION,
                chains: &chains,
            },
        )
        .map_err(|_| {
            NativeServiceError::internal("canonical index snapshot serialization failed")
        })?;
        writer
            .flush()
            .map_err(|_| NativeServiceError::internal("canonical index snapshot flush failed"))?;
        Ok(writer.bytes)
    }

    /// Restores a state file only after checking the canonical invariants that
    /// public reads rely on. A corrupt or incompatible file is rejected at
    /// startup instead of silently exposing a mixed-fork view.
    pub fn from_snapshot_json(bytes: &[u8]) -> NativeResult<Self> {
        let snapshot = serde_json::from_slice::<CanonicalIndexSnapshot>(bytes).map_err(|_| {
            NativeServiceError::invalid_params("canonical index snapshot is invalid")
        })?;
        Self::from_snapshot(snapshot)
    }

    /// Parses directly from a reader without retaining a second full JSON buffer.
    pub fn from_snapshot_reader<R: Read>(reader: R) -> NativeResult<Self> {
        let snapshot =
            serde_json::from_reader::<R, CanonicalIndexSnapshot>(reader).map_err(|_| {
                NativeServiceError::invalid_params("canonical index snapshot is invalid")
            })?;
        Self::from_snapshot(snapshot)
    }

    fn from_snapshot(snapshot: CanonicalIndexSnapshot) -> NativeResult<Self> {
        if snapshot.schema_version != SNAPSHOT_SCHEMA_VERSION {
            return Err(NativeServiceError::invalid_params(
                "canonical index snapshot schema version is unsupported",
            ));
        }
        let mut chains = snapshot
            .chains
            .into_iter()
            .map(|(chain_key, chain)| (chain_key, canonicalize_chain_index(chain)))
            .collect::<BTreeMap<_, _>>();
        validate_snapshot(&chains)?;
        for chain in chains.values_mut() {
            // Older header-only replays could lose the block's hash list while
            // retaining indexed transactions. Repair this derived traversal
            // membership once, rather than scanning transactions on every page.
            for transaction in chain
                .transactions
                .values()
                .filter(|transaction| transaction.canonical)
            {
                if let Some(block) = transaction
                    .transaction
                    .block_hash
                    .as_ref()
                    .and_then(|hash| chain.blocks.get_mut(hash))
                {
                    block
                        .block
                        .transaction_hashes
                        .push(transaction.transaction.hash.clone());
                }
            }
            for block in chain.blocks.values_mut() {
                let mut seen = BTreeSet::new();
                block
                    .block
                    .transaction_hashes
                    .retain(|hash| seen.insert(hash.clone()));
            }
            chain.canonical_transaction_count = chain
                .transactions
                .values()
                .filter(|transaction| transaction.canonical)
                .count() as u64;
            // Legacy native summaries were hash-ordered. Rebuild once in canonical
            // chronology so future native deltas and reorgs use the same semantics.
            rebuild_asset_summaries(chain);
        }
        Ok(Self {
            chains: RwLock::new(chains),
            query_store: None,
        })
    }

    pub fn insert_block(
        &self,
        chain_key: &str,
        block: BlockView,
        finality: IndexFinality,
    ) -> NativeResult<()> {
        if let Some(store) = &self.query_store {
            return store.commit_block(chain_key, block, finality, Vec::new());
        }
        validate_chain_key(chain_key)?;
        let height = block.header.height;
        let hash = normalize_hex(&block.header.hash)?;
        let mut canonical_block = block;
        canonical_block.header.hash = hash.clone();
        canonical_block.header.parent_hash = normalize_hex(&canonical_block.header.parent_hash)?;
        if let Some(transactions) = canonical_block.transactions.as_mut() {
            for transaction in transactions {
                transaction.hash = normalize_hex(&transaction.hash)?;
                transaction.contract_address = transaction
                    .contract_address
                    .take()
                    .map(canonical_contract_address);
                transaction.block_hash = Some(hash.clone());
                transaction.block_height = Some(height);
            }
        }
        let transaction_hashes = canonical_block
            .transactions
            .as_ref()
            .map(|transactions| {
                transactions
                    .iter()
                    .map(|transaction| transaction.hash.clone())
                    .collect()
            })
            .unwrap_or_else(|| canonical_block.transaction_hashes.clone());
        canonical_block.transaction_hashes = transaction_hashes.clone();
        for hash in &mut canonical_block.transaction_hashes {
            *hash = normalize_hex(hash)?;
        }

        let mut chains = self.write_chains()?;
        let chain = chains.entry(chain_key.to_owned()).or_default();
        let same_canonical_block = chain
            .canonical_heights
            .get(&height)
            .is_some_and(|existing_hash| existing_hash == &hash);
        let effective_finality = chain
            .blocks
            .get(&hash)
            .filter(|block| block.canonical)
            .map_or(finality, |block| block.finality.max(finality));
        if height > 0 {
            if let Some(expected_parent_hash) = chain.canonical_heights.get(&(height - 1)) {
                if canonical_block.header.parent_hash != *expected_parent_hash {
                    return Err(NativeServiceError {
                        code: nuls_api_bridge::NativeErrorCode::Conflict,
                        message: "block parent does not match the canonical chain".to_owned(),
                        requested_height: Some(height),
                        available_from: None,
                        retryable: false,
                    });
                }
            }
        }

        // A replacement at height H invalidates canonical visibility at H and
        // above. The replacement branch is subsequently inserted in height
        // order, so no mixed-fork list can become observable.
        let displaced = if same_canonical_block {
            Vec::new()
        } else {
            chain
                .canonical_heights
                .range(height..)
                .map(|(existing_height, existing_hash)| (*existing_height, existing_hash.clone()))
                .collect::<Vec<_>>()
        };
        if displaced.iter().any(|(_, existing_hash)| {
            chain
                .blocks
                .get(existing_hash)
                .is_some_and(|block| block.canonical && block.finality == IndexFinality::Finalized)
        }) {
            return Err(NativeServiceError {
                code: nuls_api_bridge::NativeErrorCode::Conflict,
                message: "a finalized canonical block cannot be replaced".to_owned(),
                requested_height: Some(height),
                available_from: None,
                retryable: false,
            });
        }
        for (existing_height, existing_hash) in displaced {
            chain.canonical_heights.remove(&existing_height);
            mark_block_branch_non_canonical(chain, &existing_hash);
        }

        if same_canonical_block {
            // Header-only and partial body replays must not hide already indexed transactions.
            if let Some(existing) = chain.blocks.get(&hash) {
                canonical_block
                    .transaction_hashes
                    .extend(existing.block.transaction_hashes.clone());
                let mut seen = BTreeSet::new();
                canonical_block
                    .transaction_hashes
                    .retain(|hash| seen.insert(hash.clone()));
            }
        }

        chain.canonical_heights.insert(height, hash.clone());
        chain.blocks.insert(
            hash.clone(),
            IndexedBlock {
                chain_key: chain_key.to_owned(),
                block: canonical_block.clone(),
                canonical: true,
                finality: effective_finality,
            },
        );
        if let Some(transactions) = canonical_block.transactions {
            for transaction in transactions {
                let transaction_hash = transaction.hash.clone();
                let existing = chain.transactions.get(&transaction_hash);
                let receipt = existing
                    .filter(|existing| {
                        same_canonical_block
                            && existing.canonical
                            && existing.transaction.block_hash.as_deref() == Some(hash.as_str())
                    })
                    .and_then(|existing| existing.receipt.clone());
                if !existing.is_some_and(|existing| existing.canonical) {
                    chain.canonical_transaction_count += 1;
                }
                chain.transactions.insert(
                    transaction_hash,
                    IndexedTransaction {
                        chain_key: chain_key.to_owned(),
                        transaction,
                        canonical: true,
                        receipt,
                    },
                );
            }
        }
        Ok(())
    }

    pub fn insert_receipt(&self, chain_key: &str, receipt: ReceiptView) -> NativeResult<()> {
        if let Some(store) = &self.query_store {
            return store.insert_receipt(chain_key, receipt);
        }
        validate_chain_key(chain_key)?;
        let hash = normalize_hex(&receipt.transaction_hash)?;
        let block_hash = normalize_hex(&receipt.block_hash)?;
        let mut chains = self.write_chains()?;
        let chain = chains
            .get_mut(chain_key)
            .ok_or_else(|| NativeServiceError::not_found("chain has no indexed transactions"))?;
        let transaction = chain
            .transactions
            .get_mut(&hash)
            .ok_or_else(|| NativeServiceError::not_found("transaction is not indexed"))?;
        if !transaction.canonical {
            return Err(NativeServiceError::not_found(
                "transaction is not canonical on this chain",
            ));
        }
        if transaction.transaction.block_hash.as_deref() != Some(block_hash.as_str())
            || transaction.transaction.block_height != Some(receipt.block_height)
        {
            return Err(NativeServiceError {
                code: nuls_api_bridge::NativeErrorCode::Conflict,
                message: "receipt does not match the canonical transaction block".to_owned(),
                requested_height: Some(receipt.block_height),
                available_from: None,
                retryable: false,
            });
        }
        let mut canonical_receipt = receipt;
        canonical_receipt.transaction_hash = hash;
        canonical_receipt.block_hash = block_hash;
        canonical_receipt.contract_address = canonical_receipt
            .contract_address
            .take()
            .map(canonical_contract_address);
        for log in &mut canonical_receipt.logs {
            log.address = canonical_contract_address(std::mem::take(&mut log.address));
        }
        transaction.receipt = Some(canonical_receipt);
        Ok(())
    }

    pub fn upsert_native_asset(
        &self,
        chain_key: &str,
        chain_id: u16,
        symbol: &str,
        decimals: u8,
    ) -> NativeResult<String> {
        if let Some(store) = &self.query_store {
            return store.with_writer(|tx| {
                crate::postgres_assets::upsert_native_asset(
                    tx,
                    store.namespace(),
                    chain_key,
                    chain_id,
                    symbol,
                    decimals,
                )
            });
        }
        validate_chain_key(chain_key)?;
        if symbol.trim().is_empty() || decimals > 38 {
            return Err(NativeServiceError::invalid_params(
                "native asset metadata is invalid",
            ));
        }
        let id = format!("native:{chain_id}:0");
        let mut chains = self.write_chains()?;
        let asset = chains
            .entry(chain_key.to_owned())
            .or_default()
            .assets
            .entry(id.clone())
            .or_insert_with(|| AssetRecord {
                id: id.clone(),
                kind: "native".to_owned(),
                standard: "NATIVE".to_owned(),
                vm_type: None,
                contract: None,
                name: symbol.to_owned(),
                symbol: symbol.to_owned(),
                decimals: Some(decimals),
                holder_count: 0,
                transfer_count: 0,
                supply: None,
                metadata_supply: None,
                holder_balances: BTreeMap::new(),
                snapshot_holder_balances: BTreeMap::new(),
                snapshot_supply: None,
                metadata_attempted: true,
            });
        asset.name = symbol.to_owned();
        asset.symbol = symbol.to_owned();
        asset.decimals = Some(decimals);
        Ok(id)
    }

    /// Adds native coin-data legs to the chain asset index. Native balances
    /// are deliberately labelled as observed participants until a complete
    /// historical balance snapshot is available.
    pub fn observe_native_transaction(
        &self,
        chain_key: &str,
        transaction: &IndexedTransaction,
    ) -> NativeResult<()> {
        if self.query_store.is_some() {
            return Ok(());
        }
        validate_chain_key(chain_key)?;
        let Some(block_hash) = transaction.transaction.block_hash.as_deref() else {
            return Ok(());
        };
        let Some(block_height) = transaction.transaction.block_height else {
            return Ok(());
        };
        let mut chains = self.write_chains()?;
        let chain = chains
            .get_mut(chain_key)
            .ok_or_else(|| NativeServiceError::not_found("chain has no indexed assets"))?;
        let Some(native_id) = chain
            .assets
            .values()
            .find(|asset| asset.kind == "native")
            .map(|asset| asset.id.clone())
        else {
            return Ok(());
        };
        let tx_hash = normalize_hex(&transaction.transaction.hash)?;
        let mut transfers = Vec::with_capacity(
            transaction.transaction.inputs.len() + transaction.transaction.outputs.len(),
        );
        let mut ordinal = 0_u64;
        for coin in &transaction.transaction.inputs {
            let key = format!("native:{tx_hash}:in:{ordinal}");
            transfers.push((
                key,
                IndexedAssetTransfer {
                    asset_id: native_id.clone(),
                    standard: "NATIVE".to_owned(),
                    contract: None,
                    token_id: None,
                    from: coin.address.clone(),
                    to: zero_address(),
                    amount: coin.amount.clone(),
                    transaction_hash: tx_hash.clone(),
                    block_hash: block_hash.to_owned(),
                    block_height,
                    log_index: ordinal,
                    canonical: transaction.canonical,
                },
            ));
            ordinal = ordinal.saturating_add(1);
        }
        let output_legs = if transaction.transaction.outputs.is_empty() {
            transaction
                .transaction
                .coinbase
                .as_ref()
                .map(|reward| {
                    reward
                        .outputs
                        .iter()
                        .map(|coin| (&coin.address, &coin.amount))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default()
        } else {
            transaction
                .transaction
                .outputs
                .iter()
                .map(|coin| (&coin.address, &coin.amount))
                .collect::<Vec<_>>()
        };
        for (address, amount) in output_legs {
            let key = format!("native:{tx_hash}:out:{ordinal}");
            transfers.push((
                key,
                IndexedAssetTransfer {
                    asset_id: native_id.clone(),
                    standard: "NATIVE".to_owned(),
                    contract: None,
                    token_id: None,
                    from: zero_address(),
                    to: address.clone(),
                    amount: amount.clone(),
                    transaction_hash: tx_hash.clone(),
                    block_hash: block_hash.to_owned(),
                    block_height,
                    log_index: ordinal,
                    canonical: transaction.canonical,
                },
            ));
            ordinal = ordinal.saturating_add(1);
        }
        let updates = transfers
            .into_iter()
            .filter(|(key, transfer)| chain.asset_transfers.get(key) != Some(transfer))
            .collect::<Vec<_>>();
        if updates.is_empty() {
            return Ok(());
        }
        let position = chain
            .blocks
            .get(block_hash)
            .and_then(|block| {
                block
                    .block
                    .transaction_hashes
                    .iter()
                    .position(|hash| hash == &tx_hash)
            })
            .unwrap_or(usize::MAX);
        let order = |transfer: &IndexedAssetTransfer| {
            (
                transfer.block_height,
                position,
                transfer.transaction_hash.clone(),
                transfer.log_index,
            )
        };
        // Only append strictly later, new legs. Replacements and late historical
        // observations take the same chronological rebuild used after reorg/restore.
        let incremental = updates.iter().all(|(key, transfer)| {
            chain.asset_transfers.get(key).is_none_or(|existing| {
                // An archived branch record can be promoted only after its
                // immutable content matches the newly verified source leg.
                // This also handles old bootstrap-induced orphan records.
                if existing.canonical || !transfer.canonical {
                    return false;
                }
                let mut promoted = existing.clone();
                promoted.canonical = true;
                promoted == *transfer
            }) && (!transfer.canonical
                || chain
                    .native_transfer_tip
                    .as_ref()
                    .is_none_or(|tip| order(transfer) > *tip))
        });
        for (key, transfer) in updates {
            if incremental && transfer.canonical {
                let asset = chain
                    .assets
                    .get_mut(&native_id)
                    .expect("native asset exists");
                apply_native_transfer(asset, &transfer);
                chain.native_transfer_tip = Some(order(&transfer));
            }
            chain.asset_transfers.insert(key, transfer);
        }
        if !incremental {
            rebuild_asset_summaries(chain);
        }
        Ok(())
    }

    /// Decodes the standard EVM Transfer event. ERC-20 uses three indexed
    /// topics plus a 32-byte amount; ERC-721 uses four indexed topics and the
    /// fourth topic is the token id. Unknown VM events remain available under
    /// the generic contract index and are not guessed as token transfers.
    pub fn observe_receipt_assets(
        &self,
        chain_key: &str,
        receipt: &ReceiptView,
    ) -> NativeResult<()> {
        if self.query_store.is_some() {
            return Ok(());
        }
        validate_chain_key(chain_key)?;
        if !receipt.success {
            return Ok(());
        }
        let mut chains = self.write_chains()?;
        let chain = chains
            .get_mut(chain_key)
            .ok_or_else(|| NativeServiceError::not_found("chain has no indexed assets"))?;
        let tx_hash = normalize_hex(&receipt.transaction_hash)?;
        let block_hash = normalize_hex(&receipt.block_hash)?;
        let mut changed = false;
        for log in &receipt.logs {
            let Some(transfer) =
                parse_transfer_log(log, &tx_hash, &block_hash, receipt.block_height)
            else {
                continue;
            };
            let key = format!(
                "{}:{}:{}",
                transfer.asset_id, transfer.transaction_hash, transfer.log_index
            );
            if chain.asset_transfers.get(&key) == Some(&transfer) {
                continue;
            }
            changed = true;
            chain
                .assets
                .entry(transfer.asset_id.clone())
                .or_insert_with(|| {
                    let is_nft = transfer.standard == "ERC-721";
                    let contract = transfer.contract.clone().unwrap_or_default();
                    AssetRecord {
                        id: transfer.asset_id.clone(),
                        kind: if is_nft {
                            "nft".to_owned()
                        } else {
                            "erc20".to_owned()
                        },
                        standard: transfer.standard.clone(),
                        vm_type: Some("evm".to_owned()),
                        contract: transfer.contract.clone(),
                        name: if is_nft {
                            format!("NFT collection {contract}")
                        } else {
                            "ERC-20 token".to_owned()
                        },
                        symbol: "—".to_owned(),
                        // Do not infer ERC-20 decimals. Until the optional EVM
                        // metadata call succeeds the browser must show the
                        // value as unavailable instead of presenting a false
                        // 18-decimal contract assumption.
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
                });
            chain.asset_transfers.insert(key, transfer);
        }
        if changed {
            rebuild_asset_summaries(chain);
        }
        Ok(())
    }

    /// Indexes the canonical state of a VM-native fungible token. This is
    /// intentionally separate from receipt log parsing: SVM token programs
    /// persist their balances in account data and Move/WASM adapters can use
    /// the same method once they expose an equivalent state snapshot.
    pub fn observe_vm_token_snapshot(
        &self,
        chain_key: &str,
        contract: &str,
        vm_type: &str,
        decimals: u8,
        supply: &str,
        holders: BTreeMap<String, String>,
    ) -> NativeResult<()> {
        // Runtime snapshots are independent observations, never a historical
        // opening balance on top of which old transfers are applied again.
        if let Some(store) = &self.query_store {
            validate_chain_key(chain_key)?;
            if vm_type == "svm" {
                let contract = normalize_contract_address(contract)?;
                return store.with_writer(|tx| {
                    crate::postgres_assets::observe_existing_svm_catalog_metadata(
                        tx,
                        store.namespace(),
                        chain_key,
                        &contract,
                        decimals,
                    )
                });
            }
            return Ok(());
        }
        validate_chain_key(chain_key)?;
        if !matches!(vm_type, "svm" | "move" | "wasm" | "evm") {
            return Err(NativeServiceError::invalid_params("unsupported asset VM"));
        }
        let contract = normalize_contract_address(contract)?;
        let supply = normalize_decimal(supply)?;
        let asset_id = format!("vm-token:{vm_type}:{contract}");
        let mut chains = self.write_chains()?;
        let chain = chains.entry(chain_key.to_owned()).or_default();
        let asset = chain
            .assets
            .entry(asset_id.clone())
            .or_insert_with(|| AssetRecord {
                id: asset_id.clone(),
                kind: "erc20".to_owned(),
                standard: vm_token_standard(vm_type).to_owned(),
                vm_type: Some(vm_type.to_owned()),
                contract: Some(contract.clone()),
                name: format!("{} token", vm_type.to_ascii_uppercase()),
                symbol: format!("{}-TOKEN", vm_type.to_ascii_uppercase()),
                decimals: Some(decimals),
                holder_count: 0,
                transfer_count: 0,
                supply: None,
                metadata_supply: None,
                holder_balances: BTreeMap::new(),
                snapshot_holder_balances: BTreeMap::new(),
                snapshot_supply: None,
                metadata_attempted: true,
            });
        asset.standard = vm_token_standard(vm_type).to_owned();
        asset.vm_type = Some(vm_type.to_owned());
        asset.contract = Some(contract);
        asset.decimals = Some(decimals);
        asset.snapshot_supply = Some(supply);
        asset.snapshot_holder_balances = holders;
        rebuild_asset_summaries(chain);
        Ok(())
    }

    // Keep the existing ingestion interface stable; these are distinct VM metadata fields.
    #[allow(clippy::too_many_arguments)]
    pub fn update_vm_token_metadata(
        &self,
        chain_key: &str,
        contract: &str,
        vm_type: &str,
        name: &str,
        symbol: &str,
        decimals: u8,
        supply: Option<String>,
    ) -> NativeResult<()> {
        if let Some(store) = &self.query_store {
            let contract = normalize_contract_address(contract)?;
            let id = if vm_type == "evm" {
                format!(
                    "erc20:{}",
                    evm_alias_from_contract(&contract).ok_or_else(|| {
                        NativeServiceError::invalid_params("invalid EVM contract")
                    })?
                )
            } else {
                format!("vm-token:{vm_type}:{contract}")
            };
            return store.with_writer(|tx| {
                let existing =
                    crate::postgres_assets::get_asset(tx, store.namespace(), chain_key, &id);
                let mut asset = match existing {
                    Ok(asset) => asset,
                    Err(error) if error.code == nuls_api_bridge::NativeErrorCode::NotFound => {
                        AssetRecord {
                            id,
                            kind: "erc20".into(),
                            standard: vm_token_standard(vm_type).into(),
                            vm_type: Some(vm_type.into()),
                            contract: Some(contract),
                            name: name.into(),
                            symbol: symbol.into(),
                            decimals: Some(decimals),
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
                    Err(error) => return Err(error),
                };
                asset.name = name.into();
                asset.symbol = symbol.into();
                asset.decimals = Some(decimals);
                // Supplied deployment declarations are presentation metadata,
                // not evidence of current or historically issued supply.
                crate::postgres_assets::upsert_asset_metadata(
                    tx,
                    store.namespace(),
                    chain_key,
                    &asset,
                )
            });
        }
        validate_chain_key(chain_key)?;
        if name.trim().is_empty() || symbol.trim().is_empty() || decimals > 38 {
            return Err(NativeServiceError::invalid_params(
                "VM token metadata is invalid",
            ));
        }
        if !matches!(vm_type, "svm" | "move" | "wasm" | "evm") {
            return Err(NativeServiceError::invalid_params("unsupported asset VM"));
        }
        let contract = normalize_contract_address(contract)?;
        let supply = supply.map(|value| normalize_decimal(&value)).transpose()?;
        let mut chains = self.write_chains()?;
        let chain = chains
            .get_mut(chain_key)
            .ok_or_else(|| NativeServiceError::not_found("VM token is not indexed"))?;
        let asset_id = if vm_type == "evm" {
            format!(
                "erc20:{}",
                evm_alias_from_contract(&contract).ok_or_else(|| {
                    NativeServiceError::invalid_params("EVM token contract address is invalid")
                })?
            )
        } else {
            format!("vm-token:{vm_type}:{contract}")
        };
        let asset = chain
            .assets
            .get_mut(&asset_id)
            .ok_or_else(|| NativeServiceError::not_found("VM token is not indexed"))?;
        asset.name = name.to_owned();
        asset.symbol = symbol.to_owned();
        asset.decimals = Some(decimals);
        if let Some(supply) = supply {
            asset.snapshot_supply = Some(supply.clone());
            asset.supply = Some(supply);
        }
        asset.metadata_attempted = true;
        rebuild_asset_summaries(chain);
        Ok(())
    }

    /// Decodes the NULS SVM token account format (`NSTK1`) exposed by the
    /// verified node source. Returning `false` for other account data keeps
    /// arbitrary SVM programs out of the token catalog.
    pub fn observe_svm_account_data(
        &self,
        chain_key: &str,
        contract: &str,
        data_hex: &str,
    ) -> NativeResult<bool> {
        // Production never materializes an unbounded snapshot holder map.
        // Catalog creation is separately source/creation/code-associated by
        // asset_runtime; this adapter refreshes metadata only, not the ledger.
        if let Some(store) = &self.query_store {
            if data_hex.len() > 2 * (51 + 64 * 40) + 2 {
                return Err(NativeServiceError::invalid_params(
                    "SVM catalog snapshot exceeds holder bound",
                ));
            }
            let bytes = decode_hex_bytes(data_hex)?;
            if !bytes.starts_with(b"NSTK1\0") {
                return Ok(false);
            }
            let state = crate::asset_effects::decode_nstk_state(&bytes, 64).map_err(|_| {
                NativeServiceError::invalid_params("SVM catalog snapshot is invalid")
            })?;
            let contract = normalize_contract_address(contract)?;
            store.with_writer(|tx| {
                crate::postgres_assets::observe_existing_svm_catalog_metadata(
                    tx,
                    store.namespace(),
                    chain_key,
                    &contract,
                    state.decimals,
                )
            })?;
            return Ok(true);
        }
        let bytes = decode_hex_bytes(data_hex)?;
        if bytes.is_empty() || !bytes.starts_with(b"NSTK1\0") {
            return Ok(false);
        }
        let mut offset = 6_usize;
        let decimals = *bytes
            .get(offset)
            .ok_or_else(|| NativeServiceError::invalid_params("SVM token state is truncated"))?;
        offset += 1;
        let authority_end = offset.saturating_add(32);
        if bytes.len() < authority_end {
            return Err(NativeServiceError::invalid_params(
                "SVM token authority is truncated",
            ));
        }
        offset = authority_end;
        let supply = read_le_u64(&bytes, &mut offset)?;
        let count = usize::try_from(read_le_u32(&bytes, &mut offset)?)
            .map_err(|_| NativeServiceError::invalid_params("SVM token holder count is invalid"))?;
        let mut holders = BTreeMap::new();
        for _ in 0..count {
            let owner_end = offset.saturating_add(32);
            if bytes.len() < owner_end {
                return Err(NativeServiceError::invalid_params(
                    "SVM token holder is truncated",
                ));
            }
            let owner = format!("svm:0x{}", hex_bytes(&bytes[offset..owner_end]));
            offset = owner_end;
            let balance = read_le_u64(&bytes, &mut offset)?;
            if balance == 0 {
                return Err(NativeServiceError::invalid_params(
                    "SVM token holder balance must be positive",
                ));
            }
            if holders.insert(owner, balance.to_string()).is_some() {
                return Err(NativeServiceError::invalid_params(
                    "SVM token state has duplicate holders",
                ));
            }
        }
        if offset != bytes.len() {
            return Err(NativeServiceError::invalid_params(
                "SVM token state has trailing bytes",
            ));
        }
        let holder_total = holders.values().try_fold(0_u64, |total, value| {
            total.checked_add(value.parse::<u64>().ok()?)
        });
        if holder_total != Some(supply) {
            return Err(NativeServiceError::invalid_params(
                "SVM token holder balances do not match supply",
            ));
        }
        self.observe_vm_token_snapshot(
            chain_key,
            contract,
            "svm",
            decimals,
            &supply.to_string(),
            holders,
        )?;
        Ok(true)
    }

    pub fn get_asset(&self, chain_key: &str, id: &str) -> NativeResult<AssetRecord> {
        if let Some(store) = &self.query_store {
            return store.with_read(|tx| {
                crate::postgres_assets::get_asset(tx, store.namespace(), chain_key, id)
            });
        }
        validate_chain_key(chain_key)?;
        self.read_chains()?
            .get(chain_key)
            .and_then(|chain| chain.assets.get(id))
            .cloned()
            .ok_or_else(|| NativeServiceError::not_found("asset is not indexed"))
    }

    pub fn list_assets(
        &self,
        chain_key: &str,
        request: &PageRequest,
    ) -> NativeResult<ServicePage<AssetRecord>> {
        if let Some(store) = &self.query_store {
            return store.with_read(|tx| {
                crate::postgres_assets::list_assets(tx, store.namespace(), chain_key, request)
            });
        }
        self.list_assets_filtered(chain_key, request, |asset| asset.kind == "native")
    }

    pub fn list_erc20s(
        &self,
        chain_key: &str,
        request: &PageRequest,
    ) -> NativeResult<ServicePage<AssetRecord>> {
        if let Some(store) = &self.query_store {
            return store.with_read(|tx| {
                crate::postgres_assets::list_erc20s(tx, store.namespace(), chain_key, request)
            });
        }
        self.list_assets_filtered(chain_key, request, |asset| asset.kind == "erc20")
    }

    pub fn list_nfts(
        &self,
        chain_key: &str,
        request: &PageRequest,
    ) -> NativeResult<ServicePage<NftRecord>> {
        if let Some(store) = &self.query_store {
            return store.with_read(|tx| {
                crate::postgres_assets::list_nfts(tx, store.namespace(), chain_key, request)
            });
        }
        validate_chain_key(chain_key)?;
        request.validate()?;
        let limit = usize::try_from(request.limit)
            .map_err(|_| NativeServiceError::invalid_params("page limit is too large"))?;
        let cursor = request.cursor.as_deref();
        let chains = self.read_chains()?;
        let Some(chain) = chains.get(chain_key) else {
            return Ok(ServicePage {
                items: Vec::new(),
                next_cursor: None,
            });
        };
        let records = nft_records(chain);
        let mut items = records
            .values()
            .filter(|record| cursor.is_none_or(|value| record.id.as_str() > value))
            .take(limit.saturating_add(1))
            .cloned()
            .collect::<Vec<_>>();
        let has_next = items.len() > limit;
        if has_next {
            items.truncate(limit);
        }
        let next_cursor = has_next.then(|| items.last().expect("NFT page is non-empty").id.clone());
        Ok(ServicePage { items, next_cursor })
    }

    pub fn erc20_metadata_candidates(&self, chain_key: &str) -> NativeResult<Vec<String>> {
        if let Some(store) = &self.query_store {
            return store.with_read(|tx| {
                crate::postgres_assets::erc20_metadata_candidates(tx, store.namespace(), chain_key)
            });
        }
        validate_chain_key(chain_key)?;
        Ok(self
            .read_chains()?
            .get(chain_key)
            .map(|chain| {
                chain
                    .assets
                    .values()
                    .filter(|asset| asset.kind == "erc20" && !asset.metadata_attempted)
                    .filter_map(|asset| asset.contract.as_deref().and_then(evm_alias_from_contract))
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect()
            })
            .unwrap_or_default())
    }

    pub fn mark_erc20_metadata_attempted(
        &self,
        chain_key: &str,
        contract: &str,
    ) -> NativeResult<()> {
        if let Some(store) = &self.query_store {
            return store.with_writer(|tx| {
                crate::postgres_assets::mark_erc20_metadata_attempted(
                    tx,
                    store.namespace(),
                    chain_key,
                    contract,
                )
            });
        }
        validate_chain_key(chain_key)?;
        let contract = evm_alias_from_contract(contract).ok_or_else(|| {
            NativeServiceError::invalid_params("ERC-20 contract address is invalid")
        })?;
        let mut chains = self.write_chains()?;
        let asset = chains
            .get_mut(chain_key)
            .and_then(|chain| chain.assets.get_mut(&format!("erc20:{contract}")))
            .ok_or_else(|| NativeServiceError::not_found("ERC-20 asset is not indexed"))?;
        asset.metadata_attempted = true;
        Ok(())
    }

    pub fn update_erc20_metadata(
        &self,
        chain_key: &str,
        contract: &str,
        name: Option<String>,
        symbol: Option<String>,
        decimals: Option<u8>,
        supply: Option<String>,
    ) -> NativeResult<()> {
        if let Some(store) = &self.query_store {
            return store.with_writer(|tx| {
                crate::postgres_assets::update_erc20_metadata(
                    tx,
                    store.namespace(),
                    chain_key,
                    contract,
                    name,
                    symbol,
                    decimals,
                    supply,
                )
            });
        }
        validate_chain_key(chain_key)?;
        let contract = evm_alias_from_contract(contract).ok_or_else(|| {
            NativeServiceError::invalid_params("ERC-20 contract address is invalid")
        })?;
        let mut chains = self.write_chains()?;
        let asset = chains
            .get_mut(chain_key)
            .and_then(|chain| chain.assets.get_mut(&format!("erc20:{contract}")))
            .ok_or_else(|| NativeServiceError::not_found("ERC-20 asset is not indexed"))?;
        if let Some(name) = name.filter(|value| !value.trim().is_empty()) {
            asset.name = name;
        }
        if let Some(symbol) = symbol.filter(|value| !value.trim().is_empty()) {
            asset.symbol = symbol;
        }
        asset.decimals = decimals.or(asset.decimals);
        if supply.is_some() {
            asset.metadata_supply = supply;
            asset.supply = asset.metadata_supply.clone();
        }
        asset.metadata_attempted = true;
        Ok(())
    }

    pub fn get_nft(&self, chain_key: &str, id: &str) -> NativeResult<NftRecord> {
        if let Some(store) = &self.query_store {
            return store.with_read(|tx| {
                crate::postgres_assets::get_nft(tx, store.namespace(), chain_key, id)
            });
        }
        validate_chain_key(chain_key)?;
        let chains = self.read_chains()?;
        let chain = chains
            .get(chain_key)
            .ok_or_else(|| NativeServiceError::not_found("NFT is not indexed"))?;
        nft_records(chain)
            .remove(id)
            .ok_or_else(|| NativeServiceError::not_found("NFT is not indexed"))
    }

    pub fn list_asset_transfers(
        &self,
        chain_key: &str,
        asset_id: &str,
        request: &PageRequest,
    ) -> NativeResult<ServicePage<IndexedAssetTransfer>> {
        if let Some(store) = &self.query_store {
            return store.with_read(|tx| {
                crate::postgres_assets::list_asset_transfers(
                    tx,
                    store.namespace(),
                    chain_key,
                    asset_id,
                    request,
                )
            });
        }
        self.list_asset_transfers_filtered(chain_key, request, |transfer| {
            transfer.asset_id == asset_id
        })
    }

    pub fn list_nft_transfers(
        &self,
        chain_key: &str,
        nft_id: &str,
        request: &PageRequest,
    ) -> NativeResult<ServicePage<IndexedAssetTransfer>> {
        if let Some(store) = &self.query_store {
            return store.with_read(|tx| {
                crate::postgres_assets::list_nft_transfers(
                    tx,
                    store.namespace(),
                    chain_key,
                    nft_id,
                    request,
                )
            });
        }
        self.list_asset_transfers(chain_key, nft_id, request)
    }

    pub fn list_account_asset_transfers(
        &self,
        chain_key: &str,
        address: &str,
        request: &PageRequest,
    ) -> NativeResult<ServicePage<IndexedAssetTransfer>> {
        if let Some(store) = &self.query_store {
            return store.with_read(|tx| {
                crate::postgres_assets::list_account_asset_transfers(
                    tx,
                    store.namespace(),
                    chain_key,
                    address,
                    request,
                )
            });
        }
        self.list_asset_transfers_filtered(chain_key, request, |transfer| {
            transfer.from == address || transfer.to == address
        })
    }

    pub fn list_asset_holders(
        &self,
        chain_key: &str,
        asset_id: &str,
        request: &PageRequest,
    ) -> NativeResult<ServicePage<AssetHolderRecord>> {
        if let Some(store) = &self.query_store {
            return store.with_read(|tx| {
                crate::postgres_assets::list_asset_holders(
                    tx,
                    store.namespace(),
                    chain_key,
                    asset_id,
                    request,
                )
            });
        }
        validate_chain_key(chain_key)?;
        request.validate()?;
        let limit = usize::try_from(request.limit)
            .map_err(|_| NativeServiceError::invalid_params("page limit is too large"))?;
        let chains = self.read_chains()?;
        let Some(asset) = chains
            .get(chain_key)
            .and_then(|chain| chain.assets.get(asset_id))
        else {
            return Err(NativeServiceError::not_found("asset is not indexed"));
        };
        let cursor = request.cursor.as_deref();
        let mut items = asset
            .holder_balances
            .iter()
            .filter(|(_, amount)| amount.as_str() != "0")
            .filter(|(address, _)| cursor.is_none_or(|value| address.as_str() > value))
            .map(|(address, amount)| AssetHolderRecord {
                asset_id: asset.id.clone(),
                standard: asset.standard.clone(),
                decimals: asset.decimals,
                address: address.clone(),
                amount: amount.clone(),
            })
            .take(limit.saturating_add(1))
            .collect::<Vec<_>>();
        let has_next = items.len() > limit;
        if has_next {
            items.truncate(limit);
        }
        let next_cursor = has_next.then(|| {
            items
                .last()
                .expect("a non-empty holder page has a cursor boundary")
                .address
                .clone()
        });
        Ok(ServicePage { items, next_cursor })
    }

    pub fn list_account_asset_holdings(
        &self,
        chain_key: &str,
        address: &str,
        request: &PageRequest,
    ) -> NativeResult<ServicePage<AccountAssetHolding>> {
        if let Some(store) = &self.query_store {
            return store.with_read(|tx| {
                crate::postgres_assets::list_account_asset_holdings(
                    tx,
                    store.namespace(),
                    chain_key,
                    address,
                    request,
                )
            });
        }
        validate_chain_key(chain_key)?;
        request.validate()?;
        let limit = usize::try_from(request.limit)
            .map_err(|_| NativeServiceError::invalid_params("page limit is too large"))?;
        let cursor = request.cursor.as_deref();
        let chains = self.read_chains()?;
        let Some(chain) = chains.get(chain_key) else {
            return Ok(ServicePage {
                items: Vec::new(),
                next_cursor: None,
            });
        };
        let mut items = chain
            .assets
            .values()
            .filter(|asset| asset.kind != "nft")
            .filter_map(|asset| {
                let amount = asset.holder_balances.get(address)?;
                (amount != "0").then(|| AccountAssetHolding {
                    asset_id: asset.id.clone(),
                    standard: asset.standard.clone(),
                    contract: asset.contract.clone(),
                    name: asset.name.clone(),
                    symbol: asset.symbol.clone(),
                    decimals: asset.decimals,
                    amount: amount.clone(),
                })
            })
            .filter(|holding| cursor.is_none_or(|value| holding.asset_id.as_str() > value))
            .take(limit.saturating_add(1))
            .collect::<Vec<_>>();
        let has_next = items.len() > limit;
        if has_next {
            items.truncate(limit);
        }
        let next_cursor = has_next.then(|| {
            items
                .last()
                .expect("a non-empty holding page has a cursor boundary")
                .asset_id
                .clone()
        });
        Ok(ServicePage { items, next_cursor })
    }

    pub fn list_contract_transactions(
        &self,
        chain_key: &str,
        address: &str,
        request: &PageRequest,
    ) -> NativeResult<ServicePage<IndexedTransaction>> {
        if let Some(store) = &self.query_store {
            return store.list_contract_transactions(chain_key, address, request);
        }
        validate_chain_key(chain_key)?;
        request.validate()?;
        let address = normalize_contract_address(address)?;
        let cursor = request.cursor.as_deref().map(parse_cursor).transpose()?;
        let limit = usize::try_from(request.limit)
            .map_err(|_| NativeServiceError::invalid_params("page limit is too large"))?;
        let chains = self.read_chains()?;
        let Some(chain) = chains.get(chain_key) else {
            return Ok(ServicePage {
                items: Vec::new(),
                next_cursor: None,
            });
        };
        let hashes = chain
            .contracts
            .get(&address)
            .map(|state| &state.record.transaction_hashes);
        let Some(hashes) = hashes else {
            return Err(NativeServiceError::not_found("contract is not indexed"));
        };
        Ok(ordered_transaction_page(
            chain,
            cursor.as_ref(),
            limit,
            |transaction| hashes.contains(&transaction.transaction.hash),
        ))
    }

    fn list_asset_transfers_filtered<F>(
        &self,
        chain_key: &str,
        request: &PageRequest,
        predicate: F,
    ) -> NativeResult<ServicePage<IndexedAssetTransfer>>
    where
        F: Fn(&IndexedAssetTransfer) -> bool,
    {
        validate_chain_key(chain_key)?;
        request.validate()?;
        let cursor = request
            .cursor
            .as_deref()
            .map(parse_transfer_cursor)
            .transpose()?;
        let limit = usize::try_from(request.limit)
            .map_err(|_| NativeServiceError::invalid_params("page limit is too large"))?;
        let chains = self.read_chains()?;
        let Some(chain) = chains.get(chain_key) else {
            return Ok(ServicePage {
                items: Vec::new(),
                next_cursor: None,
            });
        };
        let mut transfers = chain
            .asset_transfers
            .values()
            .filter(|transfer| transfer.canonical && predicate(transfer))
            .cloned()
            .collect::<Vec<_>>();
        transfers.sort_by(|left, right| {
            right
                .block_height
                .cmp(&left.block_height)
                .then_with(|| right.log_index.cmp(&left.log_index))
                .then_with(|| right.transaction_hash.cmp(&left.transaction_hash))
        });
        let mut items = Vec::with_capacity(limit.saturating_add(1));
        for transfer in transfers {
            let after_cursor = cursor.as_ref().is_some_and(|cursor| {
                transfer.block_height > cursor.height
                    || (transfer.block_height == cursor.height
                        && (transfer.log_index > cursor.log_index
                            || (transfer.log_index == cursor.log_index
                                && transfer.transaction_hash >= cursor.hash)))
            });
            if after_cursor {
                continue;
            }
            items.push(transfer);
            if items.len() > limit {
                break;
            }
        }
        let has_next = items.len() > limit;
        if has_next {
            items.truncate(limit);
        }
        let next_cursor = has_next.then(|| {
            let transfer = items
                .last()
                .expect("a non-empty transfer page has a cursor boundary");
            encode_transfer_cursor(TransferCursor {
                height: transfer.block_height,
                log_index: transfer.log_index,
                hash: transfer.transaction_hash.clone(),
            })
        });
        Ok(ServicePage { items, next_cursor })
    }

    fn list_assets_filtered<F>(
        &self,
        chain_key: &str,
        request: &PageRequest,
        predicate: F,
    ) -> NativeResult<ServicePage<AssetRecord>>
    where
        F: Fn(&AssetRecord) -> bool,
    {
        validate_chain_key(chain_key)?;
        request.validate()?;
        let limit = usize::try_from(request.limit)
            .map_err(|_| NativeServiceError::invalid_params("page limit is too large"))?;
        let cursor = request.cursor.as_deref();
        let chains = self.read_chains()?;
        let Some(chain) = chains.get(chain_key) else {
            return Ok(ServicePage {
                items: Vec::new(),
                next_cursor: None,
            });
        };
        let mut items = chain
            .assets
            .values()
            .filter(|asset| {
                predicate(asset) && cursor.is_none_or(|value| asset.id.as_str() > value)
            })
            .take(limit.saturating_add(1))
            .take(limit.saturating_add(1))
            .cloned()
            .collect::<Vec<_>>();
        let has_next = items.len() > limit;
        if has_next {
            items.truncate(limit);
        }
        let next_cursor =
            has_next.then(|| items.last().expect("asset page is non-empty").id.clone());
        Ok(ServicePage { items, next_cursor })
    }

    pub fn upsert_contract_transaction(
        &self,
        chain_key: &str,
        transaction: &IndexedTransaction,
    ) -> NativeResult<()> {
        if self.query_store.is_some() {
            return Ok(());
        }
        validate_chain_key(chain_key)?;
        let Some(raw_address) = transaction.transaction.contract_address.as_deref() else {
            return Ok(());
        };
        let address = normalize_contract_address(raw_address)?;
        let hash = normalize_hex(&transaction.transaction.hash)?;
        let height = transaction.transaction.block_height;
        let mut chains = self.write_chains()?;
        let state = chains
            .entry(chain_key.to_owned())
            .or_default()
            .contracts
            .entry(address.clone())
            .or_insert_with(|| ContractState {
                code: ContractCodeView {
                    address: address.clone(),
                    code_hex: "0x".to_owned(),
                    vm_type: None,
                },
                storage: BTreeMap::new(),
                record: ContractRecord {
                    address: address.clone(),
                    ..ContractRecord::default()
                },
            });
        let record = &mut state.record;
        record.address = address;
        if transaction.transaction.vm_type.is_some() {
            record.vm_type = transaction.transaction.vm_type.clone();
        }
        record.transaction_hashes.insert(hash.clone());

        // NULS transaction type 3 is CreateContract. A call can be the first
        // observed record when indexing starts after deployment, so it still
        // remains visible as activity without inventing a creator.
        if transaction.transaction.transaction_type == nuls_core::protocol::tx_type::CREATE_CONTRACT
            && record
                .created_height
                .is_none_or(|created_height| height.is_some_and(|value| value < created_height))
        {
            record.created_transaction_hash = Some(hash.clone());
            record.created_height = height;
            record.created_timestamp = Some(transaction.transaction.timestamp);
            record.creator = transaction
                .transaction
                .inputs
                .first()
                .map(|input| input.address.clone());
        }
        if record
            .last_activity_height
            .is_none_or(|last_height| height.is_some_and(|value| value >= last_height))
        {
            record.last_activity_height = height;
            record.last_activity_transaction_hash = Some(hash);
        }
        Ok(())
    }

    pub fn upsert_account(&self, chain_key: &str, account: AccountView) -> NativeResult<()> {
        if let Some(store) = &self.query_store {
            return store.upsert_account(chain_key, account);
        }
        validate_chain_key(chain_key)?;
        if account.address.trim().is_empty() {
            return Err(NativeServiceError::invalid_params(
                "account address is required",
            ));
        }
        let mut chains = self.write_chains()?;
        chains
            .entry(chain_key.to_owned())
            .or_default()
            .accounts
            .insert(account.address.clone(), account);
        Ok(())
    }

    pub fn upsert_contract_code(
        &self,
        chain_key: &str,
        code: ContractCodeView,
    ) -> NativeResult<()> {
        if let Some(store) = &self.query_store {
            return store.upsert_contract_code(chain_key, code);
        }
        validate_chain_key(chain_key)?;
        let address = normalize_contract_address(&code.address)?;
        let mut chains = self.write_chains()?;
        let state = chains
            .entry(chain_key.to_owned())
            .or_default()
            .contracts
            .entry(address.clone())
            .or_insert_with(|| ContractState {
                code: ContractCodeView {
                    address: address.clone(),
                    code_hex: "0x".to_owned(),
                    vm_type: None,
                },
                storage: BTreeMap::new(),
                record: ContractRecord {
                    address: address.clone(),
                    ..ContractRecord::default()
                },
            });
        state.code = ContractCodeView {
            address,
            code_hex: normalize_hex_or_empty(&code.code_hex)?,
            vm_type: code.vm_type.clone(),
        };
        if code.vm_type.is_some() {
            state.record.vm_type = code.vm_type;
        }
        Ok(())
    }

    pub fn upsert_contract_storage(
        &self,
        chain_key: &str,
        storage: ContractStorageView,
    ) -> NativeResult<()> {
        if let Some(store) = &self.query_store {
            return store.upsert_contract_storage(chain_key, storage);
        }
        validate_chain_key(chain_key)?;
        let address = normalize_contract_address(&storage.address)?;
        let slot = normalize_storage_slot(&storage.slot_hex)?;
        let value = normalize_hex_or_empty(&storage.value_hex)?;
        let mut chains = self.write_chains()?;
        let state = chains
            .entry(chain_key.to_owned())
            .or_default()
            .contracts
            .entry(address.clone())
            .or_insert_with(|| ContractState {
                code: ContractCodeView {
                    address: address.clone(),
                    code_hex: "0x".to_owned(),
                    vm_type: None,
                },
                storage: BTreeMap::new(),
                record: ContractRecord {
                    address,
                    ..ContractRecord::default()
                },
            });
        state.storage.insert(slot, value);
        Ok(())
    }

    pub fn get_block(&self, chain_key: &str, hash: &str) -> NativeResult<IndexedBlock> {
        if let Some(store) = &self.query_store {
            return store.get_block(chain_key, hash);
        }
        validate_chain_key(chain_key)?;
        let hash = normalize_hex(hash)?;
        self.read_chains()?
            .get(chain_key)
            .and_then(|chain| chain.blocks.get(&hash))
            .filter(|block| block.canonical)
            .cloned()
            .ok_or_else(|| NativeServiceError::not_found("canonical block is not indexed"))
    }

    pub fn get_block_at_height(&self, chain_key: &str, height: u64) -> NativeResult<IndexedBlock> {
        if let Some(store) = &self.query_store {
            return store.get_block_at_height(chain_key, height);
        }
        validate_chain_key(chain_key)?;
        self.read_chains()?
            .get(chain_key)
            .and_then(|chain| chain.canonical_heights.get(&height).zip(Some(chain)))
            .and_then(|(hash, chain)| chain.blocks.get(hash))
            .filter(|block| block.canonical)
            .cloned()
            .ok_or_else(|| NativeServiceError::not_found("canonical block is not indexed"))
    }

    pub fn get_transaction(&self, chain_key: &str, hash: &str) -> NativeResult<IndexedTransaction> {
        if let Some(store) = &self.query_store {
            return store.get_transaction(chain_key, hash);
        }
        validate_chain_key(chain_key)?;
        let hash = normalize_hex(hash)?;
        self.read_chains()?
            .get(chain_key)
            .and_then(|chain| chain.transactions.get(&hash))
            .filter(|transaction| transaction.canonical)
            .cloned()
            .ok_or_else(|| NativeServiceError::not_found("canonical transaction is not indexed"))
    }

    pub fn get_account(&self, chain_key: &str, address: &str) -> NativeResult<AccountView> {
        if let Some(store) = &self.query_store {
            return store.get_account(chain_key, address);
        }
        validate_chain_key(chain_key)?;
        self.read_chains()?
            .get(chain_key)
            .and_then(|chain| chain.accounts.get(address))
            .cloned()
            .ok_or_else(|| NativeServiceError::not_found("account is not indexed"))
    }

    pub fn get_contract_code(
        &self,
        chain_key: &str,
        address: &str,
    ) -> NativeResult<ContractCodeView> {
        if let Some(store) = &self.query_store {
            return store.get_contract_code(chain_key, address);
        }
        validate_chain_key(chain_key)?;
        let address = normalize_contract_address(address)?;
        self.read_chains()?
            .get(chain_key)
            .and_then(|chain| chain.contracts.get(&address))
            // A contract transaction creates a discovery record before the
            // bytecode cache is populated. Treat the placeholder as a cache
            // miss so the HTTP layer can fetch code from the verified source.
            .and_then(|state| (state.code.code_hex != "0x").then(|| state.code.clone()))
            .ok_or_else(|| NativeServiceError::not_found("contract code is not indexed"))
    }

    pub fn get_contract_storage(
        &self,
        chain_key: &str,
        address: &str,
        slot: &str,
    ) -> NativeResult<ContractStorageView> {
        if let Some(store) = &self.query_store {
            return store.get_contract_storage(chain_key, address, slot);
        }
        validate_chain_key(chain_key)?;
        let address = normalize_contract_address(address)?;
        let slot = normalize_storage_slot(slot)?;
        let value_hex = self
            .read_chains()?
            .get(chain_key)
            .and_then(|chain| chain.contracts.get(&address))
            .and_then(|state| state.storage.get(&slot))
            .cloned()
            .ok_or_else(|| NativeServiceError::not_found("contract storage is not indexed"))?;
        Ok(ContractStorageView {
            address,
            slot_hex: slot,
            value_hex,
        })
    }

    pub fn list_blocks(
        &self,
        chain_key: &str,
        request: &PageRequest,
    ) -> NativeResult<ServicePage<IndexedBlock>> {
        if let Some(store) = &self.query_store {
            return store.list_blocks(chain_key, request);
        }
        validate_chain_key(chain_key)?;
        request.validate()?;
        let cursor = request.cursor.as_deref().map(parse_cursor).transpose()?;
        let limit = usize::try_from(request.limit)
            .map_err(|_| NativeServiceError::invalid_params("page limit is too large"))?;
        let chains = self.read_chains()?;
        let Some(chain) = chains.get(chain_key) else {
            return Ok(ServicePage {
                items: Vec::new(),
                next_cursor: None,
            });
        };
        let mut seen = BTreeSet::new();
        let mut items = Vec::with_capacity(limit.saturating_add(1));
        let upper_height = cursor.as_ref().map_or(u64::MAX, |cursor| cursor.height);
        for (height, hash) in chain.canonical_heights.range(..=upper_height).rev() {
            let after_cursor = cursor.as_ref().is_some_and(|cursor| {
                *height > cursor.height || (*height == cursor.height && hash >= &cursor.hash)
            });
            if after_cursor || !seen.insert(hash.clone()) {
                continue;
            }
            if let Some(block) = chain.blocks.get(hash).filter(|block| block.canonical) {
                items.push(block.clone());
            }
            if items.len() > limit {
                break;
            }
        }
        let has_next = items.len() > limit;
        if has_next {
            items.truncate(limit);
        }
        let next = has_next.then(|| {
            let block = items
                .last()
                .expect("a non-empty page has a cursor boundary");
            BlockCursor {
                height: block.block.header.height,
                hash: block.block.header.hash.clone(),
            }
        });
        Ok(ServicePage {
            items,
            next_cursor: next.map(encode_cursor),
        })
    }

    pub fn list_transactions(
        &self,
        chain_key: &str,
        request: &PageRequest,
    ) -> NativeResult<ServicePage<IndexedTransaction>> {
        if let Some(store) = &self.query_store {
            return store.list_transactions(chain_key, request);
        }
        validate_chain_key(chain_key)?;
        request.validate()?;
        let cursor = request.cursor.as_deref().map(parse_cursor).transpose()?;
        let limit = usize::try_from(request.limit)
            .map_err(|_| NativeServiceError::invalid_params("page limit is too large"))?;
        let chains = self.read_chains()?;
        let Some(chain) = chains.get(chain_key) else {
            return Ok(ServicePage {
                items: Vec::new(),
                next_cursor: None,
            });
        };

        Ok(ordered_transaction_page(
            chain,
            cursor.as_ref(),
            limit,
            |_| true,
        ))
    }

    pub fn list_accounts(
        &self,
        chain_key: &str,
        request: &PageRequest,
    ) -> NativeResult<ServicePage<AccountView>> {
        if let Some(store) = &self.query_store {
            return store.list_accounts(chain_key, request);
        }
        validate_chain_key(chain_key)?;
        request.validate()?;
        let limit = usize::try_from(request.limit)
            .map_err(|_| NativeServiceError::invalid_params("page limit is too large"))?;
        let chains = self.read_chains()?;
        let Some(chain) = chains.get(chain_key) else {
            return Ok(ServicePage {
                items: Vec::new(),
                next_cursor: None,
            });
        };
        let cursor = request.cursor.as_deref();
        let mut items = chain
            .accounts
            .iter()
            .filter(|(address, _)| cursor.is_none_or(|cursor| address.as_str() > cursor))
            .map(|(_, account)| account.clone())
            .take(limit.saturating_add(1))
            .collect::<Vec<_>>();
        let has_next = items.len() > limit;
        if has_next {
            items.truncate(limit);
        }
        let next_cursor = has_next.then(|| {
            items
                .last()
                .expect("a non-empty account page has a cursor boundary")
                .address
                .clone()
        });
        Ok(ServicePage { items, next_cursor })
    }

    pub fn list_contracts(
        &self,
        chain_key: &str,
        request: &PageRequest,
    ) -> NativeResult<ServicePage<ContractRecord>> {
        self.list_contracts_filtered(chain_key, request, None)
    }

    pub fn list_contracts_filtered(
        &self,
        chain_key: &str,
        request: &PageRequest,
        vm_type: Option<&str>,
    ) -> NativeResult<ServicePage<ContractRecord>> {
        if let Some(store) = &self.query_store {
            return store.list_contracts_filtered(chain_key, request, vm_type);
        }
        validate_chain_key(chain_key)?;
        request.validate()?;
        let vm_type = vm_type.map(normalize_vm_type_filter).transpose()?;
        let limit = usize::try_from(request.limit)
            .map_err(|_| NativeServiceError::invalid_params("page limit is too large"))?;
        let chains = self.read_chains()?;
        let Some(chain) = chains.get(chain_key) else {
            return Ok(ServicePage {
                items: Vec::new(),
                next_cursor: None,
            });
        };
        let cursor = request.cursor.as_deref();
        let mut items = chain
            .contracts
            .iter()
            .filter(|(address, state)| {
                !state.record.transaction_hashes.is_empty()
                    && vm_type
                        .as_deref()
                        .is_none_or(|vm_type| state.record.vm_type.as_deref() == Some(vm_type))
                    && cursor.is_none_or(|cursor| address.as_str() > cursor)
            })
            .map(|(_, state)| state.record.clone())
            .take(limit.saturating_add(1))
            .collect::<Vec<_>>();
        let has_next = items.len() > limit;
        if has_next {
            items.truncate(limit);
        }
        let next_cursor = has_next.then(|| {
            items
                .last()
                .expect("a non-empty contract page has a cursor boundary")
                .address
                .clone()
        });
        Ok(ServicePage { items, next_cursor })
    }

    pub fn contract_addresses_by_vm(
        &self,
        chain_key: &str,
        vm_type: &str,
    ) -> NativeResult<Vec<String>> {
        if let Some(store) = &self.query_store {
            return store
                .list_contracts_filtered(
                    chain_key,
                    &PageRequest {
                        limit: 32,
                        cursor: None,
                    },
                    Some(vm_type),
                )
                .map(|p| p.items.into_iter().map(|x| x.address).collect());
        }
        validate_chain_key(chain_key)?;
        Ok(self
            .read_chains()?
            .get(chain_key)
            .map(|chain| {
                chain
                    .contracts
                    .values()
                    .filter(|state| state.record.vm_type.as_deref() == Some(vm_type))
                    .map(|state| state.record.address.clone())
                    .collect()
            })
            .unwrap_or_default())
    }

    pub fn list_account_transactions(
        &self,
        chain_key: &str,
        address: &str,
        request: &PageRequest,
    ) -> NativeResult<ServicePage<IndexedTransaction>> {
        if let Some(store) = &self.query_store {
            return store.list_account_transactions(chain_key, address, request);
        }
        validate_chain_key(chain_key)?;
        request.validate()?;
        let cursor = request.cursor.as_deref().map(parse_cursor).transpose()?;
        let limit = usize::try_from(request.limit)
            .map_err(|_| NativeServiceError::invalid_params("page limit is too large"))?;
        let chains = self.read_chains()?;
        let Some(chain) = chains.get(chain_key) else {
            return Ok(ServicePage {
                items: Vec::new(),
                next_cursor: None,
            });
        };

        Ok(ordered_transaction_page(
            chain,
            cursor.as_ref(),
            limit,
            |transaction| transaction_touches_address(transaction, address),
        ))
    }

    pub fn summary(&self, chain_key: &str) -> NativeResult<ChainIndexSummary> {
        if let Some(store) = &self.query_store {
            return store.summary(chain_key);
        }
        validate_chain_key(chain_key)?;
        let chains = self.read_chains()?;
        let Some(chain) = chains.get(chain_key) else {
            return Ok(ChainIndexSummary {
                observed_height: None,
                safe_height: None,
                finalized_height: None,
                canonical_block_count: 0,
                canonical_transaction_count: 0,
            });
        };
        let height_with_finality = |finality| {
            chain
                .canonical_heights
                .iter()
                .rev()
                .find_map(|(height, hash)| {
                    chain
                        .blocks
                        .get(hash)
                        .filter(|block| block.finality >= finality)
                        .map(|_| *height)
                })
        };
        Ok(ChainIndexSummary {
            observed_height: chain
                .canonical_heights
                .last_key_value()
                .map(|(height, _)| *height),
            safe_height: height_with_finality(IndexFinality::Safe),
            finalized_height: height_with_finality(IndexFinality::Finalized),
            canonical_block_count: u64::try_from(chain.canonical_heights.len())
                .map_err(|_| NativeServiceError::internal("canonical block count overflow"))?,
            canonical_transaction_count: chain.canonical_transaction_count,
        })
    }

    fn read_chains(
        &self,
    ) -> NativeResult<std::sync::RwLockReadGuard<'_, BTreeMap<String, ChainIndex>>> {
        self.chains
            .read()
            .map_err(|_| NativeServiceError::internal("canonical index lock poisoned"))
    }

    fn write_chains(
        &self,
    ) -> NativeResult<std::sync::RwLockWriteGuard<'_, BTreeMap<String, ChainIndex>>> {
        self.chains
            .write()
            .map_err(|_| NativeServiceError::internal("canonical index lock poisoned"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BlockCursor {
    height: u64,
    hash: String,
}

/// Seek by height, sort only a single block's hash references, and clone only
/// the requested page plus its lookahead. Filters inspect borrowed records.
fn ordered_transaction_page<F>(
    chain: &ChainIndex,
    cursor: Option<&BlockCursor>,
    limit: usize,
    mut predicate: F,
) -> ServicePage<IndexedTransaction>
where
    F: FnMut(&IndexedTransaction) -> bool,
{
    let mut items = Vec::with_capacity(limit.saturating_add(1));
    let upper_height = cursor.map_or(u64::MAX, |cursor| cursor.height);
    'blocks: for (height, block_hash) in chain.canonical_heights.range(..=upper_height).rev() {
        let Some(block) = chain.blocks.get(block_hash) else {
            continue;
        };
        let mut hashes = block.block.transaction_hashes.iter().collect::<Vec<_>>();
        hashes.sort_unstable_by(|left, right| right.cmp(left));
        hashes.dedup();
        for hash in hashes {
            if cursor.is_some_and(|cursor| *height == cursor.height && *hash >= cursor.hash) {
                continue;
            }
            let Some(transaction) = chain.transactions.get(hash) else {
                continue;
            };
            if !transaction.canonical
                || transaction.transaction.block_hash.as_ref() != Some(block_hash)
                || transaction.transaction.block_height != Some(*height)
                || !predicate(transaction)
            {
                continue;
            }
            items.push(transaction.clone());
            if items.len() > limit {
                break 'blocks;
            }
        }
    }
    let has_next = items.len() > limit;
    items.truncate(limit);
    let next_cursor = has_next.then(|| {
        let transaction = &items[items.len() - 1].transaction;
        encode_cursor(BlockCursor {
            height: transaction
                .block_height
                .expect("canonical transactions have a height"),
            hash: transaction.hash.clone(),
        })
    });
    ServicePage { items, next_cursor }
}

fn encode_cursor(cursor: BlockCursor) -> String {
    format!("{}:{}", cursor.height, cursor.hash)
}

fn parse_cursor(value: &str) -> NativeResult<BlockCursor> {
    let (height, hash) = value
        .split_once(':')
        .ok_or_else(|| NativeServiceError::invalid_params("block cursor is invalid"))?;
    let height = height
        .parse::<u64>()
        .map_err(|_| NativeServiceError::invalid_params("block cursor height is invalid"))?;
    Ok(BlockCursor {
        height,
        hash: normalize_hex(hash)?,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TransferCursor {
    height: u64,
    log_index: u64,
    hash: String,
}

fn encode_transfer_cursor(cursor: TransferCursor) -> String {
    format!("{}:{}:{}", cursor.height, cursor.log_index, cursor.hash)
}

fn parse_transfer_cursor(value: &str) -> NativeResult<TransferCursor> {
    let mut parts = value.splitn(3, ':');
    let height = parts
        .next()
        .ok_or_else(|| NativeServiceError::invalid_params("transfer cursor is invalid"))?
        .parse::<u64>()
        .map_err(|_| NativeServiceError::invalid_params("transfer cursor height is invalid"))?;
    let log_index = parts
        .next()
        .ok_or_else(|| NativeServiceError::invalid_params("transfer cursor is invalid"))?
        .parse::<u64>()
        .map_err(|_| NativeServiceError::invalid_params("transfer cursor log index is invalid"))?;
    let hash =
        normalize_hex(parts.next().ok_or_else(|| {
            NativeServiceError::invalid_params("transfer cursor hash is invalid")
        })?)?;
    Ok(TransferCursor {
        height,
        log_index,
        hash,
    })
}

fn transaction_touches_address(transaction: &IndexedTransaction, address: &str) -> bool {
    transaction
        .transaction
        .inputs
        .iter()
        .chain(transaction.transaction.outputs.iter())
        .any(|coin| coin.address == address)
        || transaction
            .transaction
            .coinbase
            .as_ref()
            .is_some_and(|coinbase| {
                coinbase
                    .outputs
                    .iter()
                    .any(|output| output.address == address)
            })
        || transaction.transaction.contract_address.as_deref() == Some(address)
}

fn mark_block_branch_non_canonical(chain: &mut ChainIndex, hash: &str) {
    let hashes = chain
        .blocks
        .get_mut(hash)
        .map(|block| {
            block.canonical = false;
            block.block.transaction_hashes.clone()
        })
        .unwrap_or_default();
    let mut affected_contracts = BTreeSet::new();
    for transaction_hash in hashes {
        if let Some(transaction) = chain.transactions.get_mut(&transaction_hash) {
            if transaction.canonical && transaction.transaction.block_hash.as_deref() == Some(hash)
            {
                transaction.canonical = false;
                chain.canonical_transaction_count -= 1;
                if let Some(address) = transaction
                    .transaction
                    .contract_address
                    .as_deref()
                    .and_then(|address| normalize_contract_address(address).ok())
                {
                    affected_contracts.insert(address);
                }
            }
        }
    }
    for transfer in chain.asset_transfers.values_mut() {
        if transfer.block_hash == hash {
            transfer.canonical = false;
        }
    }
    for address in affected_contracts {
        rebuild_contract_record(chain, &address);
    }
    rebuild_asset_summaries(chain);
}

fn rebuild_contract_record(chain: &mut ChainIndex, address: &str) {
    let transactions = chain
        .transactions
        .values()
        .filter(|transaction| {
            transaction.canonical
                && transaction.transaction.contract_address.as_deref() == Some(address)
        })
        .cloned()
        .collect::<Vec<_>>();
    let Some(state) = chain.contracts.get_mut(address) else {
        return;
    };
    let mut record = ContractRecord {
        address: address.to_owned(),
        ..ContractRecord::default()
    };
    for transaction in transactions {
        let hash = transaction.transaction.hash.clone();
        record.transaction_hashes.insert(hash.clone());
        if transaction.transaction.vm_type.is_some() {
            record.vm_type = transaction.transaction.vm_type.clone();
        }
        if transaction.transaction.transaction_type == nuls_core::protocol::tx_type::CREATE_CONTRACT
            && record.created_height.is_none_or(|created_height| {
                transaction
                    .transaction
                    .block_height
                    .is_some_and(|height| height < created_height)
            })
        {
            record.created_transaction_hash = Some(hash.clone());
            record.created_height = transaction.transaction.block_height;
            record.created_timestamp = Some(transaction.transaction.timestamp);
            record.creator = transaction
                .transaction
                .inputs
                .first()
                .map(|input| input.address.clone());
        }
        if record.last_activity_height.is_none_or(|last_height| {
            transaction
                .transaction
                .block_height
                .is_some_and(|height| height >= last_height)
        }) {
            record.last_activity_height = transaction.transaction.block_height;
            record.last_activity_transaction_hash = Some(hash);
        }
    }
    state.record = record;
}

const EVM_TRANSFER_TOPIC: &str = "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

pub(crate) fn parse_transfer_log(
    log: &ReceiptLogView,
    transaction_hash: &str,
    block_hash: &str,
    block_height: u64,
) -> Option<IndexedAssetTransfer> {
    let topics = log
        .topics
        .iter()
        .map(|topic| topic.trim_start_matches("0x").to_ascii_lowercase())
        .collect::<Vec<_>>();
    if topics.first().map(String::as_str) != Some(EVM_TRANSFER_TOPIC) {
        return None;
    }
    let contract = canonical_contract_log_address(&log.address)?;
    let asset_id = format!("erc20:{}", evm_alias_from_contract(&contract)?);
    let from = topic_address(topics.get(1)?)?;
    let to = topic_address(topics.get(2)?)?;
    let data = log.data_hex.trim_start_matches("0x");
    if topics.len() == 3 && data.len() == 64 && data.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        let amount = hex_uint_decimal(data)?;
        return Some(IndexedAssetTransfer {
            asset_id,
            standard: "ERC-20".to_owned(),
            contract: Some(contract),
            token_id: None,
            from,
            to,
            amount,
            transaction_hash: transaction_hash.to_owned(),
            block_hash: block_hash.to_owned(),
            block_height,
            log_index: log.log_index,
            canonical: true,
        });
    }
    if topics.len() >= 4 {
        let token_id = hex_uint_decimal(topics.get(3)?)?;
        return Some(IndexedAssetTransfer {
            asset_id: format!("nft:{contract}:{token_id}"),
            standard: "ERC-721".to_owned(),
            contract: Some(contract),
            token_id: Some(token_id),
            from,
            to,
            amount: "1".to_owned(),
            transaction_hash: transaction_hash.to_owned(),
            block_hash: block_hash.to_owned(),
            block_height,
            log_index: log.log_index,
            canonical: true,
        });
    }
    None
}

fn fixed_evm_hex(value: &str, bytes: usize) -> Option<String> {
    let raw = value.trim_start_matches("0x");
    (raw.len() == bytes * 2 && raw.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| format!("0x{}", raw.to_ascii_lowercase()))
}

fn canonical_contract_log_address(value: &str) -> Option<String> {
    if value.starts_with(nuls_core::Address::MAINNET_PREFIX)
        || value.starts_with(nuls_core::Address::TESTNET_PREFIX)
    {
        return crate::nuls_mars_rpc::normalized_contract_address(value).ok();
    }
    let raw = value.trim_start_matches("0x");
    if raw.len() == nuls_core::ADDRESS_LENGTH * 2 {
        return crate::nuls_mars_rpc::normalized_contract_address(value).ok();
    }
    fixed_evm_hex(value, 20)
}

/// EVM state is keyed by the final 20 bytes of the 64-byte NULS VM payload,
/// while public contract identity remains the complete 72-byte NULS address.
/// Keep both representations explicit so metadata probes never mistake a
/// canonical NULS contract address for an EVM ABI address.
fn evm_alias_from_contract(value: &str) -> Option<String> {
    if let Some(alias) = fixed_evm_hex(value, 20) {
        return Some(alias);
    }
    let canonical = crate::nuls_mars_rpc::normalized_contract_address(value).ok()?;
    let bytes = decode_hex_bytes(&canonical).ok()?;
    let address = Address::try_from_slice(&bytes).ok()?;
    let hash = address.public_key_hash();
    Some(format!(
        "0x{}",
        hex_bytes(&hash[hash.len().saturating_sub(20)..])
    ))
}

fn topic_address(value: &str) -> Option<String> {
    let raw = value.trim_start_matches("0x");
    (raw.len() == 64 && raw.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| format!("0x{}", &raw[24..]))
}

fn zero_address() -> String {
    "0x0000000000000000000000000000000000000000".to_owned()
}

pub(crate) fn hex_uint_decimal(value: &str) -> Option<String> {
    if value.strip_prefix("0x").unwrap_or(value).is_empty() {
        return None;
    }
    let mut digits = vec![0_u8];
    for byte in value.trim_start_matches("0x").bytes() {
        let nibble = match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b'A'..=b'F' => byte - b'A' + 10,
            _ => return None,
        };
        let mut carry = u16::from(nibble);
        for digit in digits.iter_mut().rev() {
            let value = u16::from(*digit) * 16 + carry;
            *digit = (value % 10) as u8;
            carry = value / 10;
        }
        while carry > 0 {
            digits.insert(0, (carry % 10) as u8);
            carry /= 10;
        }
    }
    Some(
        digits
            .into_iter()
            .map(|digit| char::from(b'0' + digit))
            .collect(),
    )
}

fn decimal_add(left: &str, right: &str) -> Option<String> {
    let mut output = Vec::new();
    let mut carry = 0_u8;
    let left = left.as_bytes();
    let right = right.as_bytes();
    let mut index = 0;
    while index < left.len() || index < right.len() || carry > 0 {
        let l = left
            .len()
            .checked_sub(index + 1)
            .and_then(|position| left.get(position).copied())
            .unwrap_or(b'0')
            .checked_sub(b'0')?;
        let r = right
            .len()
            .checked_sub(index + 1)
            .and_then(|position| right.get(position).copied())
            .unwrap_or(b'0')
            .checked_sub(b'0')?;
        let digit = l + r + carry;
        output.push(char::from(b'0' + digit % 10));
        carry = digit / 10;
        index += 1;
    }
    Some(output.into_iter().rev().collect())
}

fn decimal_sub(left: &str, right: &str) -> Option<String> {
    if left.len() < right.len() || (left.len() == right.len() && left < right) {
        return None;
    }
    let mut output = Vec::new();
    let mut borrow = 0_i16;
    let left = left.as_bytes();
    let right = right.as_bytes();
    for index in 0..left.len() {
        let l = i16::from(left[left.len() - index - 1].checked_sub(b'0')?);
        let r = right
            .len()
            .checked_sub(index + 1)
            .and_then(|position| right.get(position))
            .map(|value| i16::from(value.checked_sub(b'0').unwrap_or(0)))
            .unwrap_or(0);
        let mut digit = l - r - borrow;
        if digit < 0 {
            digit += 10;
            borrow = 1;
        } else {
            borrow = 0;
        }
        output.push(char::from(b'0' + u8::try_from(digit).ok()?));
    }
    while output.len() > 1 && output.last() == Some(&'0') {
        output.pop();
    }
    Some(output.into_iter().rev().collect())
}

fn apply_native_transfer(asset: &mut AssetRecord, transfer: &IndexedAssetTransfer) {
    asset.transfer_count = asset.transfer_count.saturating_add(1);
    for (address, debit) in [(&transfer.from, true), (&transfer.to, false)] {
        if *address == zero_address() {
            continue;
        }
        let current = asset
            .holder_balances
            .get(address)
            .map(String::as_str)
            .unwrap_or("0");
        let was_holder = current != "0";
        let value = if debit {
            decimal_sub(current, &transfer.amount)
        } else {
            decimal_add(current, &transfer.amount)
        };
        if let Some(value) = value {
            match (was_holder, value != "0") {
                (false, true) => asset.holder_count = asset.holder_count.saturating_add(1),
                (true, false) => asset.holder_count = asset.holder_count.saturating_sub(1),
                _ => {}
            }
            asset.holder_balances.insert(address.clone(), value);
        }
    }
}

fn rebuild_asset_summaries(chain: &mut ChainIndex) {
    #[cfg(test)]
    {
        chain.asset_summary_rebuilds += 1;
    }
    let positions = chain
        .canonical_heights
        .values()
        .filter_map(|hash| chain.blocks.get(hash).map(|block| (hash, block)))
        .flat_map(|(block_hash, block)| {
            block
                .block
                .transaction_hashes
                .iter()
                .enumerate()
                .map(move |(position, hash)| ((block_hash.as_str(), hash.as_str()), position))
        })
        .collect::<BTreeMap<_, _>>();
    let mut native_transfers = chain
        .asset_transfers
        .values()
        .filter(|transfer| transfer.canonical && transfer.standard == "NATIVE")
        .map(|transfer| {
            let position = positions
                .get(&(
                    transfer.block_hash.as_str(),
                    transfer.transaction_hash.as_str(),
                ))
                .copied()
                .unwrap_or(usize::MAX);
            (
                (
                    transfer.block_height,
                    position,
                    transfer.transaction_hash.as_str(),
                    transfer.log_index,
                ),
                transfer,
            )
        })
        .collect::<Vec<_>>();
    native_transfers.sort_unstable_by(|left, right| left.0.cmp(&right.0));
    let native_transfer_tip = native_transfers
        .last()
        .map(|(order, _)| (order.0, order.1, order.2.to_owned(), order.3));
    let active_ids = chain
        .asset_transfers
        .values()
        .filter(|transfer| transfer.canonical)
        .map(|transfer| transfer.asset_id.clone())
        .collect::<BTreeSet<_>>();
    chain.assets.retain(|id, asset| {
        asset.kind == "native" || active_ids.contains(id) || asset.snapshot_supply.is_some()
    });
    for asset in chain.assets.values_mut() {
        asset.holder_count = 0;
        asset.transfer_count = 0;
        asset.supply = None;
        asset.holder_balances = asset.snapshot_holder_balances.clone();
    }
    let mut supply_deltas = BTreeMap::<String, (String, bool)>::new();
    let mut vm_transfers = chain
        .asset_transfers
        .values()
        .filter(|transfer| transfer.canonical && transfer.standard != "NATIVE")
        .collect::<Vec<_>>();
    vm_transfers.sort_unstable_by_key(|transfer| {
        (
            transfer.block_height,
            positions
                .get(&(
                    transfer.block_hash.as_str(),
                    transfer.transaction_hash.as_str(),
                ))
                .copied()
                .unwrap_or(usize::MAX),
            transfer.transaction_hash.as_str(),
            transfer.log_index,
        )
    });
    for transfer in vm_transfers
        .into_iter()
        .chain(native_transfers.into_iter().map(|(_, transfer)| transfer))
    {
        let Some(asset) = chain.assets.get_mut(&transfer.asset_id) else {
            continue;
        };
        if transfer.standard == "NATIVE" {
            apply_native_transfer(asset, transfer);
            continue;
        }
        asset.transfer_count = asset.transfer_count.saturating_add(1);
        if transfer.from != zero_address() {
            let current = asset
                .holder_balances
                .get(&transfer.from)
                .map(String::as_str)
                .unwrap_or("0");
            if let Some(value) = decimal_sub(current, &transfer.amount) {
                asset.holder_balances.insert(transfer.from.clone(), value);
            }
        }
        if transfer.to != zero_address() {
            let current = asset
                .holder_balances
                .get(&transfer.to)
                .map(String::as_str)
                .unwrap_or("0");
            if let Some(value) = decimal_add(current, &transfer.amount) {
                asset.holder_balances.insert(transfer.to.clone(), value);
            }
        }
        if asset.kind == "erc20" {
            let delta = supply_deltas
                .entry(asset.id.clone())
                .or_insert_with(|| ("0".to_owned(), false));
            if transfer.from == zero_address() {
                delta.0 = decimal_add(&delta.0, &transfer.amount).unwrap_or(delta.0.clone());
                delta.1 = true;
            } else if transfer.to == zero_address() {
                delta.0 = decimal_sub(&delta.0, &transfer.amount).unwrap_or(delta.0.clone());
                delta.1 = true;
            }
        }
    }
    for asset in chain.assets.values_mut() {
        asset.supply = asset
            .metadata_supply
            .clone()
            .or_else(|| asset.snapshot_supply.clone());
        asset.holder_count = asset
            .holder_balances
            .values()
            .filter(|value| value.as_str() != "0")
            .count() as u64;
        if let Some((supply, known)) = supply_deltas.get(&asset.id) {
            if *known && asset.metadata_supply.is_none() {
                asset.supply = Some(supply.clone());
            }
        }
    }
    chain.native_transfer_tip = native_transfer_tip;
}

pub(crate) fn vm_token_standard(vm_type: &str) -> &'static str {
    match vm_type {
        "evm" => "ERC-20",
        "svm" => "NULS NSTK1 custom token (not SPL Token)",
        "move" => "Move Balance resource fixture (not Move FA)",
        "wasm" => "NRC20-WASM-v2 custom token (not CW20)",
        _ => "VM-Token",
    }
}

fn decode_hex_bytes(value: &str) -> NativeResult<Vec<u8>> {
    let raw = value.strip_prefix("0x").unwrap_or(value);
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    if !raw.len().is_multiple_of(2) || !raw.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(NativeServiceError::invalid_params("hex value is invalid"));
    }
    (0..raw.len())
        .step_by(2)
        .map(|index| {
            u8::from_str_radix(&raw[index..index + 2], 16)
                .map_err(|_| NativeServiceError::invalid_params("hex value is invalid"))
        })
        .collect()
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn read_le_u32(bytes: &[u8], offset: &mut usize) -> NativeResult<u32> {
    let end = offset.saturating_add(4);
    let slice = bytes
        .get(*offset..end)
        .ok_or_else(|| NativeServiceError::invalid_params("SVM token state is truncated"))?;
    *offset = end;
    Ok(u32::from_le_bytes(
        slice.try_into().expect("four-byte slice"),
    ))
}

fn read_le_u64(bytes: &[u8], offset: &mut usize) -> NativeResult<u64> {
    let end = offset.saturating_add(8);
    let slice = bytes
        .get(*offset..end)
        .ok_or_else(|| NativeServiceError::invalid_params("SVM token state is truncated"))?;
    *offset = end;
    Ok(u64::from_le_bytes(
        slice.try_into().expect("eight-byte slice"),
    ))
}

fn normalize_decimal(value: &str) -> NativeResult<String> {
    let value = value.trim();
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(NativeServiceError::invalid_params(
            "asset amount must be a decimal integer",
        ));
    }
    let normalized = value.trim_start_matches('0');
    Ok(if normalized.is_empty() {
        "0".to_owned()
    } else {
        normalized.to_owned()
    })
}

fn nft_records(chain: &ChainIndex) -> BTreeMap<String, NftRecord> {
    let mut records = BTreeMap::new();
    let mut transfers = chain
        .asset_transfers
        .values()
        .filter(|transfer| transfer.canonical && transfer.standard == "ERC-721")
        .collect::<Vec<_>>();
    transfers.sort_by(|left, right| {
        left.block_height
            .cmp(&right.block_height)
            .then(left.log_index.cmp(&right.log_index))
            .then(left.transaction_hash.cmp(&right.transaction_hash))
    });
    for transfer in transfers {
        let Some(contract) = transfer.contract.as_ref() else {
            continue;
        };
        let Some(token_id) = transfer.token_id.as_ref() else {
            continue;
        };
        let id = transfer.asset_id.clone();
        let record = records.entry(id.clone()).or_insert_with(|| NftRecord {
            id,
            contract: contract.clone(),
            token_id: token_id.clone(),
            collection: format!("NFT collection {contract}"),
            name: format!("Token #{token_id}"),
            standard: "ERC-721".to_owned(),
            owner: transfer.to.clone(),
            mint_hash: transfer.transaction_hash.clone(),
            accent: accent_for(contract, token_id),
            transfer_count: 0,
        });
        record.owner = transfer.to.clone();
        record.transfer_count = record.transfer_count.saturating_add(1);
        if transfer.from == zero_address() {
            record.mint_hash = transfer.transaction_hash.clone();
        }
    }
    records
}

fn accent_for(contract: &str, token_id: &str) -> String {
    let sum = contract
        .bytes()
        .chain(token_id.bytes())
        .fold(0_u8, u8::wrapping_add);
    ["teal", "gold", "coral", "violet"][usize::from(sum) % 4].to_owned()
}

fn validate_snapshot(chains: &BTreeMap<String, ChainIndex>) -> NativeResult<()> {
    for (chain_key, chain) in chains {
        validate_chain_key(chain_key)?;
        for (height, hash) in &chain.canonical_heights {
            let block = chain.blocks.get(hash).ok_or_else(|| {
                NativeServiceError::invalid_params("snapshot canonical block is missing")
            })?;
            if !block.canonical
                || block.chain_key != *chain_key
                || block.block.header.height != *height
                || normalize_hex(&block.block.header.hash)? != *hash
            {
                return Err(NativeServiceError::invalid_params(
                    "snapshot canonical block metadata is inconsistent",
                ));
            }
            if *height > 0 {
                if let Some(parent_hash) = chain.canonical_heights.get(&(height - 1)) {
                    if block.block.header.parent_hash != *parent_hash {
                        return Err(NativeServiceError::invalid_params(
                            "snapshot canonical parent link is inconsistent",
                        ));
                    }
                }
            }
        }
        for transaction in chain
            .transactions
            .values()
            .filter(|transaction| transaction.canonical)
        {
            if transaction.chain_key != *chain_key {
                return Err(NativeServiceError::invalid_params(
                    "snapshot canonical transaction chain is inconsistent",
                ));
            }
            let block_hash = transaction
                .transaction
                .block_hash
                .as_deref()
                .ok_or_else(|| {
                    NativeServiceError::invalid_params(
                        "snapshot canonical transaction block is missing",
                    )
                })?;
            let block = chain
                .blocks
                .get(block_hash)
                .filter(|block| block.canonical)
                .ok_or_else(|| {
                    NativeServiceError::invalid_params(
                        "snapshot canonical transaction block is inconsistent",
                    )
                })?;
            if transaction.transaction.block_height != Some(block.block.header.height) {
                return Err(NativeServiceError::invalid_params(
                    "snapshot canonical transaction height is inconsistent",
                ));
            }
            if let Some(receipt) = &transaction.receipt {
                if normalize_hex(&receipt.transaction_hash)? != transaction.transaction.hash
                    || normalize_hex(&receipt.block_hash)? != block_hash
                    || receipt.block_height != block.block.header.height
                {
                    return Err(NativeServiceError::invalid_params(
                        "snapshot receipt association is inconsistent",
                    ));
                }
            }
        }
    }
    Ok(())
}

fn validate_chain_key(chain_key: &str) -> NativeResult<()> {
    if is_valid_chain_key(chain_key) {
        Ok(())
    } else {
        Err(NativeServiceError::invalid_params("chain key is invalid"))
    }
}

fn normalize_hex(value: &str) -> NativeResult<String> {
    let raw = value.strip_prefix("0x").unwrap_or(value);
    if raw.is_empty()
        || !raw.len().is_multiple_of(2)
        || !raw.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(NativeServiceError::invalid_params("hex value is invalid"));
    }
    Ok(format!("0x{}", raw.to_ascii_lowercase()))
}

fn normalize_hex_or_empty(value: &str) -> NativeResult<String> {
    if value == "0x" || value.is_empty() {
        return Ok("0x".to_owned());
    }
    normalize_hex(value)
}

fn normalize_vm_type_filter(value: &str) -> NativeResult<String> {
    let normalized = value.trim().to_ascii_lowercase();
    let valid = matches!(normalized.as_str(), "evm" | "svm" | "move" | "wasm")
        || normalized
            .strip_prefix("custom:")
            .is_some_and(|id| !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_digit()));
    if !valid {
        return Err(NativeServiceError::invalid_params(
            "vmType must be evm, svm, move, wasm, or custom:<id>",
        ));
    }
    Ok(normalized)
}

fn normalize_contract_address(value: &str) -> NativeResult<String> {
    crate::nuls_mars_rpc::normalized_contract_address(value)
}

fn normalize_storage_slot(value: &str) -> NativeResult<String> {
    let normalized = normalize_hex(value)?;
    if normalized.len() != 66 {
        return Err(NativeServiceError::invalid_params(
            "contract storage slot must be 32 bytes",
        ));
    }
    Ok(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nuls_core::{Address, AddressType, ChainId, CryptoSuite};

    fn contract_address() -> String {
        Address::from_public_key(
            ChainId::new(2).unwrap(),
            AddressType::Contract,
            CryptoSuite::Ed25519,
            b"nuls-service-api/index-contract",
        )
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
    }

    fn transaction(hash: &str) -> TransactionView {
        TransactionView {
            hash: hash.to_owned(),
            transaction_type: 1,
            timestamp: 1,
            size_bytes: 1,
            block_hash: None,
            block_height: None,
            coinbase: None,
            inputs: Vec::new(),
            outputs: Vec::new(),
            contract_address: None,
            vm_type: None,
            contract_input: None,
        }
    }

    fn block(
        height: u64,
        hash: &str,
        parent_hash: &str,
        transactions: Vec<TransactionView>,
    ) -> BlockView {
        BlockView {
            header: nuls_api_bridge::BlockHeaderView {
                hash: hash.to_owned(),
                parent_hash: parent_hash.to_owned(),
                state_root: "00".repeat(32),
                merkle_root: "11".repeat(32),
                height,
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

    #[test]
    fn canonical_pages_are_chain_scoped_and_keyset_paginated() {
        let index = CanonicalIndex::default();
        index
            .insert_block(
                "mars-testnet",
                block(1, "aa", "00", vec![transaction("10")]),
                IndexFinality::Safe,
            )
            .unwrap();
        index
            .insert_block(
                "mars-testnet",
                block(2, "bb", "aa", vec![transaction("20")]),
                IndexFinality::Observed,
            )
            .unwrap();
        index
            .insert_block(
                "mars-devnet",
                block(1, "cc", "00", Vec::new()),
                IndexFinality::Observed,
            )
            .unwrap();

        let first = index
            .list_blocks(
                "mars-testnet",
                &PageRequest {
                    limit: 1,
                    cursor: None,
                },
            )
            .unwrap();
        assert_eq!(first.items[0].block.header.height, 2);
        let second = index
            .list_blocks(
                "mars-testnet",
                &PageRequest {
                    limit: 1,
                    cursor: first.next_cursor,
                },
            )
            .unwrap();
        assert_eq!(second.items[0].block.header.height, 1);
        assert!(index.get_block("mars-devnet", "bb").is_err());
    }

    #[test]
    fn summary_counts_only_canonical_records_and_reports_finality_heights() {
        let index = CanonicalIndex::default();
        index
            .insert_block(
                "mars-testnet",
                block(1, "aa", "00", vec![transaction("10")]),
                IndexFinality::Finalized,
            )
            .unwrap();
        index
            .insert_block(
                "mars-testnet",
                block(2, "bb", "aa", vec![transaction("20")]),
                IndexFinality::Safe,
            )
            .unwrap();
        index
            .insert_block(
                "mars-testnet",
                block(3, "cc", "bb", Vec::new()),
                IndexFinality::Observed,
            )
            .unwrap();

        let summary = index.summary("mars-testnet").unwrap();
        assert_eq!(summary.observed_height, Some(3));
        assert_eq!(summary.safe_height, Some(2));
        assert_eq!(summary.finalized_height, Some(1));
        assert_eq!(summary.canonical_block_count, 3);
        assert_eq!(summary.canonical_transaction_count, 2);
    }

    #[test]
    fn snapshot_round_trip_preserves_canonical_reads_and_rejects_invalid_state() {
        let index = CanonicalIndex::default();
        index
            .insert_block(
                "mars-testnet",
                block(1, "aa", "00", vec![transaction("10")]),
                IndexFinality::Finalized,
            )
            .unwrap();
        index
            .upsert_account(
                "mars-testnet",
                AccountView {
                    address: "NULS1account".to_owned(),
                    available: "1".to_owned(),
                    frozen: "0".to_owned(),
                    locked_coinbase: "0".to_owned(),
                    total: "1".to_owned(),
                    nonce: 0,
                },
            )
            .unwrap();
        let bytes = index.snapshot_json().unwrap();
        let restored = CanonicalIndex::from_snapshot_json(&bytes).unwrap();
        assert_eq!(
            restored
                .get_block_at_height("mars-testnet", 1)
                .unwrap()
                .finality,
            IndexFinality::Finalized
        );
        assert_eq!(
            restored
                .get_account("mars-testnet", "NULS1account")
                .unwrap()
                .total,
            "1"
        );
        assert!(CanonicalIndex::from_snapshot_json(b"not-json").is_err());
    }

    #[test]
    fn account_pages_are_chain_scoped_and_cursor_keyset_backed() {
        let index = CanonicalIndex::default();
        for address in ["NULS1alpha", "NULS1bravo", "NULS1charlie"] {
            index
                .upsert_account(
                    "mars-testnet",
                    AccountView {
                        address: address.to_owned(),
                        available: "1".to_owned(),
                        frozen: "0".to_owned(),
                        locked_coinbase: "0".to_owned(),
                        total: "1".to_owned(),
                        nonce: 0,
                    },
                )
                .unwrap();
        }
        index
            .upsert_account(
                "mars-devnet",
                AccountView {
                    address: "NULS1devnet".to_owned(),
                    available: "1".to_owned(),
                    frozen: "0".to_owned(),
                    locked_coinbase: "0".to_owned(),
                    total: "1".to_owned(),
                    nonce: 0,
                },
            )
            .unwrap();

        let first = index
            .list_accounts(
                "mars-testnet",
                &PageRequest {
                    limit: 2,
                    cursor: None,
                },
            )
            .unwrap();
        assert_eq!(first.items.len(), 2);
        assert_eq!(first.items[0].address, "NULS1alpha");
        let second = index
            .list_accounts(
                "mars-testnet",
                &PageRequest {
                    limit: 2,
                    cursor: first.next_cursor,
                },
            )
            .unwrap();
        assert_eq!(second.items[0].address, "NULS1charlie");
        let devnet = index
            .list_accounts(
                "mars-devnet",
                &PageRequest {
                    limit: 2,
                    cursor: None,
                },
            )
            .unwrap();
        assert_eq!(devnet.items.len(), 1);
        assert_eq!(devnet.items[0].address, "NULS1devnet");
    }

    #[test]
    fn account_transaction_pages_match_coin_inputs_outputs_and_coinbase() {
        let index = CanonicalIndex::default();
        let mut transfer = transaction("10");
        transfer.inputs = vec![nuls_api_bridge::TransactionCoinView {
            address: "NULS1sender".to_owned(),
            amount: "7".to_owned(),
        }];
        transfer.outputs = vec![nuls_api_bridge::TransactionCoinView {
            address: "NULS1receiver".to_owned(),
            amount: "7".to_owned(),
        }];
        index
            .insert_block(
                "mars-testnet",
                block(1, "aa", "00", vec![transfer]),
                IndexFinality::Observed,
            )
            .unwrap();

        let sender_page = index
            .list_account_transactions(
                "mars-testnet",
                "NULS1sender",
                &PageRequest {
                    limit: 10,
                    cursor: None,
                },
            )
            .unwrap();
        assert_eq!(sender_page.items.len(), 1);
        assert_eq!(sender_page.items[0].transaction.hash, "0x10");

        let mut reward = transaction("11");
        reward.coinbase = Some(nuls_api_bridge::CoinbaseRewardView {
            height: 2,
            unlock_height: 2,
            total_amount: "9".to_owned(),
            outputs: vec![nuls_api_bridge::CoinbaseOutputView {
                address: "NULS1reward".to_owned(),
                amount: "9".to_owned(),
            }],
        });
        index
            .insert_block(
                "mars-testnet",
                block(2, "bb", "aa", vec![reward]),
                IndexFinality::Observed,
            )
            .unwrap();
        let reward_page = index
            .list_account_transactions(
                "mars-testnet",
                "NULS1reward",
                &PageRequest {
                    limit: 10,
                    cursor: None,
                },
            )
            .unwrap();
        assert_eq!(reward_page.items.len(), 1);
        assert_eq!(reward_page.items[0].transaction.hash, "0x11");
    }

    #[test]
    fn contract_records_are_idempotent_and_reorg_safe() {
        let index = CanonicalIndex::default();
        let contract = contract_address();
        let mut create = transaction("10");
        create.transaction_type = nuls_core::protocol::tx_type::CREATE_CONTRACT;
        create.inputs = vec![nuls_api_bridge::TransactionCoinView {
            address: "NULS1creator".to_owned(),
            amount: "1".to_owned(),
        }];
        create.contract_address = Some(contract.clone());
        create.vm_type = Some("move".to_owned());
        index
            .insert_block(
                "mars-testnet",
                block(1, "aa", "00", vec![create]),
                IndexFinality::Observed,
            )
            .unwrap();
        let indexed = index.get_transaction("mars-testnet", "10").unwrap();
        index
            .upsert_contract_transaction("mars-testnet", &indexed)
            .unwrap();
        index
            .upsert_contract_transaction("mars-testnet", &indexed)
            .unwrap();

        let page = index
            .list_contracts(
                "mars-testnet",
                &PageRequest {
                    limit: 10,
                    cursor: None,
                },
            )
            .unwrap();
        assert_eq!(page.items.len(), 1);
        assert_eq!(
            page.items[0].address,
            crate::nuls_mars_rpc::normalized_contract_address(&contract).unwrap()
        );
        assert_eq!(page.items[0].transaction_hashes.len(), 1);
        assert_eq!(page.items[0].creator.as_deref(), Some("NULS1creator"));
        assert_eq!(page.items[0].created_height, Some(1));
        assert_eq!(page.items[0].vm_type.as_deref(), Some("move"));
        assert_eq!(
            index
                .list_contracts_filtered(
                    "mars-testnet",
                    &PageRequest {
                        limit: 10,
                        cursor: None,
                    },
                    Some("move"),
                )
                .unwrap()
                .items
                .len(),
            1
        );
        assert!(index
            .list_contracts_filtered(
                "mars-testnet",
                &PageRequest {
                    limit: 10,
                    cursor: None,
                },
                Some("wasm"),
            )
            .unwrap()
            .items
            .is_empty());
        assert!(index.get_contract_code("mars-testnet", &contract).is_err());

        index
            .insert_block(
                "mars-testnet",
                block(1, "bb", "00", Vec::new()),
                IndexFinality::Observed,
            )
            .unwrap();
        assert!(index
            .list_contracts(
                "mars-testnet",
                &PageRequest {
                    limit: 10,
                    cursor: None,
                },
            )
            .unwrap()
            .items
            .is_empty());
    }

    #[test]
    fn branch_replacement_hides_displaced_transactions_from_public_reads() {
        let index = CanonicalIndex::default();
        index
            .insert_block(
                "mars-testnet",
                block(7, "aa", "00", vec![transaction("10")]),
                IndexFinality::Observed,
            )
            .unwrap();
        index
            .insert_block(
                "mars-testnet",
                block(7, "bb", "00", vec![transaction("20")]),
                IndexFinality::Observed,
            )
            .unwrap();

        assert!(index.get_block("mars-testnet", "aa").is_err());
        assert!(index.get_transaction("mars-testnet", "10").is_err());
        assert_eq!(
            index
                .get_transaction("mars-testnet", "20")
                .unwrap()
                .transaction
                .block_hash
                .as_deref(),
            Some("0xbb")
        );
    }

    #[test]
    fn transactions_and_height_reads_follow_the_same_canonical_branch() {
        let index = CanonicalIndex::default();
        index
            .insert_block(
                "mars-testnet",
                block(4, "aa", "00", vec![transaction("10"), transaction("20")]),
                IndexFinality::Safe,
            )
            .unwrap();
        index
            .insert_block(
                "mars-testnet",
                block(5, "bb", "aa", vec![transaction("30")]),
                IndexFinality::Observed,
            )
            .unwrap();

        assert_eq!(
            index
                .get_block_at_height("mars-testnet", 5)
                .unwrap()
                .block
                .header
                .hash,
            "0xbb"
        );
        let first = index
            .list_transactions(
                "mars-testnet",
                &PageRequest {
                    limit: 1,
                    cursor: None,
                },
            )
            .unwrap();
        assert_eq!(first.items[0].transaction.hash, "0x30");
        let second = index
            .list_transactions(
                "mars-testnet",
                &PageRequest {
                    limit: 2,
                    cursor: first.next_cursor,
                },
            )
            .unwrap();
        assert_eq!(second.items.len(), 2);
        assert!(second
            .items
            .iter()
            .all(|transaction| transaction.transaction.block_height == Some(4)));
    }

    #[test]
    fn canonical_writes_reject_wrong_parents_and_finalized_replacements() {
        let index = CanonicalIndex::default();
        index
            .insert_block(
                "mars-testnet",
                block(1, "aa", "00", Vec::new()),
                IndexFinality::Safe,
            )
            .unwrap();
        let wrong_parent = index
            .insert_block(
                "mars-testnet",
                block(2, "bb", "00", Vec::new()),
                IndexFinality::Observed,
            )
            .unwrap_err();
        assert_eq!(
            wrong_parent.code,
            nuls_api_bridge::NativeErrorCode::Conflict
        );

        let finalized = CanonicalIndex::default();
        finalized
            .insert_block(
                "mars-testnet",
                block(8, "cc", "00", Vec::new()),
                IndexFinality::Finalized,
            )
            .unwrap();
        let replacement = finalized
            .insert_block(
                "mars-testnet",
                block(8, "dd", "00", Vec::new()),
                IndexFinality::Observed,
            )
            .unwrap_err();
        assert_eq!(replacement.code, nuls_api_bridge::NativeErrorCode::Conflict);
        assert_eq!(
            finalized
                .get_block_at_height("mars-testnet", 8)
                .unwrap()
                .block
                .header
                .hash,
            "0xcc"
        );
    }

    #[test]
    fn receipts_must_match_the_canonical_transaction_block() {
        let index = CanonicalIndex::default();
        index
            .insert_block(
                "mars-testnet",
                block(4, "aa", "00", vec![transaction("10")]),
                IndexFinality::Safe,
            )
            .unwrap();
        let error = index
            .insert_receipt(
                "mars-testnet",
                ReceiptView {
                    transaction_hash: "10".to_owned(),
                    block_hash: "bb".to_owned(),
                    block_height: 4,
                    transaction_index: 0,
                    success: true,
                    gas_used: 0,
                    effective_gas_price: "0".to_owned(),
                    contract_address: None,
                    log_count: 0,
                    logs: Vec::new(),
                },
            )
            .unwrap_err();
        assert_eq!(error.code, nuls_api_bridge::NativeErrorCode::Conflict);
        assert!(index
            .get_transaction("mars-testnet", "10")
            .unwrap()
            .receipt
            .is_none());
    }

    #[test]
    fn accounts_and_contract_state_are_chain_scoped() {
        let index = CanonicalIndex::default();
        let address = contract_address();
        let slot = "0x".to_owned() + &"0".repeat(64);
        index
            .upsert_account(
                "mars-testnet",
                AccountView {
                    address: "NULS1account".to_owned(),
                    available: "1".to_owned(),
                    frozen: "0".to_owned(),
                    locked_coinbase: "0".to_owned(),
                    total: "1".to_owned(),
                    nonce: 2,
                },
            )
            .unwrap();
        index
            .upsert_contract_code(
                "mars-testnet",
                ContractCodeView {
                    address: address.clone(),
                    code_hex: "6080".to_owned(),
                    vm_type: Some("evm".to_owned()),
                },
            )
            .unwrap();
        index
            .upsert_contract_storage(
                "mars-testnet",
                ContractStorageView {
                    address: address.clone(),
                    slot_hex: slot.clone(),
                    value_hex: "2a".to_owned(),
                },
            )
            .unwrap();

        assert_eq!(
            index
                .get_account("mars-testnet", "NULS1account")
                .unwrap()
                .nonce,
            2
        );
        assert_eq!(
            index
                .get_contract_code("mars-testnet", &address)
                .unwrap()
                .code_hex,
            "0x6080"
        );
        assert_eq!(
            index
                .get_contract_storage("mars-testnet", &address, &slot)
                .unwrap()
                .value_hex,
            "0x2a"
        );
        assert!(index.get_contract_code("mars-devnet", &address).is_err());
    }

    #[test]
    fn asset_index_decodes_erc20_and_erc721_transfer_logs() {
        let index = CanonicalIndex::default();
        index
            .upsert_native_asset("mars-testnet", 2, "NULS", 12)
            .unwrap();
        index
            .insert_block(
                "mars-testnet",
                block(4, "aa", "00", vec![transaction("10")]),
                IndexFinality::Safe,
            )
            .unwrap();
        let transfer_topic =
            "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef".to_owned();
        let zero_topic = "0".repeat(64);
        let user_topic = "0".repeat(24) + &"22".repeat(20);
        let token_id = "0".repeat(63) + "7";
        let receipt = ReceiptView {
            transaction_hash: "10".to_owned(),
            block_hash: "aa".to_owned(),
            block_height: 4,
            transaction_index: 0,
            success: true,
            gas_used: 21_000,
            effective_gas_price: "1".to_owned(),
            contract_address: None,
            log_count: 2,
            logs: vec![
                ReceiptLogView {
                    address: "11".repeat(20),
                    topics: vec![
                        transfer_topic.clone(),
                        zero_topic.clone(),
                        user_topic.clone(),
                    ],
                    data_hex: "0".repeat(63) + "5",
                    log_index: 0,
                },
                ReceiptLogView {
                    address: "33".repeat(20),
                    topics: vec![transfer_topic, zero_topic, user_topic, token_id],
                    data_hex: "0x".to_owned(),
                    log_index: 1,
                },
            ],
        };
        index
            .insert_receipt("mars-testnet", receipt.clone())
            .unwrap();
        index
            .observe_receipt_assets("mars-testnet", &receipt)
            .unwrap();

        let erc20s = index
            .list_erc20s("mars-testnet", &PageRequest::default())
            .unwrap();
        assert_eq!(erc20s.items.len(), 1);
        assert_eq!(erc20s.items[0].standard, "ERC-20");
        assert_eq!(erc20s.items[0].holder_count, 1);
        assert_eq!(erc20s.items[0].transfer_count, 1);
        let erc20_id = erc20s.items[0].id.clone();
        let erc20_transfers = index
            .list_asset_transfers("mars-testnet", &erc20_id, &PageRequest::default())
            .unwrap();
        assert_eq!(erc20_transfers.items.len(), 1);
        assert_eq!(erc20_transfers.items[0].amount, "5");
        let holders = index
            .list_asset_holders("mars-testnet", &erc20_id, &PageRequest::default())
            .unwrap();
        assert_eq!(holders.items.len(), 1);
        assert_eq!(holders.items[0].amount, "5");
        let holdings = index
            .list_account_asset_holdings(
                "mars-testnet",
                "0x2222222222222222222222222222222222222222",
                &PageRequest::default(),
            )
            .unwrap();
        assert_eq!(holdings.items.len(), 1);
        assert_eq!(holdings.items[0].asset_id, erc20_id);
        let nfts = index
            .list_nfts("mars-testnet", &PageRequest::default())
            .unwrap();
        assert_eq!(nfts.items.len(), 1);
        assert_eq!(nfts.items[0].token_id, "7");
        assert_eq!(
            nfts.items[0].owner,
            "0x2222222222222222222222222222222222222222"
        );
        let nft_transfers = index
            .list_nft_transfers("mars-testnet", &nfts.items[0].id, &PageRequest::default())
            .unwrap();
        assert_eq!(nft_transfers.items.len(), 1);
    }

    #[test]
    fn asset_index_keeps_full_nuls_contract_identity_for_evm_logs() {
        let index = CanonicalIndex::default();
        index
            .upsert_native_asset("mars-testnet", 2, "NULS", 12)
            .unwrap();
        let canonical =
            crate::nuls_mars_rpc::normalized_contract_address(&contract_address()).unwrap();
        let receipt = ReceiptView {
            transaction_hash: "12".to_owned(),
            block_hash: "ab".to_owned(),
            block_height: 4,
            transaction_index: 0,
            success: true,
            gas_used: 21_000,
            effective_gas_price: "1".to_owned(),
            contract_address: Some(canonical.clone()),
            log_count: 1,
            logs: vec![ReceiptLogView {
                address: canonical.clone(),
                topics: vec![
                    EVM_TRANSFER_TOPIC.to_owned(),
                    "0".repeat(64),
                    "0".repeat(24) + &"22".repeat(20),
                ],
                data_hex: "0".repeat(63) + "5",
                log_index: 0,
            }],
        };
        index
            .insert_block(
                "mars-testnet",
                block(4, "ab", "00", vec![transaction("12")]),
                IndexFinality::Safe,
            )
            .unwrap();
        index
            .observe_receipt_assets("mars-testnet", &receipt)
            .unwrap();
        let assets = index
            .list_erc20s("mars-testnet", &PageRequest::default())
            .unwrap();
        assert_eq!(assets.items.len(), 1);
        assert_eq!(
            assets.items[0].contract.as_deref(),
            Some(canonical.as_str())
        );
        assert_eq!(
            assets.items[0].id,
            format!("erc20:{}", evm_alias_from_contract(&canonical).unwrap())
        );
        assert_eq!(
            index.erc20_metadata_candidates("mars-testnet").unwrap(),
            vec![evm_alias_from_contract(&canonical).unwrap()]
        );
    }

    #[test]
    fn asset_index_decodes_svm_token_state_without_receipt_logs() {
        let index = CanonicalIndex::default();
        let contract = contract_address();
        let mut state = b"NSTK1\0".to_vec();
        state.push(6);
        state.extend_from_slice(&[0_u8; 32]);
        state.extend_from_slice(&7_u64.to_le_bytes());
        state.extend_from_slice(&1_u32.to_le_bytes());
        state.extend_from_slice(&[0x11_u8; 32]);
        state.extend_from_slice(&7_u64.to_le_bytes());
        let data_hex = state
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();

        assert!(index
            .observe_svm_account_data("mars-testnet", &contract, &data_hex)
            .unwrap());
        let assets = index
            .list_erc20s("mars-testnet", &PageRequest::default())
            .unwrap();
        assert_eq!(assets.items.len(), 1);
        assert_eq!(
            assets.items[0].standard,
            "NULS NSTK1 custom token (not SPL Token)"
        );
        assert_eq!(assets.items[0].supply.as_deref(), Some("7"));
        assert_eq!(assets.items[0].holder_count, 1);
        assert_eq!(assets.items[0].transfer_count, 0);
        let holders = index
            .list_asset_holders("mars-testnet", &assets.items[0].id, &PageRequest::default())
            .unwrap();
        assert_eq!(holders.items[0].amount, "7");
        assert!(!index
            .observe_svm_account_data("mars-testnet", &contract, "00")
            .unwrap());
    }

    #[test]
    fn vm_token_standards_use_the_native_vm_names() {
        assert_eq!(vm_token_standard("evm"), "ERC-20");
        assert_eq!(
            vm_token_standard("svm"),
            "NULS NSTK1 custom token (not SPL Token)"
        );
        assert_eq!(
            vm_token_standard("move"),
            "Move Balance resource fixture (not Move FA)"
        );
        assert_eq!(
            vm_token_standard("wasm"),
            "NRC20-WASM-v2 custom token (not CW20)"
        );
    }

    #[test]
    fn transaction_pages_seek_by_height_and_sort_only_block_hashes() {
        let index = CanonicalIndex::default();
        let contract = contract_address();
        let mut parent = "00".to_owned();
        for height in 1..=100 {
            let hash = format!("{height:04x}");
            let transactions = [1, 3, 2]
                .into_iter()
                .map(|ordinal| {
                    let mut tx = transaction(&format!("{:06x}", height * 10 + ordinal));
                    tx.outputs.push(nuls_api_bridge::TransactionCoinView {
                        address: if ordinal == 2 { "other" } else { "account" }.to_owned(),
                        amount: "1".to_owned(),
                    });
                    if ordinal == 3 {
                        tx.contract_address = Some(contract.clone());
                    }
                    tx
                })
                .collect();
            index
                .insert_block(
                    "mars-testnet",
                    block(height, &hash, &parent, transactions),
                    IndexFinality::Observed,
                )
                .unwrap();
            let indexed = index
                .get_transaction("mars-testnet", &format!("{:06x}", height * 10 + 3))
                .unwrap();
            index
                .upsert_contract_transaction("mars-testnet", &indexed)
                .unwrap();
            parent = hash;
        }
        // The helper's predicate is called only for eligible borrowed records.
        // A deep cursor seeks past 90 newer blocks before evaluating any filter.
        let chains = index.read_chains().unwrap();
        let chain = &chains["mars-testnet"];
        let mut visits = 0;
        let first = ordered_transaction_page(
            chain,
            Some(&BlockCursor {
                height: 10,
                hash: "0xffffff".to_owned(),
            }),
            2,
            |_| {
                visits += 1;
                true
            },
        );
        assert_eq!(visits, 3);
        assert_eq!(
            first
                .items
                .iter()
                .map(|tx| tx.transaction.hash.as_str())
                .collect::<Vec<_>>(),
            vec!["0x000067", "0x000066"]
        );
        let cursor = parse_cursor(first.next_cursor.as_deref().unwrap()).unwrap();
        let second = ordered_transaction_page(chain, Some(&cursor), 2, |_| true);
        assert_eq!(
            second
                .items
                .iter()
                .map(|tx| tx.transaction.hash.as_str())
                .collect::<Vec<_>>(),
            vec!["0x000065", "0x00005d"]
        );
        drop(chains);
        let contract_page = index
            .list_contract_transactions(
                "mars-testnet",
                &contract,
                &PageRequest {
                    limit: 2,
                    cursor: Some(encode_cursor(BlockCursor {
                        height: 10,
                        hash: "0xffffff".to_owned(),
                    })),
                },
            )
            .unwrap();
        assert_eq!(
            contract_page
                .items
                .iter()
                .map(|tx| tx.transaction.hash.as_str())
                .collect::<Vec<_>>(),
            vec!["0x000067", "0x00005d"]
        );
        for (cursor_hash, expected_height) in [("0xffffff", 10), ("0x000a", 9), ("0x0000", 9)] {
            let page = index
                .list_blocks(
                    "mars-testnet",
                    &PageRequest {
                        limit: 1,
                        cursor: Some(encode_cursor(BlockCursor {
                            height: 10,
                            hash: cursor_hash.to_owned(),
                        })),
                    },
                )
                .unwrap();
            assert_eq!(page.items[0].block.header.height, expected_height);
            assert!(page.next_cursor.is_some());
        }
        assert_eq!(
            index
                .get_block_at_height("mars-testnet", 100)
                .unwrap()
                .block
                .transaction_hashes,
            vec!["0x0003e9", "0x0003eb", "0x0003ea"]
        );
        let filtered = index
            .list_account_transactions(
                "mars-testnet",
                "account",
                &PageRequest {
                    limit: 2,
                    cursor: Some(encode_cursor(BlockCursor {
                        height: 10,
                        hash: "0xffffff".to_owned(),
                    })),
                },
            )
            .unwrap();
        assert_eq!(
            filtered
                .items
                .iter()
                .map(|tx| tx.transaction.hash.as_str())
                .collect::<Vec<_>>(),
            vec!["0x000067", "0x000065"]
        );
        let last = index
            .list_transactions(
                "mars-testnet",
                &PageRequest {
                    limit: 2,
                    cursor: Some(encode_cursor(BlockCursor {
                        height: 1,
                        hash: "0x00000c".to_owned(),
                    })),
                },
            )
            .unwrap();
        assert_eq!(last.items.len(), 1);
        assert_eq!(last.items[0].transaction.hash, "0x00000b");
        assert!(last.next_cursor.is_none());
        assert!(index
            .list_transactions(
                "mars-testnet",
                &PageRequest {
                    limit: 1,
                    cursor: Some("bad".to_owned())
                }
            )
            .is_err());
    }

    #[test]
    fn replay_receipts_counts_and_reader_restore_survive_branch_replacement() {
        let index = CanonicalIndex::default();
        let first = block(1, "aa", "00", vec![transaction("10"), transaction("11")]);
        index
            .insert_block("mars-testnet", first.clone(), IndexFinality::Observed)
            .unwrap();
        let receipt = ReceiptView {
            transaction_hash: "10".to_owned(),
            block_hash: "aa".to_owned(),
            block_height: 1,
            transaction_index: 0,
            success: true,
            gas_used: 1,
            effective_gas_price: "1".to_owned(),
            contract_address: None,
            log_count: 0,
            logs: Vec::new(),
        };
        index.insert_receipt("mars-testnet", receipt).unwrap();
        index
            .insert_block("mars-testnet", first.clone(), IndexFinality::Safe)
            .unwrap();
        let mut header_only = first;
        header_only.transactions = None;
        header_only.transaction_hashes.clear();
        index
            .insert_block("mars-testnet", header_only, IndexFinality::Safe)
            .unwrap();
        assert!(index
            .get_transaction("mars-testnet", "10")
            .unwrap()
            .receipt
            .is_some());
        assert_eq!(
            index
                .list_transactions("mars-testnet", &PageRequest::default())
                .unwrap()
                .items
                .len(),
            2
        );
        index
            .insert_block(
                "mars-testnet",
                block(2, "bb", "aa", vec![transaction("20")]),
                IndexFinality::Observed,
            )
            .unwrap();
        assert_eq!(
            index
                .summary("mars-testnet")
                .unwrap()
                .canonical_transaction_count,
            3
        );
        index
            .insert_block(
                "mars-testnet",
                block(1, "cc", "00", vec![transaction("10")]),
                IndexFinality::Observed,
            )
            .unwrap();
        let summary = index.summary("mars-testnet").unwrap();
        assert_eq!(summary.canonical_transaction_count, 1);
        assert_eq!(summary.canonical_block_count, 1);
        assert_eq!(summary.safe_height, None);
        assert!(index
            .get_transaction("mars-testnet", "10")
            .unwrap()
            .receipt
            .is_none());
        assert!(index.get_transaction("mars-testnet", "20").is_err());
        let bytes = index.snapshot_json().unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(json["chains"]["mars-testnet"]
            .get("canonical_transaction_count")
            .is_none());
        assert!(json["chains"]["mars-testnet"]
            .get("native_transfer_tip")
            .is_none());
        struct Chunked<'a>(&'a [u8]);
        impl Read for Chunked<'_> {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                let count = buffer.len().min(7).min(self.0.len());
                buffer[..count].copy_from_slice(&self.0[..count]);
                self.0 = &self.0[count..];
                Ok(count)
            }
        }
        let restored = CanonicalIndex::from_snapshot_reader(Chunked(&bytes)).unwrap();
        assert_eq!(restored.summary("mars-testnet").unwrap(), summary);
        assert_eq!(
            restored
                .list_transactions("mars-testnet", &PageRequest::default())
                .unwrap()
                .items
                .len(),
            1
        );
        // Restore also repairs old snapshots with missing per-block traversal hashes.
        let mut legacy = json.clone();
        legacy["chains"]["mars-testnet"]["blocks"]["0xcc"]["block"]["transaction_hashes"] =
            serde_json::json!([]);
        let restored =
            CanonicalIndex::from_snapshot_reader(serde_json::to_vec(&legacy).unwrap().as_slice())
                .unwrap();
        assert_eq!(
            restored
                .list_transactions("mars-testnet", &PageRequest::default())
                .unwrap()
                .items
                .len(),
            1
        );
        let mut corrupt = json.clone();
        corrupt["chains"]["mars-testnet"]["canonical_heights"]["1"] = serde_json::json!("0xdead");
        assert!(CanonicalIndex::from_snapshot_reader(
            serde_json::to_vec(&corrupt).unwrap().as_slice()
        )
        .is_err());
        let mut unsupported = json;
        unsupported["schema_version"] = serde_json::json!(999);
        assert!(CanonicalIndex::from_snapshot_reader(
            serde_json::to_vec(&unsupported).unwrap().as_slice()
        )
        .is_err());
        assert!(CanonicalIndex::from_snapshot_reader(&b"not-json"[..]).is_err());
        assert!(CanonicalIndex::from_snapshot_reader(&bytes[..bytes.len() - 1]).is_err());
    }

    #[test]
    fn native_deltas_skip_rebuild_and_replay_with_reorg_safe_chronology() {
        let index = CanonicalIndex::default();
        let asset_id = index
            .upsert_native_asset("mars-testnet", 2, "NULS", 12)
            .unwrap();
        let mut parent = "00".to_owned();
        for height in 1..=40 {
            let hash = format!("{height:04x}");
            let tx_hash = format!("{:04x}", 1000 - height); // Deliberately not chronological hash order.
            let mut reward = transaction(&tx_hash);
            reward.outputs.push(nuls_api_bridge::TransactionCoinView {
                address: "holder".to_owned(),
                amount: "2".to_owned(),
            });
            let replay = block(height, &hash, &parent, vec![reward]);
            index
                .insert_block("mars-testnet", replay.clone(), IndexFinality::Observed)
                .unwrap();
            let indexed = index.get_transaction("mars-testnet", &tx_hash).unwrap();
            index
                .observe_native_transaction("mars-testnet", &indexed)
                .unwrap();
            index
                .insert_block("mars-testnet", replay, IndexFinality::Observed)
                .unwrap();
            index
                .observe_native_transaction("mars-testnet", &indexed)
                .unwrap();
            parent = hash;
        }
        let asset = index.get_asset("mars-testnet", &asset_id).unwrap();
        assert_eq!(asset.holder_balances["holder"], "80");
        assert_eq!(asset.holder_count, 1);
        assert_eq!(asset.transfer_count, 40);
        assert_eq!(
            index.read_chains().unwrap()["mars-testnet"].asset_summary_rebuilds,
            0
        );
        {
            let mut chains = index.write_chains().unwrap();
            let chain = chains.get_mut("mars-testnet").unwrap();
            rebuild_asset_summaries(chain);
            assert_eq!(chain.assets[&asset_id], asset);
        }
        let mut spend = transaction("01");
        spend.inputs.push(nuls_api_bridge::TransactionCoinView {
            address: "holder".to_owned(),
            amount: "3".to_owned(),
        });
        spend.outputs.push(nuls_api_bridge::TransactionCoinView {
            address: "recipient".to_owned(),
            amount: "3".to_owned(),
        });
        index
            .insert_block(
                "mars-testnet",
                block(41, "ffff", &parent, vec![spend]),
                IndexFinality::Observed,
            )
            .unwrap();
        let spend = index.get_transaction("mars-testnet", "01").unwrap();
        index
            .observe_native_transaction("mars-testnet", &spend)
            .unwrap();
        let before_replay = index.get_asset("mars-testnet", &asset_id).unwrap();
        assert_eq!(before_replay.holder_balances["holder"], "77");
        let rebuilds = index.read_chains().unwrap()["mars-testnet"].asset_summary_rebuilds;
        index
            .observe_native_transaction("mars-testnet", &spend)
            .unwrap();
        assert_eq!(
            index.read_chains().unwrap()["mars-testnet"].asset_summary_rebuilds,
            rebuilds
        );
        assert_eq!(
            index.get_asset("mars-testnet", &asset_id).unwrap(),
            before_replay
        );
        let bytes = index.snapshot_json().unwrap();
        let restored = CanonicalIndex::from_snapshot_reader(bytes.as_slice()).unwrap();
        assert_eq!(
            restored.get_asset("mars-testnet", &asset_id).unwrap(),
            before_replay
        );
        assert_eq!(
            restored.read_chains().unwrap()["mars-testnet"]
                .native_transfer_tip
                .as_ref()
                .unwrap()
                .0,
            41
        );
        index
            .insert_block(
                "mars-testnet",
                block(41, "eeee", &parent, Vec::new()),
                IndexFinality::Observed,
            )
            .unwrap();
        assert_eq!(index.get_asset("mars-testnet", &asset_id).unwrap(), asset);
        assert_eq!(
            index.read_chains().unwrap()["mars-testnet"]
                .native_transfer_tip
                .as_ref()
                .unwrap()
                .0,
            40
        );
        let mut chains = index.write_chains().unwrap();
        let chain = chains.get_mut("mars-testnet").unwrap();
        rebuild_asset_summaries(chain);
        assert_eq!(chain.assets[&asset_id], asset);
    }

    #[test]
    fn unchanged_and_unknown_receipt_logs_do_not_rebuild_assets() {
        let index = CanonicalIndex::default();
        index
            .upsert_native_asset("mars-testnet", 2, "NULS", 12)
            .unwrap();
        let mut receipt = ReceiptView {
            transaction_hash: "10".to_owned(),
            block_hash: "aa".to_owned(),
            block_height: 1,
            transaction_index: 0,
            success: true,
            gas_used: 1,
            effective_gas_price: "1".to_owned(),
            contract_address: None,
            log_count: 0,
            logs: Vec::new(),
        };
        index
            .observe_receipt_assets("mars-testnet", &receipt)
            .unwrap();
        assert_eq!(
            index.read_chains().unwrap()["mars-testnet"].asset_summary_rebuilds,
            0
        );
        receipt.logs.push(ReceiptLogView {
            address: "11".repeat(20),
            topics: vec![
                EVM_TRANSFER_TOPIC.to_owned(),
                "0".repeat(64),
                "0".repeat(24) + &"22".repeat(20),
            ],
            data_hex: "0".repeat(63) + "5",
            log_index: 0,
        });
        index
            .observe_receipt_assets("mars-testnet", &receipt)
            .unwrap();
        index
            .observe_receipt_assets("mars-testnet", &receipt)
            .unwrap();
        assert_eq!(
            index.read_chains().unwrap()["mars-testnet"].asset_summary_rebuilds,
            1
        );
        receipt.logs[0].data_hex = "0".repeat(63) + "6";
        index
            .observe_receipt_assets("mars-testnet", &receipt)
            .unwrap();
        assert_eq!(
            index.read_chains().unwrap()["mars-testnet"].asset_summary_rebuilds,
            2
        );
    }

    #[test]
    fn native_transfer_then_many_coinbases_remains_incremental_after_restore() {
        let index = CanonicalIndex::default();
        let asset_id = index
            .upsert_native_asset("mars-testnet", 2, "NULS", 12)
            .unwrap();
        let mut mint = transaction("ff");
        mint.outputs.push(nuls_api_bridge::TransactionCoinView {
            address: "holder".to_owned(),
            amount: "10".to_owned(),
        });
        let mut spend = transaction("01");
        spend.inputs.push(nuls_api_bridge::TransactionCoinView {
            address: "holder".to_owned(),
            amount: "7".to_owned(),
        });
        spend.outputs.push(nuls_api_bridge::TransactionCoinView {
            address: "recipient".to_owned(),
            amount: "7".to_owned(),
        });
        // Transaction order, not hash order, determines the balance within this block.
        index
            .insert_block(
                "mars-testnet",
                block(1, "aa", "00", vec![mint, spend]),
                IndexFinality::Observed,
            )
            .unwrap();
        for hash in ["ff", "01"] {
            index
                .observe_native_transaction(
                    "mars-testnet",
                    &index.get_transaction("mars-testnet", hash).unwrap(),
                )
                .unwrap();
        }
        let asset = index.get_asset("mars-testnet", &asset_id).unwrap();
        assert_eq!(asset.holder_balances["holder"], "3");
        assert_eq!(asset.holder_balances["recipient"], "7");
        assert_eq!(
            index.read_chains().unwrap()["mars-testnet"].asset_summary_rebuilds,
            0
        );
        let bytes = index.snapshot_json().unwrap();
        let index = CanonicalIndex::from_snapshot_reader(bytes.as_slice()).unwrap();
        let rebuilds = index.read_chains().unwrap()["mars-testnet"].asset_summary_rebuilds;
        let mut parent = "aa".to_owned();
        for height in 2..=60 {
            let hash = format!("{height:04x}");
            let tx_hash = format!("{:04x}", 1000 - height);
            let mut mint = transaction(&tx_hash);
            mint.outputs.push(nuls_api_bridge::TransactionCoinView {
                address: "holder".to_owned(),
                amount: "2".to_owned(),
            });
            index
                .insert_block(
                    "mars-testnet",
                    block(height, &hash, &parent, vec![mint]),
                    IndexFinality::Observed,
                )
                .unwrap();
            let mint = index.get_transaction("mars-testnet", &tx_hash).unwrap();
            index
                .observe_native_transaction("mars-testnet", &mint)
                .unwrap();
            index
                .observe_native_transaction("mars-testnet", &mint)
                .unwrap();
            parent = hash;
        }
        assert_eq!(
            index.read_chains().unwrap()["mars-testnet"].asset_summary_rebuilds,
            rebuilds
        );
        let asset = index.get_asset("mars-testnet", &asset_id).unwrap();
        assert_eq!(asset.holder_balances["holder"], "121");
        assert_eq!(asset.holder_count, 2);
        assert_eq!(asset.transfer_count, 62);
        let mut chains = index.write_chains().unwrap();
        let chain = chains.get_mut("mars-testnet").unwrap();
        rebuild_asset_summaries(chain);
        assert_eq!(chain.assets[&asset_id], asset);
    }

    #[test]
    fn late_native_legs_and_replacements_rebuild_in_block_transaction_order() {
        let index = CanonicalIndex::default();
        let asset_id = index
            .upsert_native_asset("mars-testnet", 2, "NULS", 12)
            .unwrap();
        let mut mint = transaction("ff");
        mint.outputs.push(nuls_api_bridge::TransactionCoinView {
            address: "holder".to_owned(),
            amount: "10".to_owned(),
        });
        let mut spend = transaction("01");
        spend.inputs.push(nuls_api_bridge::TransactionCoinView {
            address: "holder".to_owned(),
            amount: "10".to_owned(),
        });
        spend.outputs.push(nuls_api_bridge::TransactionCoinView {
            address: "recipient".to_owned(),
            amount: "10".to_owned(),
        });
        index
            .insert_block(
                "mars-testnet",
                block(1, "aa", "00", vec![mint, spend]),
                IndexFinality::Observed,
            )
            .unwrap();
        // Observe the second transaction first; late mint must trigger one rebuild.
        for hash in ["01", "ff"] {
            index
                .observe_native_transaction(
                    "mars-testnet",
                    &index.get_transaction("mars-testnet", hash).unwrap(),
                )
                .unwrap();
        }
        let asset = index.get_asset("mars-testnet", &asset_id).unwrap();
        assert_eq!(asset.holder_balances["holder"], "0");
        assert_eq!(asset.holder_count, 1);
        assert_eq!(
            index.read_chains().unwrap()["mars-testnet"].asset_summary_rebuilds,
            1
        );
        let mut replacement = index.get_transaction("mars-testnet", "ff").unwrap();
        replacement.transaction.outputs[0].amount = "12".to_owned();
        index
            .observe_native_transaction("mars-testnet", &replacement)
            .unwrap();
        let asset = index.get_asset("mars-testnet", &asset_id).unwrap();
        assert_eq!(asset.holder_balances["holder"], "2");
        assert_eq!(asset.holder_count, 2);
        assert_eq!(asset.transfer_count, 3);
        assert_eq!(
            index.read_chains().unwrap()["mars-testnet"].asset_summary_rebuilds,
            2
        );
    }
}
