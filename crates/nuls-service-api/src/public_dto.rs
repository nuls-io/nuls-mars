//! Stable public response DTOs.
//!
//! These types intentionally map the internal `nuls-api-bridge` ingestion
//! contract instead of serializing it over the browser boundary. Numeric
//! protocol values are rendered as decimal strings so a JavaScript client
//! cannot silently lose precision.

use nuls_api_bridge::ConsensusStatusView;
use nuls_core::{Address, AddressType, CryptoSuite, ADDRESS_LENGTH};
use serde::Serialize;

use crate::{
    AccountAssetHolding, AssetHolderRecord, AssetRecord, ChainIndexSummary, ContractRecord,
    IndexFinality, IndexedAssetTransfer, IndexedBlock, IndexedTransaction, NftRecord,
    PublicChainDescriptor, PublicChainSyncStatus, ServicePage,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicProvenance {
    pub chain_key: String,
    pub source: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_block_hash: Option<String>,
    pub freshness: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicBlockDto {
    pub chain_key: String,
    pub height: String,
    pub hash: String,
    pub parent_hash: String,
    pub state_root: String,
    pub merkle_root: String,
    pub timestamp: String,
    pub transaction_count: String,
    pub body_available: bool,
    pub transaction_hashes: Vec<String>,
    pub transactions: Vec<PublicBlockTransactionDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coinbase: Option<PublicCoinbaseRewardDto>,
    pub finality: &'static str,
    pub availability: &'static str,
    pub provenance: PublicProvenance,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicBlockTransactionDto {
    pub hash: String,
    pub transaction_type: String,
    pub timestamp: String,
    pub size_bytes: String,
    pub inputs: Vec<PublicTransactionCoinDto>,
    pub outputs: Vec<PublicTransactionCoinDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contract_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vm_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contract_input: Option<String>,
}

/// Exact, canonical CoinBase payout data for a block or transaction. Values
/// remain decimal strings so browser clients cannot silently lose precision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicCoinbaseRewardDto {
    pub height: String,
    pub unlock_height: String,
    pub total_amount: String,
    pub outputs: Vec<PublicCoinbaseOutputDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicCoinbaseOutputDto {
    pub address: String,
    pub amount: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicReceiptDto {
    pub transaction_hash: String,
    pub block_hash: String,
    pub block_height: String,
    pub transaction_index: String,
    pub success: bool,
    pub gas_used: String,
    pub effective_gas_price: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contract_address: Option<String>,
    pub log_count: String,
    pub logs: Vec<PublicReceiptLogDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicReceiptLogDto {
    pub address: String,
    pub topics: Vec<String>,
    pub data_hex: String,
    pub log_index: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicTransactionDto {
    pub chain_key: String,
    pub hash: String,
    pub transaction_type: String,
    pub timestamp: String,
    pub size_bytes: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_height: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coinbase: Option<PublicCoinbaseRewardDto>,
    pub inputs: Vec<PublicTransactionCoinDto>,
    pub outputs: Vec<PublicTransactionCoinDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contract_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vm_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contract_input: Option<String>,
    pub finality: &'static str,
    pub availability: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receipt: Option<PublicReceiptDto>,
    pub provenance: PublicProvenance,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicTransactionCoinDto {
    pub address: String,
    pub amount: String,
}

fn canonical_vm_contract_address(value: String) -> String {
    let parsed = if value.starts_with(Address::MAINNET_PREFIX)
        || value.starts_with(Address::TESTNET_PREFIX)
    {
        Address::from_string_address(&value).ok()
    } else {
        let raw = value.strip_prefix("0x").unwrap_or(&value);
        if raw.len() != ADDRESS_LENGTH * 2 || !raw.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            None
        } else {
            let bytes = (0..raw.len())
                .step_by(2)
                .map(|index| u8::from_str_radix(&raw[index..index + 2], 16).ok())
                .collect::<Option<Vec<_>>>();
            bytes.and_then(|bytes| Address::try_from_slice(&bytes).ok())
        }
    };
    let Some(address) = parsed else {
        return value;
    };
    if address.address_type() != AddressType::Contract {
        return value;
    }
    let address = if address.crypto_suite() == CryptoSuite::PqHigh {
        address
    } else {
        address.with_crypto_suite(CryptoSuite::PqHigh)
    };
    address
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn canonical_vm_contract_option(value: Option<String>) -> Option<String> {
    value.map(canonical_vm_contract_address)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicAccountDto {
    pub chain_key: String,
    pub address: String,
    pub available: String,
    pub frozen: String,
    pub locked_coinbase: String,
    pub total: String,
    pub nonce: String,
    pub availability: &'static str,
    pub provenance: PublicProvenance,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicConsensusStatusDto {
    pub chain_key: String,
    pub consensus_type: String,
    pub confirmed_height: String,
    pub confirmed_hash: String,
    pub participation_enabled: bool,
    pub availability: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicPrivacyShieldedTotalDto {
    pub chain_key: String,
    pub asset_chain_id: String,
    pub asset_id: String,
    pub amount: String,
    pub block_height: String,
    pub block_hash: String,
    pub state_root: String,
    pub privacy_root: String,
    pub privacy_leaf_count: String,
    pub proof_system: String,
    pub proof_version: String,
    pub proof_verified: bool,
    pub initialized: bool,
    pub verification_scope: &'static str,
    pub availability: &'static str,
    pub provenance: PublicProvenance,
}

pub fn public_consensus_status(
    chain_key: &str,
    status: ConsensusStatusView,
) -> PublicConsensusStatusDto {
    PublicConsensusStatusDto {
        chain_key: chain_key.to_owned(),
        consensus_type: status.consensus_type,
        confirmed_height: status.confirmed_height.to_string(),
        confirmed_hash: status.confirmed_hash,
        participation_enabled: status.participation_enabled,
        availability: "available",
    }
}

pub fn public_privacy_shielded_total(
    chain_key: &str,
    total: nuls_api_bridge::PrivacyShieldedTotalView,
) -> PublicPrivacyShieldedTotalDto {
    PublicPrivacyShieldedTotalDto {
        chain_key: chain_key.to_owned(),
        asset_chain_id: total.asset_chain_id.to_string(),
        asset_id: total.asset_id.to_string(),
        amount: total.amount,
        block_height: total.block_height.to_string(),
        block_hash: total.block_hash.clone(),
        state_root: total.state_root,
        privacy_root: total.privacy_root,
        privacy_leaf_count: total.privacy_leaf_count.to_string(),
        proof_system: total.proof_system,
        proof_version: total.proof_version,
        proof_verified: total.proof_verified,
        initialized: total.initialized,
        verification_scope: if total.initialized {
            "formal shielded transaction state"
        } else {
            "empty pool state; no formal shielded transaction accepted"
        },
        availability: if total.initialized {
            "available"
        } else {
            "empty"
        },
        provenance: provenance(chain_key.to_owned(), Some(total.block_hash)),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicContractCodeDto {
    pub chain_key: String,
    pub address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vm_type: Option<String>,
    pub code_hex: String,
    pub availability: &'static str,
    pub provenance: PublicProvenance,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicContractStorageDto {
    pub chain_key: String,
    pub address: String,
    pub slot_hex: String,
    pub value_hex: String,
    pub availability: &'static str,
    pub provenance: PublicProvenance,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicSvmAccountDataDto {
    pub chain_key: String,
    pub address: String,
    pub data_hex: String,
    pub availability: &'static str,
    pub provenance: PublicProvenance,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicContractSimulationDto {
    pub chain_key: String,
    pub status: String,
    pub gas_used: String,
    pub output_hex: String,
    pub availability: &'static str,
    pub provenance: PublicProvenance,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicContractRecordDto {
    pub chain_key: String,
    pub address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vm_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub creator: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_transaction_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_height: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_timestamp: Option<String>,
    pub transaction_count: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_activity_height: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_activity_transaction_hash: Option<String>,
    pub availability: &'static str,
    pub provenance: PublicProvenance,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicAssetDto {
    pub chain_key: String,
    pub id: String,
    #[serde(rename = "type")]
    pub asset_type: String,
    pub standard: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vm_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contract: Option<String>,
    pub name: String,
    pub symbol: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decimals: Option<String>,
    pub holders: String,
    pub transfers: String,
    pub supply: String,
    pub availability: &'static str,
    pub provenance: PublicProvenance,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicNftDto {
    pub chain_key: String,
    pub id: String,
    pub contract: String,
    pub token_id: String,
    pub collection: String,
    pub name: String,
    pub standard: String,
    pub owner: String,
    pub mint_hash: String,
    pub accent: String,
    pub transfers: String,
    pub availability: &'static str,
    pub provenance: PublicProvenance,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicAssetTransferDto {
    pub chain_key: String,
    pub asset_id: String,
    pub standard: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contract: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_id: Option<String>,
    pub from: String,
    pub to: String,
    pub amount: String,
    pub transaction_hash: String,
    pub block_hash: String,
    pub block_height: String,
    pub log_index: String,
    pub canonical: bool,
    pub availability: &'static str,
    pub provenance: PublicProvenance,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicAssetHolderDto {
    pub chain_key: String,
    pub asset_id: String,
    pub standard: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decimals: Option<String>,
    pub address: String,
    pub amount: String,
    pub availability: &'static str,
    pub provenance: PublicProvenance,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicAccountAssetDto {
    pub chain_key: String,
    pub asset_id: String,
    pub standard: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contract: Option<String>,
    pub name: String,
    pub symbol: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decimals: Option<String>,
    pub amount: String,
    pub availability: &'static str,
    pub provenance: PublicProvenance,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicPage<T> {
    pub items: Vec<T>,
    pub page: PublicPageInfo,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicPageInfo {
    pub next_cursor: Option<String>,
    pub previous_cursor: Option<String>,
    pub has_next_page: bool,
    pub has_previous_page: bool,
}

/// Metric used by the browser overview. The data is deliberately a labelled
/// projection so visual clients never need to infer values from raw protocol
/// fields or fabricate unavailable dimensions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicMetricDto {
    pub key: &'static str,
    pub label: &'static str,
    pub value: String,
    pub detail: &'static str,
    pub tone: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicDashboardProvenance {
    pub source: &'static str,
    pub availability: &'static str,
    pub freshness: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicDashboardDto {
    pub chain: PublicChainDescriptor,
    pub sync: PublicChainSyncStatus,
    pub metrics: Vec<PublicMetricDto>,
    pub latest_blocks: Vec<PublicBlockDto>,
    pub latest_transactions: Vec<PublicTransactionDto>,
    pub provenance: PublicDashboardProvenance,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicSearchTargetDto {
    pub entity: &'static str,
    pub id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicSearchResultDto {
    pub kind: &'static str,
    pub target: PublicSearchTargetDto,
}

pub fn public_block(block: IndexedBlock) -> PublicBlockDto {
    let coinbase = block
        .block
        .transactions
        .as_deref()
        .and_then(|transactions| {
            transactions
                .iter()
                .find_map(|transaction| transaction.coinbase.as_ref())
        })
        .map(public_coinbase);
    let header = block.block.header;
    let availability = if block.block.body_available {
        "available"
    } else {
        "unavailable"
    };
    let transactions = block
        .block
        .transactions
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|transaction| PublicBlockTransactionDto {
            hash: transaction.hash.clone(),
            transaction_type: transaction.transaction_type.to_string(),
            timestamp: transaction.timestamp.to_string(),
            size_bytes: transaction.size_bytes.to_string(),
            inputs: transaction
                .inputs
                .iter()
                .map(|coin| PublicTransactionCoinDto {
                    address: coin.address.clone(),
                    amount: coin.amount.clone(),
                })
                .collect(),
            outputs: transaction
                .outputs
                .iter()
                .map(|coin| PublicTransactionCoinDto {
                    address: coin.address.clone(),
                    amount: coin.amount.clone(),
                })
                .collect(),
            contract_address: canonical_vm_contract_option(transaction.contract_address.clone()),
            vm_type: transaction.vm_type.clone(),
            contract_input: transaction.contract_input.clone(),
        })
        .collect();
    PublicBlockDto {
        chain_key: block.chain_key.clone(),
        height: header.height.to_string(),
        hash: header.hash.clone(),
        parent_hash: header.parent_hash,
        state_root: header.state_root,
        merkle_root: header.merkle_root,
        timestamp: header.time.to_string(),
        transaction_count: header.transaction_count.to_string(),
        body_available: block.block.body_available,
        transaction_hashes: block.block.transaction_hashes,
        transactions,
        coinbase,
        finality: finality_name(block.finality),
        availability,
        provenance: provenance(block.chain_key, Some(header.hash)),
    }
}

pub fn public_transaction(
    transaction: IndexedTransaction,
    finality: Option<IndexFinality>,
) -> PublicTransactionDto {
    let receipt = transaction.receipt.map(|receipt| PublicReceiptDto {
        transaction_hash: receipt.transaction_hash,
        block_hash: receipt.block_hash,
        block_height: receipt.block_height.to_string(),
        transaction_index: receipt.transaction_index.to_string(),
        success: receipt.success,
        gas_used: receipt.gas_used.to_string(),
        effective_gas_price: receipt.effective_gas_price,
        contract_address: canonical_vm_contract_option(receipt.contract_address),
        log_count: receipt.log_count.to_string(),
        logs: receipt
            .logs
            .into_iter()
            .map(|log| PublicReceiptLogDto {
                address: canonical_vm_contract_address(log.address),
                topics: log.topics,
                data_hex: log.data_hex,
                log_index: log.log_index.to_string(),
            })
            .collect(),
    });
    let transaction_view = transaction.transaction;
    PublicTransactionDto {
        chain_key: transaction.chain_key.clone(),
        hash: transaction_view.hash,
        transaction_type: transaction_view.transaction_type.to_string(),
        timestamp: transaction_view.timestamp.to_string(),
        size_bytes: transaction_view.size_bytes.to_string(),
        block_hash: transaction_view.block_hash.clone(),
        block_height: transaction_view
            .block_height
            .map(|height| height.to_string()),
        coinbase: transaction_view.coinbase.as_ref().map(public_coinbase),
        inputs: transaction_view
            .inputs
            .into_iter()
            .map(|coin| PublicTransactionCoinDto {
                address: coin.address,
                amount: coin.amount,
            })
            .collect(),
        outputs: transaction_view
            .outputs
            .into_iter()
            .map(|coin| PublicTransactionCoinDto {
                address: coin.address,
                amount: coin.amount,
            })
            .collect(),
        contract_address: canonical_vm_contract_option(transaction_view.contract_address),
        vm_type: transaction_view.vm_type,
        contract_input: transaction_view.contract_input,
        finality: finality.map(finality_name).unwrap_or("unknown"),
        availability: if receipt.is_some() {
            "available"
        } else {
            "partial"
        },
        receipt,
        provenance: provenance(transaction.chain_key, transaction_view.block_hash),
    }
}

pub fn public_contract_record(chain_key: &str, record: ContractRecord) -> PublicContractRecordDto {
    PublicContractRecordDto {
        chain_key: chain_key.to_owned(),
        address: canonical_vm_contract_address(record.address.clone()),
        vm_type: record.vm_type,
        creator: record.creator,
        created_transaction_hash: record.created_transaction_hash,
        created_height: record.created_height.map(|height| height.to_string()),
        created_timestamp: record
            .created_timestamp
            .map(|timestamp| timestamp.to_string()),
        transaction_count: record
            .transaction_count
            .unwrap_or(record.transaction_hashes.len() as u64)
            .to_string(),
        last_activity_height: record.last_activity_height.map(|height| height.to_string()),
        last_activity_transaction_hash: record.last_activity_transaction_hash,
        availability: "available",
        provenance: provenance(chain_key.to_owned(), None),
    }
}

pub fn public_asset(chain_key: &str, asset: AssetRecord) -> PublicAssetDto {
    PublicAssetDto {
        chain_key: chain_key.to_owned(),
        id: asset.id,
        asset_type: asset.kind,
        standard: asset.standard,
        vm_type: asset.vm_type,
        contract: canonical_vm_contract_option(asset.contract),
        name: asset.name,
        symbol: asset.symbol,
        decimals: asset.decimals.map(|value| value.to_string()),
        holders: asset.holder_count.to_string(),
        transfers: asset.transfer_count.to_string(),
        supply: asset.supply.unwrap_or_else(|| "Not indexed".to_owned()),
        availability: "available",
        provenance: provenance(chain_key.to_owned(), None),
    }
}

pub fn public_asset_page(
    chain_key: &str,
    page: ServicePage<AssetRecord>,
) -> PublicPage<PublicAssetDto> {
    public_page(page, |asset| public_asset(chain_key, asset))
}

pub fn public_nft(chain_key: &str, nft: NftRecord) -> PublicNftDto {
    PublicNftDto {
        chain_key: chain_key.to_owned(),
        id: nft.id,
        contract: canonical_vm_contract_address(nft.contract),
        token_id: nft.token_id,
        collection: nft.collection,
        name: nft.name,
        standard: nft.standard,
        owner: nft.owner,
        mint_hash: nft.mint_hash,
        accent: nft.accent,
        transfers: nft.transfer_count.to_string(),
        availability: "available",
        provenance: provenance(chain_key.to_owned(), None),
    }
}

pub fn public_nft_page(chain_key: &str, page: ServicePage<NftRecord>) -> PublicPage<PublicNftDto> {
    public_page(page, |nft| public_nft(chain_key, nft))
}

pub fn public_asset_transfer(
    chain_key: &str,
    transfer: IndexedAssetTransfer,
) -> PublicAssetTransferDto {
    PublicAssetTransferDto {
        chain_key: chain_key.to_owned(),
        asset_id: transfer.asset_id,
        standard: transfer.standard,
        contract: canonical_vm_contract_option(transfer.contract),
        token_id: transfer.token_id,
        from: transfer.from,
        to: transfer.to,
        amount: transfer.amount,
        transaction_hash: transfer.transaction_hash.clone(),
        block_hash: transfer.block_hash.clone(),
        block_height: transfer.block_height.to_string(),
        log_index: transfer.log_index.to_string(),
        canonical: transfer.canonical,
        availability: "available",
        provenance: provenance(chain_key.to_owned(), Some(transfer.block_hash)),
    }
}

pub fn public_asset_transfer_page(
    chain_key: &str,
    page: ServicePage<IndexedAssetTransfer>,
) -> PublicPage<PublicAssetTransferDto> {
    public_page(page, |transfer| public_asset_transfer(chain_key, transfer))
}

pub fn public_asset_holder(chain_key: &str, holder: AssetHolderRecord) -> PublicAssetHolderDto {
    PublicAssetHolderDto {
        chain_key: chain_key.to_owned(),
        asset_id: holder.asset_id,
        standard: holder.standard,
        decimals: holder.decimals.map(|value| value.to_string()),
        address: holder.address,
        amount: holder.amount,
        availability: "available",
        provenance: provenance(chain_key.to_owned(), None),
    }
}

pub fn public_asset_holder_page(
    chain_key: &str,
    page: ServicePage<AssetHolderRecord>,
) -> PublicPage<PublicAssetHolderDto> {
    public_page(page, |holder| public_asset_holder(chain_key, holder))
}

pub fn public_account_asset(
    chain_key: &str,
    holding: AccountAssetHolding,
) -> PublicAccountAssetDto {
    PublicAccountAssetDto {
        chain_key: chain_key.to_owned(),
        asset_id: holding.asset_id,
        standard: holding.standard,
        contract: canonical_vm_contract_option(holding.contract),
        name: holding.name,
        symbol: holding.symbol,
        decimals: holding.decimals.map(|value| value.to_string()),
        amount: holding.amount,
        availability: "available",
        provenance: provenance(chain_key.to_owned(), None),
    }
}

pub fn public_account_asset_page(
    chain_key: &str,
    page: ServicePage<AccountAssetHolding>,
) -> PublicPage<PublicAccountAssetDto> {
    public_page(page, |holding| public_account_asset(chain_key, holding))
}

pub fn public_account(chain_key: &str, account: nuls_api_bridge::AccountView) -> PublicAccountDto {
    PublicAccountDto {
        chain_key: chain_key.to_owned(),
        address: account.address,
        available: account.available,
        frozen: account.frozen,
        locked_coinbase: account.locked_coinbase,
        total: account.total,
        nonce: account.nonce.to_string(),
        // The raw v1 account endpoint does not provide an at-block snapshot
        // identity. Until the durable index records canonical snapshot
        // provenance, exposing this as fully canonical would be misleading.
        availability: "unanchored",
        provenance: provenance(chain_key.to_owned(), None),
    }
}

fn public_coinbase(coinbase: &nuls_api_bridge::CoinbaseRewardView) -> PublicCoinbaseRewardDto {
    PublicCoinbaseRewardDto {
        height: coinbase.height.to_string(),
        unlock_height: coinbase.unlock_height.to_string(),
        total_amount: coinbase.total_amount.clone(),
        outputs: coinbase
            .outputs
            .iter()
            .map(|output| PublicCoinbaseOutputDto {
                address: output.address.clone(),
                amount: output.amount.clone(),
            })
            .collect(),
    }
}

pub fn public_contract_code(
    chain_key: &str,
    code: nuls_api_bridge::ContractCodeView,
) -> PublicContractCodeDto {
    PublicContractCodeDto {
        chain_key: chain_key.to_owned(),
        address: code.address,
        vm_type: code.vm_type,
        code_hex: code.code_hex,
        // See `public_account`: code/storage reads are current raw snapshots,
        // not yet canonical-block anchored durable records.
        availability: "unanchored",
        provenance: provenance(chain_key.to_owned(), None),
    }
}

pub fn public_contract_storage(
    chain_key: &str,
    storage: nuls_api_bridge::ContractStorageView,
) -> PublicContractStorageDto {
    PublicContractStorageDto {
        chain_key: chain_key.to_owned(),
        address: storage.address,
        slot_hex: storage.slot_hex,
        value_hex: storage.value_hex,
        availability: "unanchored",
        provenance: provenance(chain_key.to_owned(), None),
    }
}

pub fn public_svm_account_data(
    chain_key: &str,
    data: nuls_api_bridge::SvmAccountDataView,
) -> PublicSvmAccountDataDto {
    PublicSvmAccountDataDto {
        chain_key: chain_key.to_owned(),
        address: data.address,
        data_hex: data.data_hex,
        availability: "unanchored",
        provenance: provenance(chain_key.to_owned(), None),
    }
}

pub fn public_contract_simulation(
    chain_key: &str,
    simulation: nuls_api_bridge::ContractSimulationView,
) -> PublicContractSimulationDto {
    PublicContractSimulationDto {
        chain_key: chain_key.to_owned(),
        status: simulation.status,
        gas_used: simulation.gas_used.to_string(),
        output_hex: simulation.output_hex,
        availability: "unanchored",
        provenance: provenance(chain_key.to_owned(), None),
    }
}

pub fn public_block_page(page: ServicePage<IndexedBlock>) -> PublicPage<PublicBlockDto> {
    public_page(page, public_block)
}

pub fn public_account_page(
    chain_key: &str,
    page: ServicePage<nuls_api_bridge::AccountView>,
) -> PublicPage<PublicAccountDto> {
    public_page(page, |account| public_account(chain_key, account))
}

pub fn public_transaction_page<F>(
    page: ServicePage<IndexedTransaction>,
    finality_for: F,
) -> PublicPage<PublicTransactionDto>
where
    F: Fn(&IndexedTransaction) -> Option<IndexFinality>,
{
    let has_next_page = page.next_cursor.is_some();
    PublicPage {
        items: page
            .items
            .into_iter()
            .map(|transaction| {
                let finality = finality_for(&transaction);
                public_transaction(transaction, finality)
            })
            .collect(),
        page: PublicPageInfo {
            next_cursor: page.next_cursor,
            previous_cursor: None,
            has_next_page,
            has_previous_page: false,
        },
    }
}

pub fn public_contract_page(
    chain_key: &str,
    page: ServicePage<ContractRecord>,
) -> PublicPage<PublicContractRecordDto> {
    public_page(page, |record| public_contract_record(chain_key, record))
}

pub fn public_dashboard(
    chain: PublicChainDescriptor,
    sync: PublicChainSyncStatus,
    summary: ChainIndexSummary,
    latest_blocks: Vec<IndexedBlock>,
    latest_transactions: Vec<IndexedTransaction>,
    finality_for: impl Fn(&IndexedTransaction) -> Option<IndexFinality>,
) -> PublicDashboardDto {
    let block_availability = if latest_blocks.iter().all(|block| block.block.body_available) {
        "available"
    } else {
        "partial"
    };
    PublicDashboardDto {
        chain,
        sync: sync.clone(),
        metrics: vec![
            PublicMetricDto {
                key: "observedHeight",
                label: "Observed height",
                value: summary
                    .observed_height
                    .map_or_else(|| "Not indexed".to_owned(), |height| height.to_string()),
                detail: "Latest canonical block",
                tone: "gold",
            },
            PublicMetricDto {
                key: "safeHeight",
                label: "Safe height",
                value: summary
                    .safe_height
                    .map_or_else(|| "Not indexed".to_owned(), |height| height.to_string()),
                detail: "Canonical blocks at safe or final status",
                tone: "ink",
            },
            PublicMetricDto {
                key: "finalizedHeight",
                label: "Finalized height",
                value: summary
                    .finalized_height
                    .map_or_else(|| "Not indexed".to_owned(), |height| height.to_string()),
                detail: "Canonical blocks at final status",
                tone: "ink",
            },
            PublicMetricDto {
                key: "indexedTransactions",
                label: "Indexed transactions",
                value: summary.canonical_transaction_count.to_string(),
                detail: "Canonical transaction read model",
                tone: "teal",
            },
        ],
        latest_blocks: latest_blocks.into_iter().map(public_block).collect(),
        latest_transactions: latest_transactions
            .into_iter()
            .map(|transaction| {
                let finality = finality_for(&transaction);
                public_transaction(transaction, finality)
            })
            .collect(),
        provenance: PublicDashboardProvenance {
            source: "indexer",
            availability: block_availability,
            // A completed bounded pass proves only the poller's observation,
            // not a durable source/index alignment or an SLO-bound age.
            // `sync` carries that operational detail; dashboard freshness
            // remains explicitly unknown until the durable cursor model lands.
            freshness: "unknown",
        },
    }
}

fn public_page<T, U, F>(page: ServicePage<T>, map: F) -> PublicPage<U>
where
    F: Fn(T) -> U,
{
    let has_next_page = page.next_cursor.is_some();
    PublicPage {
        items: page.items.into_iter().map(map).collect(),
        page: PublicPageInfo {
            next_cursor: page.next_cursor,
            previous_cursor: None,
            has_next_page,
            has_previous_page: false,
        },
    }
}

fn provenance(chain_key: String, source_block_hash: Option<String>) -> PublicProvenance {
    PublicProvenance {
        chain_key,
        source: "indexer",
        source_block_hash,
        // The in-memory MVP does not persist source observation timestamps, so
        // freshness cannot be asserted. Durable ingestion will replace this
        // explicit unknown state with measured freshness.
        freshness: "unknown",
    }
}

const fn finality_name(finality: IndexFinality) -> &'static str {
    match finality {
        IndexFinality::Observed => "observed",
        IndexFinality::Safe => "safe",
        IndexFinality::Finalized => "finalized",
    }
}
