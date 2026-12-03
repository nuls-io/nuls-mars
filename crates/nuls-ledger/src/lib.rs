//! Minimal storage-backed ledger for native transfer execution.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use nuls_block::{Block, BlockError, BlockStateExecutor};
use nuls_core::serialize::{write_var_bytes, write_var_u64, NulsDecode, NulsEncode, NulsReader};
use nuls_core::{Address, AddressType, Amount, CoreError, NulsHash, ADDRESS_LENGTH};
use nuls_crypto::CryptoRegistry;
use nuls_storage::{
    HistoricalSnapshotChunk, HistoricalSnapshotManifest, HistoricalSnapshotStore, StateCommitment,
    StateProof, StorageEngine, StorageError, WriteBatch, SNAPSHOT_MANIFEST_VERSION,
};
use nuls_transaction::{
    burn_energy_v1, decode_viewing_key_note, decode_viewing_key_note_v2,
    privacy_circuit_merkle_root_from_commitments, AiServiceTxDataV1, MultiSigAccountDataV1,
    PrivacyProofPolicy, PrivacyTransferData, Transaction, TxType, PRIVACY_PROOF_SPEND_OUTPUT_V1,
};
use thiserror::Error;

mod ai_rental;
pub use ai_rental::*;
mod poc;
pub use poc::*;

pub const LEDGER_STATE_CF: &str = "ledger_state";
// Released rewards remain in the account state so a chain reorganization can
// deterministically move an amount back from available to frozen balance at
// its release height.  This is therefore a reward-history bound, not merely a
// bound on currently locked outputs.  The consensus coinbase path controls
// its writers; 4,096 entries halted a healthy chain once the retained history
// reached that height.
pub const MAX_LOCKED_COINBASE_REWARDS_PER_ACCOUNT: usize = 65_536;
/// Retain reversible reward-release history only for the bounded reorg window
/// below an explicitly recorded finalized height. Callers must advance this
/// through authenticated consensus finality, never from a peer-provided tip.
pub const MAX_LEDGER_REORG_HORIZON_BLOCKS: u64 = nuls_core::protocol::MAX_REORG_HORIZON_BLOCKS;
const ACCOUNT_CREATION_HEIGHT_PREFIX: &[u8] = b"account_creation_height:";
const LEDGER_REORG_FLOOR_KEY: &[u8] = b"ledger:reorg_floor:v1";
const ENERGY_STAKE_LOCK_PREFIX: &[u8] = b"ai:energy:stake-locked:v1:";
const PRIVACY_COMMITMENT_PREFIX: &[u8] = b"privacy:cm:";
const PRIVACY_NULLIFIER_PREFIX: &[u8] = b"privacy:nf:";
const PRIVACY_POSITION_PREFIX: &[u8] = b"privacy:pos:";
const PRIVACY_NEXT_POSITION_KEY: &[u8] = b"privacy:next_position";
const PRIVACY_CURRENT_ROOT_KEY: &[u8] = b"privacy:root:current";
const PRIVACY_FORMAL_ANCHORS_KEY: &[u8] = b"privacy:anchors:poseidon32:v3";
pub const PRIVACY_FORMAL_PROFILE_KEY: &[u8] = b"privacy:profile:formal:v3";
const PRIVACY_FORMAL_INITIAL_STATE_KEY: &[u8] = b"privacy:profile:initial:v3";
const FORMAL_INITIAL_METADATA_KEYS: [&[u8]; 5] = [
    PRIVACY_FORMAL_PROFILE_KEY,
    PRIVACY_FORMAL_ANCHORS_KEY,
    PRIVACY_CURRENT_ROOT_KEY,
    PRIVACY_NATIVE_ASSET_TOTAL_KEY,
    PRIVACY_NEXT_POSITION_KEY,
];
pub const MAX_FORMAL_PRIVACY_ANCHORS: usize = 64;
pub const FORMAL_PRIVACY_TREE_PROFILE: &str = "poseidon32-v3";

/// Public profile identity bytes for genesis tools and explicit fixtures.
/// This identifies a code/VK profile; it is not a production authorization.
pub fn formal_privacy_profile_marker_value() -> Vec<u8> {
    let mut marker = b"NSP3:poseidon32:".to_vec();
    marker.extend_from_slice(
        nuls_transaction::privacy_spend_output_v1_verifying_key_hash().as_bytes(),
    );
    marker
}
const PRIVACY_NATIVE_ASSET_TOTAL_KEY: &[u8] = b"privacy:total:native";
const PRIVACY_MERKLE_DOMAIN_LEAF: &[u8] = b"NULS-PRIVACY-MERKLE-LEAF-V1";
const PRIVACY_MERKLE_DOMAIN_NODE: &[u8] = b"NULS-PRIVACY-MERKLE-NODE-V1";
const MULTISIG_ACCOUNT_STATE_PREFIX: &[u8] = b"multisig:account:v1:";
const MULTISIG_ACCOUNT_STATE_VERSION_V1: u8 = 1;
pub const AI_ENERGY_STATE_VERSION_V1: u8 = 1;
const AI_ENERGY_STATE_PREFIX_V1: &[u8] = b"ai:energy:v1:";

fn is_ai_service_system_transaction(tx_type: TxType) -> bool {
    matches!(
        tx_type,
        TxType::SettleEnergyRental | TxType::ServiceEpochTransition
    )
}

pub type Result<T> = std::result::Result<T, LedgerError>;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum LedgerError {
    #[error("PoC ledger state validation failed: {0}")]
    Poc(String),
    #[error("account not found")]
    AccountNotFound,
    #[error("insufficient balance: available {available}, required {required}")]
    InsufficientBalance { available: Amount, required: Amount },
    #[error("insufficient locked balance: locked {locked}, required {required}")]
    InsufficientLockedBalance { locked: Amount, required: Amount },
    #[error("invalid nonce: expected {expected}, got {actual}")]
    InvalidNonce { expected: u64, actual: u64 },
    #[error("amount arithmetic overflow")]
    AmountOverflow,
    #[error("transaction validation failed: {0}")]
    Transaction(String),
    #[error("privacy state validation failed: {0}")]
    Privacy(String),
    #[error("AI energy state validation failed: {0}")]
    AiEnergy(String),
    #[error("storage failed: {0}")]
    Storage(String),
    #[error("state proof verification failed")]
    StateProofVerificationFailed,
    #[error("rollback height {block_height} is at or below finalized reorg floor {reorg_floor}")]
    RollbackPastFinality { block_height: u64, reorg_floor: u64 },
    #[error("decode failed: {0}")]
    Core(#[from] CoreError),
}

/// Consensus-owned version-one projection of energy acquired by irreversibly
/// burning the native asset. Service-layer caches are readers of this state,
/// never an authority for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiEnergyStateV1 {
    pub owner: Address,
    pub cumulative_burned_na: Amount,
    pub energy_from_burn: u64,
}

impl AiEnergyStateV1 {
    pub fn encode_value(&self) -> Vec<u8> {
        let mut out = Vec::new();
        AI_ENERGY_STATE_VERSION_V1.encode(&mut out);
        self.owner.encode(&mut out);
        self.cumulative_burned_na.encode(&mut out);
        self.energy_from_burn.encode(&mut out);
        out
    }

    pub fn decode_value(bytes: &[u8]) -> Result<Self> {
        let mut reader = NulsReader::new(bytes);
        let version = u8::decode(&mut reader)?;
        if version != AI_ENERGY_STATE_VERSION_V1 {
            return Err(LedgerError::AiEnergy(format!(
                "unsupported AI energy state version {version}"
            )));
        }
        let state = Self {
            owner: Address::decode(&mut reader)?,
            cumulative_burned_na: Amount::decode(&mut reader)?,
            energy_from_burn: u64::decode(&mut reader)?,
        };
        if !reader.is_finished() {
            return Err(LedgerError::AiEnergy(
                "trailing bytes after AI energy state".to_owned(),
            ));
        }
        Ok(state)
    }

    fn is_empty(&self) -> bool {
        self.cumulative_burned_na == 0 && self.energy_from_burn == 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountState {
    pub address: Address,
    pub balance: Amount,
    pub nonce: u64,
    pub locked_balance: Amount,
    pub locked_coinbase_rewards: Vec<LockedCoinbaseReward>,
}

impl AccountState {
    pub fn new(address: Address) -> Self {
        Self {
            address,
            balance: 0,
            nonce: 0,
            locked_balance: 0,
            locked_coinbase_rewards: Vec::new(),
        }
    }

    pub fn encode_value(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.address.encode(&mut out);
        self.balance.encode(&mut out);
        self.nonce.encode(&mut out);
        self.locked_balance.encode(&mut out);
        write_var_u64(&mut out, self.locked_coinbase_rewards.len() as u64);
        for reward in &self.locked_coinbase_rewards {
            reward.encode(&mut out);
        }
        out
    }

    pub fn decode_value(bytes: &[u8]) -> Result<Self> {
        let mut reader = NulsReader::new(bytes);
        let address = Address::decode(&mut reader)?;
        let balance = Amount::decode(&mut reader)?;
        let nonce = u64::decode(&mut reader)?;
        let locked_balance = if reader.is_finished() {
            0
        } else {
            Amount::decode(&mut reader)?
        };
        let locked_coinbase_rewards = if reader.is_finished() {
            Vec::new()
        } else {
            let len = reader.read_var_u64()? as usize;
            if len > MAX_LOCKED_COINBASE_REWARDS_PER_ACCOUNT {
                return Err(LedgerError::Transaction(format!(
                    "account locked coinbase reward count {len} exceeds {MAX_LOCKED_COINBASE_REWARDS_PER_ACCOUNT}"
                )));
            }
            let mut rewards = Vec::with_capacity(len);
            for _ in 0..len {
                rewards.push(LockedCoinbaseReward::decode(&mut reader)?);
            }
            rewards
        };
        let state = Self {
            address,
            balance,
            nonce,
            locked_balance,
            locked_coinbase_rewards,
        };
        if !reader.is_finished() {
            return Err(LedgerError::Transaction(
                "trailing bytes after account state decode".to_string(),
            ));
        }
        Ok(state)
    }

    fn key(&self) -> Vec<u8> {
        account_key(&self.address)
    }

    fn is_empty(&self) -> bool {
        self.balance == 0
            && self.nonce == 0
            && self.locked_balance == 0
            && self.locked_coinbase_rewards.is_empty()
    }

    /// Returns the sum of CoinBase rewards that have not reached their unlock
    /// height. This is kept separate from `locked_balance`: the latter is the
    /// protocol's general-purpose frozen balance, while CoinBase maturity is
    /// a distinct, height-based lock.
    pub fn locked_coinbase_total(&self) -> Result<Amount> {
        self.locked_coinbase_rewards
            .iter()
            .filter(|reward| reward.released_at_height.is_none())
            .try_fold(0u128, |total, reward| {
                total
                    .checked_add(reward.amount)
                    .ok_or(LedgerError::AmountOverflow)
            })
    }

    fn frozen_coinbase_rewards(&self) -> Result<Amount> {
        self.locked_coinbase_total()
    }

    fn release_matured_coinbase_rewards(&mut self, block_height: u64) -> Result<()> {
        for reward in &mut self.locked_coinbase_rewards {
            if reward.released_at_height.is_none() && reward.unlock_height <= block_height {
                self.balance = self
                    .balance
                    .checked_add(reward.amount)
                    .ok_or(LedgerError::AmountOverflow)?;
                reward.released_at_height = Some(block_height);
            }
        }
        Ok(())
    }

    fn undo_coinbase_rewards_released_at(&mut self, block_height: u64) -> Result<()> {
        for reward in &mut self.locked_coinbase_rewards {
            if reward.released_at_height == Some(block_height) {
                if self.balance < reward.amount {
                    return Err(LedgerError::InsufficientBalance {
                        available: self.balance,
                        required: reward.amount,
                    });
                }
                self.balance -= reward.amount;
                reward.released_at_height = None;
            }
        }
        Ok(())
    }

    fn add_coinbase_reward(
        &mut self,
        amount: Amount,
        block_height: u64,
        unlock_height: u64,
    ) -> Result<()> {
        if unlock_height <= block_height {
            self.balance = self
                .balance
                .checked_add(amount)
                .ok_or(LedgerError::AmountOverflow)?;
            return Ok(());
        }

        if let Some(reward) = self.locked_coinbase_rewards.iter_mut().find(|reward| {
            reward.unlock_height == unlock_height && reward.released_at_height.is_none()
        }) {
            reward.amount = reward
                .amount
                .checked_add(amount)
                .ok_or(LedgerError::AmountOverflow)?;
            return Ok(());
        }

        if self.locked_coinbase_rewards.len() >= MAX_LOCKED_COINBASE_REWARDS_PER_ACCOUNT {
            return Err(LedgerError::Transaction(format!(
                "account locked coinbase reward history exceeds {MAX_LOCKED_COINBASE_REWARDS_PER_ACCOUNT}; finalize and prune only through the explicit reorg horizon"
            )));
        }
        self.locked_coinbase_rewards.push(LockedCoinbaseReward {
            amount,
            unlock_height,
            released_at_height: None,
        });
        Ok(())
    }

    fn prune_rewards_released_through(&mut self, reorg_floor: u64) -> bool {
        let before = self.locked_coinbase_rewards.len();
        self.locked_coinbase_rewards.retain(|reward| {
            reward
                .released_at_height
                .map(|released_at| released_at > reorg_floor)
                .unwrap_or(true)
        });
        before != self.locked_coinbase_rewards.len()
    }

    fn remove_unreleased_coinbase_reward(
        &mut self,
        amount: Amount,
        unlock_height: u64,
    ) -> Result<()> {
        let Some(index) = self.locked_coinbase_rewards.iter().position(|reward| {
            reward.unlock_height == unlock_height
                && reward.released_at_height.is_none()
                && reward.amount >= amount
        }) else {
            return Err(LedgerError::InsufficientLockedBalance {
                locked: self.frozen_coinbase_rewards()?,
                required: amount,
            });
        };
        if self.locked_coinbase_rewards[index].amount == amount {
            self.locked_coinbase_rewards.remove(index);
        } else {
            self.locked_coinbase_rewards[index].amount -= amount;
        }
        Ok(())
    }
}

type AccountCreationUpdates = BTreeMap<Vec<u8>, Option<u64>>;
type MultiSigStateUpdates = BTreeMap<Vec<u8>, Option<Vec<u8>>>;

#[derive(Debug, Clone, PartialEq, Eq)]
struct MultiSigAccountRecord {
    descriptor: MultiSigAccountDataV1,
    created_by: NulsHash,
}

impl MultiSigAccountRecord {
    fn encode_value(&self) -> Vec<u8> {
        let mut out = Vec::new();
        MULTISIG_ACCOUNT_STATE_VERSION_V1.encode(&mut out);
        self.created_by.encode(&mut out);
        write_var_bytes(&mut out, &self.descriptor.encoded_descriptor());
        out
    }

    fn decode_value(bytes: &[u8]) -> Result<Self> {
        let mut reader = NulsReader::new(bytes);
        let version = u8::decode(&mut reader)?;
        if version != MULTISIG_ACCOUNT_STATE_VERSION_V1 {
            return Err(LedgerError::Transaction(format!(
                "unsupported multisig account state version {version}"
            )));
        }
        let created_by = NulsHash::decode(&mut reader)?;
        let descriptor_bytes = reader.read_var_bytes(bytes.len())?;
        if !reader.is_finished() {
            return Err(LedgerError::Transaction(
                "trailing bytes in multisig account state".to_owned(),
            ));
        }
        Ok(Self {
            descriptor: MultiSigAccountDataV1::decode_descriptor(&descriptor_bytes)
                .map_err(|err| LedgerError::Transaction(err.to_string()))?,
            created_by,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockedCoinbaseReward {
    pub amount: Amount,
    pub unlock_height: u64,
    pub released_at_height: Option<u64>,
}

impl NulsEncode for LockedCoinbaseReward {
    fn encode(&self, out: &mut Vec<u8>) {
        self.amount.encode(out);
        self.unlock_height.encode(out);
        match self.released_at_height {
            Some(height) => {
                1u8.encode(out);
                height.encode(out);
            }
            None => 0u8.encode(out),
        }
    }
}

impl NulsDecode for LockedCoinbaseReward {
    fn decode(reader: &mut NulsReader<'_>) -> nuls_core::Result<Self> {
        let amount = Amount::decode(reader)?;
        let unlock_height = u64::decode(reader)?;
        let released_at_height = match u8::decode(reader)? {
            0 => None,
            1 => Some(u64::decode(reader)?),
            other => {
                return Err(CoreError::LengthLimitExceeded {
                    actual: other as usize,
                    max: 1,
                })
            }
        };
        Ok(Self {
            amount,
            unlock_height,
            released_at_height,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivacyCommitmentRecord {
    pub position: u64,
    pub tx_hash: NulsHash,
    pub encrypted_note: Vec<u8>,
}

impl NulsEncode for PrivacyCommitmentRecord {
    fn encode(&self, out: &mut Vec<u8>) {
        self.position.encode(out);
        self.tx_hash.encode(out);
        write_var_bytes(out, &self.encrypted_note);
    }
}

impl PrivacyCommitmentRecord {
    fn decode_value(bytes: &[u8]) -> Result<Self> {
        let mut reader = NulsReader::new(bytes);
        let record = Self {
            position: u64::decode(&mut reader)?,
            tx_hash: NulsHash::decode(&mut reader)?,
            encrypted_note: reader.read_var_bytes(bytes.len())?,
        };
        if !reader.is_finished() {
            return Err(LedgerError::Privacy(
                "trailing bytes after privacy commitment record".to_owned(),
            ));
        }
        Ok(record)
    }

    fn encode_value(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode(&mut out);
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivacyNullifierRecord {
    pub spent_height: u64,
    pub tx_hash: NulsHash,
}

impl NulsEncode for PrivacyNullifierRecord {
    fn encode(&self, out: &mut Vec<u8>) {
        self.spent_height.encode(out);
        self.tx_hash.encode(out);
    }
}

impl PrivacyNullifierRecord {
    fn decode_value(bytes: &[u8]) -> Result<Self> {
        let mut reader = NulsReader::new(bytes);
        let record = Self {
            spent_height: u64::decode(&mut reader)?,
            tx_hash: NulsHash::decode(&mut reader)?,
        };
        if !reader.is_finished() {
            return Err(LedgerError::Privacy(
                "trailing bytes after privacy nullifier record".to_owned(),
            ));
        }
        Ok(record)
    }

    fn encode_value(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode(&mut out);
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivacyTreeRoot {
    pub leaf_count: u64,
    pub root: NulsHash,
}

/// Versioned formal tree view. Legacy SHA3 records/APIs retain their encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormalPrivacyTreeRoot {
    pub profile: &'static str,
    pub leaf_count: u64,
    pub root: NulsHash,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormalPrivacyWitness {
    pub profile: &'static str,
    pub commitment: NulsHash,
    pub position: u64,
    pub leaf_count: u64,
    pub root: NulsHash,
    pub path: Vec<nuls_transaction::PrivacyCircuitMerklePathNode>,
}

impl FormalPrivacyWitness {
    pub fn verify(&self) -> bool {
        self.profile == FORMAL_PRIVACY_TREE_PROFILE
            && self.position < self.leaf_count
            && nuls_transaction::privacy_circuit_verify_merkle_path(
                &self.commitment,
                self.position,
                &self.root,
                &self.path,
            )
            .unwrap_or(false)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FormalAnchor {
    leaf_count: u64,
    root: NulsHash,
    source_tx: NulsHash,
}

/// Canonical public aggregate for the native shielded pool.
///
/// The amount is intentionally public because it is the value shown by the
/// explorer. Individual note values, owners and viewing keys remain private.
/// This state is written only after the formal spend/output proof has been
/// accepted, so readers can distinguish it from legacy compatibility state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivacyShieldedAssetTotal {
    pub asset_chain_id: u16,
    pub asset_id: u16,
    pub amount: Amount,
}

impl PrivacyShieldedAssetTotal {
    fn native(chain_id: u16, amount: Amount) -> Self {
        Self {
            asset_chain_id: chain_id,
            asset_id: nuls_transaction::PRIVACY_NATIVE_ASSET_ID,
            amount,
        }
    }

    fn encode_value(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.asset_chain_id.encode(&mut out);
        self.asset_id.encode(&mut out);
        self.amount.encode(&mut out);
        out
    }

    fn decode_value(bytes: &[u8]) -> Result<Self> {
        let mut reader = NulsReader::new(bytes);
        let value = Self {
            asset_chain_id: u16::decode(&mut reader)?,
            asset_id: u16::decode(&mut reader)?,
            amount: Amount::decode(&mut reader)?,
        };
        if !reader.is_finished() {
            return Err(LedgerError::Privacy(
                "trailing bytes after privacy shielded total".to_owned(),
            ));
        }
        if value.asset_id != nuls_transaction::PRIVACY_NATIVE_ASSET_ID {
            return Err(LedgerError::Privacy(
                "privacy shielded total uses an unsupported asset".to_owned(),
            ));
        }
        Ok(value)
    }
}

impl PrivacyTreeRoot {
    fn new(leaf_count: u64, root: NulsHash) -> Self {
        Self { leaf_count, root }
    }

    pub fn empty() -> Self {
        Self {
            leaf_count: 0,
            root: NulsHash::default(),
        }
    }

    fn decode_value(bytes: &[u8]) -> Result<Self> {
        let mut reader = NulsReader::new(bytes);
        let record = Self {
            leaf_count: u64::decode(&mut reader)?,
            root: NulsHash::decode(&mut reader)?,
        };
        if !reader.is_finished() {
            return Err(LedgerError::Privacy(
                "trailing bytes after privacy tree root".to_owned(),
            ));
        }
        Ok(record)
    }

    fn encode_value(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.leaf_count.encode(&mut out);
        self.root.encode(&mut out);
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivacyWitnessNode {
    pub sibling: NulsHash,
    pub sibling_is_left: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivacyWitness {
    pub commitment: NulsHash,
    pub position: u64,
    pub leaf_count: u64,
    pub root: NulsHash,
    pub path: Vec<PrivacyWitnessNode>,
}

impl PrivacyWitness {
    pub fn verify(&self) -> bool {
        if self.position >= self.leaf_count {
            return false;
        }
        let mut node = privacy_merkle_leaf_hash(&self.commitment);
        let mut index = self.position;
        let mut width = self.leaf_count;
        let mut path = self.path.iter();
        while width > 1 {
            let has_sibling = if index.is_multiple_of(2) {
                index + 1 < width
            } else {
                true
            };
            if has_sibling {
                let Some(sibling) = path.next() else {
                    return false;
                };
                if sibling.sibling_is_left {
                    if index.is_multiple_of(2) {
                        return false;
                    }
                    node = privacy_merkle_node_hash(&sibling.sibling, &node);
                } else {
                    if !index.is_multiple_of(2) {
                        return false;
                    }
                    node = privacy_merkle_node_hash(&node, &sibling.sibling);
                }
            }
            index /= 2;
            width = width.div_ceil(2);
        }
        path.next().is_none() && node == self.root
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivacyScanMatch {
    pub commitment: NulsHash,
    pub position: u64,
    pub tx_hash: NulsHash,
    pub encrypted_note: Vec<u8>,
}

#[derive(Debug, Clone, Default)]
struct PrivacyStateUpdates {
    next_position: u64,
    puts: BTreeMap<Vec<u8>, Vec<u8>>,
    deletes: Vec<Vec<u8>>,
}

type AiEnergyStateUpdates = BTreeMap<Vec<u8>, Option<AiEnergyStateV1>>;

impl PrivacyStateUpdates {
    fn new(next_position: u64) -> Self {
        Self {
            next_position,
            puts: BTreeMap::new(),
            deletes: Vec::new(),
        }
    }

    fn put(&mut self, key: Vec<u8>, value: Vec<u8>) {
        self.deletes.retain(|deleted| deleted != &key);
        self.puts.insert(key, value);
    }

    fn delete(&mut self, key: Vec<u8>) {
        self.puts.remove(&key);
        if !self.deletes.iter().any(|deleted| deleted == &key) {
            self.deletes.push(key);
        }
    }

    fn set_next_position(&mut self) {
        let mut value = Vec::new();
        self.next_position.encode(&mut value);
        self.put(PRIVACY_NEXT_POSITION_KEY.to_vec(), value);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Balance {
    pub available: Amount,
    pub frozen: Amount,
    pub total: Amount,
    pub nonce: u64,
}

/// Canonical native-ledger projection of an EVM external account.
///
/// Contracts retain their balance in the EVM world state. EOA balances and
/// nonces are mirrored here so native and EVM transaction paths cannot spend
/// independently from the same account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvmEoaState {
    pub address: Address,
    pub balance: Amount,
    pub nonce: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateChunkEntry {
    pub key: Vec<u8>,
    pub value: Vec<u8>,
    pub proof: StateProof,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateChunk {
    pub state_root: NulsHash,
    pub entries: Vec<StateChunkEntry>,
    pub next_key: Option<Vec<u8>>,
}

// Storage operations are atomic batches; execution also needs to serialize the
// preceding read/validate phase across independently constructed ledger handles.
fn ledger_execution_lock<E: ?Sized>(engine: &Arc<E>) -> Arc<Mutex<()>> {
    use std::sync::{OnceLock, Weak};
    static LOCKS: OnceLock<Mutex<BTreeMap<usize, Weak<Mutex<()>>>>> = OnceLock::new();
    let mut locks = LOCKS
        .get_or_init(|| Mutex::new(BTreeMap::new()))
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    locks.retain(|_, lock| lock.strong_count() != 0);
    let identity = Arc::as_ptr(engine) as *const () as usize;
    if let Some(lock) = locks.get(&identity).and_then(Weak::upgrade) {
        return lock;
    }
    let lock = Arc::new(Mutex::new(()));
    locks.insert(identity, Arc::downgrade(&lock));
    lock
}

#[derive(Clone)]
pub struct Ledger<E: ?Sized, C> {
    engine: Arc<E>,
    commitment: Arc<Mutex<C>>,
    privacy_policy: PrivacyProofPolicy,
    poc_policy: Option<Arc<PocLedgerPolicy>>,
    rental_policy: Option<Arc<AiRentalLedgerPolicy>>,
    execution_lock: Arc<Mutex<()>>,
}

impl<E, C> Ledger<E, C>
where
    E: StorageEngine + ?Sized,
    C: StateCommitment,
{
    pub fn new(engine: Arc<E>, commitment: Arc<Mutex<C>>) -> Self {
        Self::new_with_privacy_policy(engine, commitment, PrivacyProofPolicy::production())
    }

    pub fn new_with_privacy_policy(
        engine: Arc<E>,
        commitment: Arc<Mutex<C>>,
        privacy_policy: PrivacyProofPolicy,
    ) -> Self {
        let execution_lock = ledger_execution_lock(&engine);
        Self {
            engine,
            commitment,
            privacy_policy,
            poc_policy: None,
            rental_policy: None,
            execution_lock,
        }
    }

    #[cfg(test)]
    fn new_for_test(engine: Arc<E>, commitment: Arc<Mutex<C>>) -> Self {
        let execution_lock = ledger_execution_lock(&engine);
        Self {
            engine,
            commitment,
            privacy_policy: PrivacyProofPolicy::development_compatibility(),
            poc_policy: None,
            rental_policy: None,
            execution_lock,
        }
    }

    pub fn create_account(&self, address: Address) -> Result<()>
    where
        C: Clone,
    {
        if self.load_account(&address)?.is_none() {
            let state = AccountState::new(address);
            let mut states = BTreeMap::new();
            states.insert(state.key(), state);
            self.write_states_privacy_and_commit(
                &states,
                &BTreeMap::new(),
                &AccountCreationUpdates::new(),
                &PrivacyStateUpdates::new(self.load_privacy_next_position()?),
                &BTreeMap::new(),
                &AiEnergyStateUpdates::new(),
            )?;
        }
        Ok(())
    }

    pub fn credit(&self, address: Address, amount: Amount) -> Result<NulsHash>
    where
        C: Clone,
    {
        let mut state = self
            .load_account(&address)?
            .ok_or(LedgerError::AccountNotFound)?;
        state.balance = state
            .balance
            .checked_add(amount)
            .ok_or(LedgerError::AmountOverflow)?;
        let mut states = BTreeMap::new();
        states.insert(state.key(), state);
        self.write_states_privacy_and_commit(
            &states,
            &BTreeMap::new(),
            &AccountCreationUpdates::new(),
            &PrivacyStateUpdates::new(self.load_privacy_next_position()?),
            &BTreeMap::new(),
            &AiEnergyStateUpdates::new(),
        )
    }

    pub fn account(&self, address: &Address) -> Result<Option<AccountState>> {
        self.load_account(address)
    }

    pub fn ai_energy_state(&self, owner: &Address) -> Result<Option<AiEnergyStateV1>> {
        self.engine
            .get(LEDGER_STATE_CF, &ai_energy_state_key_v1(owner))
            .map_err(storage_error_to_ledger)?
            .map(|bytes| {
                let state = AiEnergyStateV1::decode_value(&bytes)?;
                if state.owner != *owner {
                    return Err(LedgerError::AiEnergy(
                        "AI energy state owner does not match its storage key".to_owned(),
                    ));
                }
                Ok(state)
            })
            .transpose()
    }

    /// Returns the immutable signer policy recorded for a multisig account.
    /// The policy is consensus state, not a wallet-local hint.
    pub fn multisig_account(&self, address: &Address) -> Result<Option<MultiSigAccountDataV1>> {
        self.load_multisig_account_record(address)
            .map(|record| record.map(|record| record.descriptor))
    }

    pub fn balance(&self, address: &Address) -> Result<Option<Balance>> {
        self.load_account(address)?
            .map(|state| {
                let frozen_coinbase_rewards = state.frozen_coinbase_rewards()?;
                let frozen = state
                    .locked_balance
                    .checked_add(frozen_coinbase_rewards)
                    .ok_or(LedgerError::AmountOverflow)?;
                Ok(Balance {
                    available: state.balance,
                    frozen,
                    total: state
                        .balance
                        .checked_add(frozen)
                        .ok_or(LedgerError::AmountOverflow)?,
                    nonce: state.nonce,
                })
            })
            .transpose()
    }

    pub fn privacy_commitment(
        &self,
        commitment: &NulsHash,
    ) -> Result<Option<PrivacyCommitmentRecord>> {
        self.engine
            .get(LEDGER_STATE_CF, &privacy_commitment_key(commitment))
            .map_err(storage_error_to_ledger)?
            .map(|bytes| PrivacyCommitmentRecord::decode_value(&bytes))
            .transpose()
    }

    pub fn privacy_nullifier(
        &self,
        nullifier: &NulsHash,
    ) -> Result<Option<PrivacyNullifierRecord>> {
        self.engine
            .get(LEDGER_STATE_CF, &privacy_nullifier_key(nullifier))
            .map_err(storage_error_to_ledger)?
            .map(|bytes| PrivacyNullifierRecord::decode_value(&bytes))
            .transpose()
    }

    pub fn privacy_nullifier_spent(&self, nullifier: &NulsHash) -> Result<bool> {
        self.privacy_nullifier(nullifier)
            .map(|record| record.is_some())
    }

    pub fn privacy_shielded_asset_total(&self) -> Result<Option<PrivacyShieldedAssetTotal>> {
        self.engine
            .get(LEDGER_STATE_CF, PRIVACY_NATIVE_ASSET_TOTAL_KEY)
            .map_err(storage_error_to_ledger)?
            .map(|bytes| PrivacyShieldedAssetTotal::decode_value(&bytes))
            .transpose()
    }

    pub fn privacy_tree_root(&self) -> Result<PrivacyTreeRoot> {
        if let Some(bytes) = self
            .engine
            .get(LEDGER_STATE_CF, PRIVACY_CURRENT_ROOT_KEY)
            .map_err(storage_error_to_ledger)?
        {
            return PrivacyTreeRoot::decode_value(&bytes);
        }
        let commitments = self.privacy_commitments_by_position()?;
        Ok(PrivacyTreeRoot::new(
            commitments.len() as u64,
            privacy_merkle_root_from_commitments(commitments.values().copied()),
        ))
    }

    pub fn privacy_witness(&self, commitment: &NulsHash) -> Result<Option<PrivacyWitness>> {
        let Some(record) = self.privacy_commitment(commitment)? else {
            return Ok(None);
        };
        let commitments = self.privacy_commitments_by_position()?;
        let Some(stored_commitment) = commitments.get(&record.position) else {
            return Err(LedgerError::Privacy(
                "privacy commitment position index is missing".to_owned(),
            ));
        };
        if stored_commitment != commitment {
            return Err(LedgerError::Privacy(
                "privacy commitment position index mismatch".to_owned(),
            ));
        }
        let leaves = contiguous_privacy_commitments(&commitments)?;
        let root = privacy_merkle_root_from_commitments(leaves.iter().copied());
        let path = privacy_merkle_witness_path(&leaves, record.position as usize)?;
        Ok(Some(PrivacyWitness {
            commitment: *commitment,
            position: record.position,
            leaf_count: leaves.len() as u64,
            root,
            path,
        }))
    }

    pub fn formal_privacy_tree_root(&self) -> Result<FormalPrivacyTreeRoot> {
        self.validate_formal_privacy_profile()?;
        let leaves = self.formal_privacy_leaves(&PrivacyStateUpdates::new(
            self.load_privacy_next_position()?,
        ))?;
        Ok(FormalPrivacyTreeRoot {
            profile: FORMAL_PRIVACY_TREE_PROFILE,
            leaf_count: leaves.len() as u64,
            root: privacy_circuit_merkle_root_from_commitments(leaves),
        })
    }

    pub fn formal_privacy_witness(
        &self,
        commitment: &NulsHash,
    ) -> Result<Option<FormalPrivacyWitness>> {
        self.validate_formal_privacy_profile()?;
        let Some(record) = self.privacy_commitment(commitment)? else {
            return Ok(None);
        };
        let leaves = self.formal_privacy_leaves(&PrivacyStateUpdates::new(
            self.load_privacy_next_position()?,
        ))?;
        if leaves.get(record.position as usize) != Some(commitment) {
            return Err(LedgerError::Privacy(
                "formal commitment position mismatch".to_owned(),
            ));
        }
        let path = nuls_transaction::privacy_circuit_merkle_path_from_commitments(
            &leaves,
            record.position as usize,
        )
        .map_err(|e| LedgerError::Privacy(e.to_string()))?;
        Ok(Some(FormalPrivacyWitness {
            profile: FORMAL_PRIVACY_TREE_PROFILE,
            commitment: *commitment,
            position: record.position,
            leaf_count: leaves.len() as u64,
            root: privacy_circuit_merkle_root_from_commitments(leaves),
            path,
        }))
    }

    /// Read-only startup/profile check. A known circuit version and VK hash
    /// must accompany existing formal state. Historical unmarked privacy
    /// databases require a new genesis or an explicit reviewed offline
    /// migration; they are never silently reinterpreted under the current VK.
    pub fn validate_formal_privacy_profile(&self) -> Result<()> {
        self.check_formal_privacy_profile(&PrivacyStateUpdates::new(
            self.load_privacy_next_position()?,
        ))
    }

    fn formal_profile_marker() -> Vec<u8> {
        formal_privacy_profile_marker_value()
    }

    fn check_formal_privacy_profile(&self, updates: &PrivacyStateUpdates) -> Result<()> {
        let marker = if let Some(value) = updates.puts.get(PRIVACY_FORMAL_PROFILE_KEY) {
            Some(value.clone())
        } else if updates
            .deletes
            .iter()
            .any(|key| key == PRIVACY_FORMAL_PROFILE_KEY)
        {
            None
        } else {
            self.engine
                .get(LEDGER_STATE_CF, PRIVACY_FORMAL_PROFILE_KEY)
                .map_err(storage_error_to_ledger)?
        };
        if let Some(marker) = marker {
            if marker != Self::formal_profile_marker() {
                return Err(LedgerError::Privacy("formal privacy profile/VK mismatch; use a new genesis or reviewed offline migration".to_owned()));
            }
            return Ok(());
        }
        let mut has_state = updates.next_position != 0;
        for prefix in [
            PRIVACY_COMMITMENT_PREFIX,
            PRIVACY_POSITION_PREFIX,
            PRIVACY_NULLIFIER_PREFIX,
        ] {
            has_state |= self
                .engine
                .iterator(LEDGER_STATE_CF, prefix)
                .any(|(key, _)| !updates.deletes.contains(&key));
            has_state |= updates.puts.keys().any(|key| key.starts_with(prefix));
        }
        for key in [
            PRIVACY_CURRENT_ROOT_KEY,
            PRIVACY_NATIVE_ASSET_TOTAL_KEY,
            PRIVACY_NEXT_POSITION_KEY,
            PRIVACY_FORMAL_ANCHORS_KEY,
            PRIVACY_FORMAL_INITIAL_STATE_KEY,
        ] {
            has_state |= updates.puts.contains_key(key)
                || (!updates.deletes.iter().any(|deleted| deleted == key)
                    && self
                        .engine
                        .get(LEDGER_STATE_CF, key)
                        .map_err(storage_error_to_ledger)?
                        .is_some());
        }
        if has_state {
            return Err(LedgerError::Privacy("unversioned privacy state is not admitted by NSP3; use a new genesis or reviewed offline migration before enabling formal privacy".to_owned()));
        }
        Ok(())
    }

    fn ensure_formal_privacy_profile(
        &self,
        updates: &mut PrivacyStateUpdates,
        source_tx: NulsHash,
    ) -> Result<()> {
        self.check_formal_privacy_profile(updates)?;
        if updates.next_position == 0
            && !updates.puts.contains_key(PRIVACY_FORMAL_INITIAL_STATE_KEY)
            && self
                .engine
                .get(LEDGER_STATE_CF, PRIVACY_FORMAL_INITIAL_STATE_KEY)
                .map_err(storage_error_to_ledger)?
                .is_none()
        {
            // Preserve whether genesis already explicitly selected this profile,
            // including any empty-tree metadata, for exact first-tx rollback.
            let mut original = source_tx.to_bytes();
            for key in FORMAL_INITIAL_METADATA_KEYS {
                let value = if let Some(value) = updates.puts.get(key) {
                    Some(value.clone())
                } else if updates.deletes.iter().any(|deleted| deleted == key) {
                    None
                } else {
                    self.engine
                        .get(LEDGER_STATE_CF, key)
                        .map_err(storage_error_to_ledger)?
                };
                if let Some(value) = value {
                    if value.len() > 16 * 1024 {
                        return Err(LedgerError::Privacy(
                            "formal initialization metadata exceeds its bound".to_owned(),
                        ));
                    }
                    original.push(1);
                    write_var_bytes(&mut original, &value);
                } else {
                    original.push(0);
                }
            }
            updates.put(PRIVACY_FORMAL_INITIAL_STATE_KEY.to_vec(), original);
        }
        updates.put(
            PRIVACY_FORMAL_PROFILE_KEY.to_vec(),
            Self::formal_profile_marker(),
        );
        Ok(())
    }

    fn restore_formal_initial_metadata(
        &self,
        updates: &mut PrivacyStateUpdates,
        source_tx: NulsHash,
    ) -> Result<()> {
        let original = updates
            .puts
            .get(PRIVACY_FORMAL_INITIAL_STATE_KEY)
            .cloned()
            .or(self
                .engine
                .get(LEDGER_STATE_CF, PRIVACY_FORMAL_INITIAL_STATE_KEY)
                .map_err(storage_error_to_ledger)?)
            .ok_or_else(|| {
                LedgerError::Privacy(
                    "missing formal profile initialization rollback record".to_owned(),
                )
            })?;
        let mut reader = NulsReader::new(&original);
        if NulsHash::decode(&mut reader)? != source_tx {
            return Err(LedgerError::Privacy(
                "formal profile initialization rollback source mismatch".to_owned(),
            ));
        }
        for key in FORMAL_INITIAL_METADATA_KEYS {
            match u8::decode(&mut reader)? {
                0 => updates.delete(key.to_vec()),
                1 => updates.put(key.to_vec(), reader.read_var_bytes(16 * 1024)?),
                _ => {
                    return Err(LedgerError::Privacy(
                        "invalid formal profile rollback metadata".to_owned(),
                    ))
                }
            }
        }
        if !reader.is_finished() {
            return Err(LedgerError::Privacy(
                "trailing formal profile rollback metadata".to_owned(),
            ));
        }
        updates.delete(PRIVACY_FORMAL_INITIAL_STATE_KEY.to_vec());
        Ok(())
    }

    pub fn scan_privacy_notes_by_viewing_key(
        &self,
        viewing_key: &[u8],
        limit: usize,
        cursor: Option<u64>,
    ) -> Result<(Vec<PrivacyScanMatch>, Option<u64>)> {
        if viewing_key.is_empty() {
            return Err(LedgerError::Privacy(
                "viewing key must not be empty".to_owned(),
            ));
        }
        let limit = limit.max(1);
        let start_position = cursor.unwrap_or(0);
        let commitments = self.privacy_commitments_by_position()?;
        let mut matches = Vec::new();
        let mut next_cursor = None;
        for (position, commitment) in commitments {
            if position < start_position {
                continue;
            }
            if matches.len() >= limit {
                next_cursor = Some(position);
                break;
            }
            let Some(record) = self.privacy_commitment(&commitment)? else {
                return Err(LedgerError::Privacy(
                    "privacy commitment record is missing".to_owned(),
                ));
            };
            let matches_viewing_key = decode_viewing_key_note(&record.encrypted_note)
                .is_some_and(|note| note.matches_viewing_key(viewing_key))
                || decode_viewing_key_note_v2(&record.encrypted_note)
                    .is_some_and(|note| note.matches_viewing_key(viewing_key));
            if matches_viewing_key {
                matches.push(PrivacyScanMatch {
                    commitment,
                    position,
                    tx_hash: record.tx_hash,
                    encrypted_note: record.encrypted_note,
                });
            }
        }
        Ok((matches, next_cursor))
    }

    /// Local trusted-wallet scan for NVK3 and historical NVK2 notes. Never
    /// expose viewing secrets through a public RPC. Work is bounded per page.
    pub fn scan_privacy_notes_with_viewing_secret(
        &self,
        registry: &CryptoRegistry,
        public_key: &[u8],
        secret_key: &nuls_crypto::KemSecretKey,
        aad: &[u8],
        limit: usize,
        cursor: Option<u64>,
    ) -> Result<(Vec<PrivacyScanMatch>, Option<u64>)> {
        let limit = limit.clamp(1, 100);
        let end = self.load_privacy_next_position()?;
        let start = cursor.unwrap_or(0).min(end);
        let stop = start.saturating_add(256).min(end);
        let mut matches = Vec::new();
        let mut next = start;
        for position in start..stop {
            if matches.len() >= limit {
                break;
            }
            next = position + 1;
            let value = self
                .engine
                .get(LEDGER_STATE_CF, &privacy_position_key(position))
                .map_err(storage_error_to_ledger)?
                .ok_or_else(|| {
                    LedgerError::Privacy(
                        "missing note position during secret scan; migrate legacy index explicitly"
                            .to_owned(),
                    )
                })?;
            let commitment = privacy_commitment_from_position_value(&value)?;
            let record = self.privacy_commitment(&commitment)?.ok_or_else(|| {
                LedgerError::Privacy("missing note during secret scan".to_owned())
            })?;
            let Ok(note) = nuls_transaction::PrivacyNoteV2::decrypt(
                registry,
                public_key,
                secret_key,
                &record.encrypted_note,
                aad,
            ) else {
                continue;
            };
            if note.recipient_viewing_key != public_key {
                continue;
            }
            let formal = nuls_transaction::privacy_circuit_note_commitment(&note).ok();
            if formal != Some(commitment) && note.commitment() != commitment {
                continue;
            }
            matches.push(PrivacyScanMatch {
                commitment,
                position,
                tx_hash: record.tx_hash,
                encrypted_note: record.encrypted_note,
            });
        }
        Ok((matches, (next < end).then_some(next)))
    }

    pub fn nonce(&self, address: &Address) -> Result<Option<u64>> {
        Ok(self.load_account(address)?.map(|state| state.nonce))
    }

    fn multisig_account_state_key(address: &Address) -> Vec<u8> {
        let mut key = MULTISIG_ACCOUNT_STATE_PREFIX.to_vec();
        key.extend_from_slice(address.as_bytes());
        key
    }

    fn load_multisig_account_record(
        &self,
        address: &Address,
    ) -> Result<Option<MultiSigAccountRecord>> {
        let key = Self::multisig_account_state_key(address);
        self.engine
            .get(LEDGER_STATE_CF, &key)
            .map_err(storage_error_to_ledger)?
            .map(|value| MultiSigAccountRecord::decode_value(&value))
            .transpose()
    }

    fn ensure_multisig_account_record(
        &self,
        transaction: &Transaction,
        updates: &mut MultiSigStateUpdates,
    ) -> Result<()> {
        if !transaction.is_multisig_sender() {
            return Ok(());
        }
        let sender = transaction
            .primary_sender()
            .map_err(|err| LedgerError::Transaction(err.to_string()))?;
        let descriptor = transaction
            .multisig_data()
            .map_err(|err| LedgerError::Transaction(err.to_string()))?
            .ok_or_else(|| LedgerError::Transaction("missing multisig descriptor".to_owned()))?;
        let key = Self::multisig_account_state_key(&sender);
        let expected = if let Some(value) = updates.get(&key) {
            value
                .as_ref()
                .map(|value| MultiSigAccountRecord::decode_value(value))
                .transpose()?
        } else {
            self.load_multisig_account_record(&sender)?
        };
        if let Some(record) = expected {
            if record.descriptor != descriptor {
                return Err(LedgerError::Transaction(
                    "multisig descriptor does not match immutable account state".to_owned(),
                ));
            }
            return Ok(());
        }

        let record = MultiSigAccountRecord {
            descriptor,
            created_by: transaction.hash(),
        };
        updates.insert(key, Some(record.encode_value()));
        Ok(())
    }

    fn rollback_multisig_account_record(
        &self,
        transaction: &Transaction,
        updates: &mut MultiSigStateUpdates,
    ) -> Result<()> {
        if !transaction.is_multisig_sender() {
            return Ok(());
        }
        let sender = transaction
            .primary_sender()
            .map_err(|err| LedgerError::Transaction(err.to_string()))?;
        let descriptor = transaction
            .multisig_data()
            .map_err(|err| LedgerError::Transaction(err.to_string()))?
            .ok_or_else(|| LedgerError::Transaction("missing multisig descriptor".to_owned()))?;
        let key = Self::multisig_account_state_key(&sender);
        let record = if let Some(value) = updates.get(&key) {
            value
                .as_ref()
                .map(|value| MultiSigAccountRecord::decode_value(value))
                .transpose()?
        } else {
            self.load_multisig_account_record(&sender)?
        }
        .ok_or_else(|| {
            LedgerError::Transaction("multisig account state is missing during rollback".to_owned())
        })?;
        if record.descriptor != descriptor {
            return Err(LedgerError::Transaction(
                "multisig descriptor does not match immutable account state".to_owned(),
            ));
        }
        if record.created_by == transaction.hash() {
            updates.insert(key, None);
        }
        Ok(())
    }

    pub fn synchronize_evm_eoa_states(&self, eoa_states: &[EvmEoaState]) -> Result<NulsHash>
    where
        C: Clone,
    {
        if eoa_states.is_empty() {
            return self.state_root();
        }
        let mut states = BTreeMap::<Vec<u8>, AccountState>::new();
        for eoa_state in eoa_states {
            if !matches!(
                eoa_state.address.address_type(),
                AddressType::External | AddressType::MultiSig
            ) {
                return Err(LedgerError::Transaction(
                    "EVM EOA settlement requires an external or multisig address".to_owned(),
                ));
            }
            let key = account_key(&eoa_state.address);
            if !states.contains_key(&key) {
                let account = self
                    .load_account(&eoa_state.address)?
                    .unwrap_or_else(|| AccountState::new(eoa_state.address));
                states.insert(key.clone(), account);
            }
            let account = states
                .get_mut(&key)
                .expect("EVM EOA account was inserted into settlement map");
            account.balance = eoa_state.balance;
            account.nonce = eoa_state.nonce;
        }
        self.write_states_privacy_and_commit(
            &states,
            &BTreeMap::new(),
            &AccountCreationUpdates::new(),
            &PrivacyStateUpdates::new(self.load_privacy_next_position()?),
            &BTreeMap::new(),
            &AiEnergyStateUpdates::new(),
        )
    }

    pub fn state_root(&self) -> Result<NulsHash> {
        let commitment = self
            .commitment
            .lock()
            .map_err(|_| LedgerError::Storage(StorageError::LockPoisoned.to_string()))?;
        Ok(commitment.root())
    }

    /// Advances the persisted reorg floor from an authenticated finalized
    /// height. Reward-release history at or below the floor becomes
    /// irreversibly prunable, and rollback APIs reject those heights before
    /// they inspect or mutate account state.
    pub fn finalize_through(&self, finalized_height: u64) -> Result<NulsHash>
    where
        C: Clone,
    {
        let reorg_floor = finalized_height.saturating_sub(MAX_LEDGER_REORG_HORIZON_BLOCKS);
        let current_floor = self.reorg_floor()?;
        if reorg_floor <= current_floor {
            return self.state_root();
        }

        let mut mutations = Vec::new();
        for (key, value) in self.engine.iterator(LEDGER_STATE_CF, b"") {
            if key.len() != ADDRESS_LENGTH {
                continue;
            }
            let Ok(address) = Address::try_from_slice(&key) else {
                continue;
            };
            let mut state = AccountState::decode_value(&value)?;
            if state.address != address {
                return Err(LedgerError::Transaction(
                    "account state address does not match its storage key".to_owned(),
                ));
            }
            if state.prune_rewards_released_through(reorg_floor) {
                mutations.push((key, Some(state.encode_value())));
            }
        }
        let mut floor_value = Vec::new();
        reorg_floor.encode(&mut floor_value);
        mutations.push((LEDGER_REORG_FLOOR_KEY.to_vec(), Some(floor_value)));
        self.write_mutations_and_commit(mutations)
    }

    pub fn export_state_chunk(
        &self,
        start_after: Option<&[u8]>,
        max_items: usize,
    ) -> Result<StateChunk> {
        let snapshot = self
            .engine
            .create_snapshot()
            .map_err(storage_error_to_ledger)?;
        let mut items = snapshot
            .iterator(LEDGER_STATE_CF, b"")
            .filter(|(key, _)| match start_after {
                Some(cursor) => key.as_slice() > cursor,
                None => true,
            })
            .collect::<Vec<_>>();
        items.sort_by(|a, b| a.0.cmp(&b.0));

        let mut selected = Vec::new();
        let mut iter = items.into_iter();
        for _ in 0..max_items {
            if let Some(item) = iter.next() {
                selected.push(item);
            } else {
                break;
            }
        }
        let has_more = iter.next().is_some();

        let commitment = self
            .commitment
            .lock()
            .map_err(|_| LedgerError::Storage(StorageError::LockPoisoned.to_string()))?;
        let state_root = commitment.root();
        let mut entries = Vec::with_capacity(selected.len());
        for (key, value) in selected {
            let proof = commitment
                .get_proof(&key)
                .map_err(storage_error_to_ledger)?;
            let verified = C::verify_proof(&state_root, &key, &value, &proof)
                .map_err(storage_error_to_ledger)?;
            if !verified {
                return Err(LedgerError::StateProofVerificationFailed);
            }
            entries.push(StateChunkEntry { key, value, proof });
        }
        let next_key = if has_more {
            entries.last().map(|entry| entry.key.clone())
        } else {
            None
        };

        Ok(StateChunk {
            state_root,
            entries,
            next_key,
        })
    }

    pub fn materialize_finalized_snapshot(
        &self,
        height: u64,
        block_hash: NulsHash,
        max_chunk_items: usize,
        max_chunk_bytes: u32,
        finalized: bool,
    ) -> Result<HistoricalSnapshotManifest> {
        if max_chunk_items == 0 {
            return Err(LedgerError::Storage(
                "snapshot chunk item limit must be positive".to_owned(),
            ));
        }
        let state_root = self.state_root()?;
        let mut cursor = None;
        let mut chunks = Vec::new();
        loop {
            let exported = self.export_state_chunk(cursor.as_deref(), max_chunk_items)?;
            if exported.entries.is_empty() {
                break;
            }
            let index = u32::try_from(chunks.len())
                .map_err(|_| LedgerError::Storage("snapshot has too many chunks".to_owned()))?;
            let proof_entries = exported
                .entries
                .first()
                .map(|entry| entry.proof.entries().to_vec())
                .unwrap_or_default();
            chunks.push(HistoricalSnapshotChunk {
                index,
                entries: exported
                    .entries
                    .into_iter()
                    .map(|entry| (entry.key, entry.value))
                    .collect(),
                proof_entries,
            });
            cursor = exported.next_key;
            if cursor.is_none() {
                break;
            }
        }
        if chunks.is_empty() {
            chunks.push(HistoricalSnapshotChunk {
                index: 0,
                entries: Vec::new(),
                proof_entries: Vec::new(),
            });
        }
        let chunk_count = u32::try_from(chunks.len())
            .map_err(|_| LedgerError::Storage("snapshot has too many chunks".to_owned()))?;
        let manifest = HistoricalSnapshotManifest {
            version: SNAPSHOT_MANIFEST_VERSION,
            height,
            block_hash,
            state_root,
            chunk_count,
            max_chunk_bytes,
        };
        HistoricalSnapshotStore::new(Arc::clone(&self.engine))
            .materialize_finalized(&manifest, &chunks, finalized)
            .map_err(storage_error_to_ledger)?;
        Ok(manifest)
    }

    pub fn apply_state_chunk(&self, chunk: &StateChunk) -> Result<NulsHash>
    where
        C: Clone,
    {
        for entry in &chunk.entries {
            let verified =
                C::verify_proof(&chunk.state_root, &entry.key, &entry.value, &entry.proof)
                    .map_err(storage_error_to_ledger)?;
            if !verified {
                return Err(LedgerError::StateProofVerificationFailed);
            }
        }

        self.write_mutations_and_commit(
            chunk
                .entries
                .iter()
                .map(|entry| (entry.key.clone(), Some(entry.value.clone())))
                .collect(),
        )
    }

    pub fn verify_coin_data(&self, transaction: &Transaction) -> Result<()> {
        if self
            .privacy_policy
            .spend_output_v1_verifying_key_hash
            .is_some()
        {
            self.validate_formal_privacy_profile()?;
        }
        let mut states = self.load_transaction_states(transaction)?;
        let mut privacy_updates = PrivacyStateUpdates::new(self.load_privacy_next_position()?);
        let mut ai_energy_updates = AiEnergyStateUpdates::new();
        match transaction.tx_type {
            TxType::RegisterAgent
            | TxType::Delegate
            | TxType::CancelDelegate
            | TxType::StopAgent
            | TxType::AppendDeposit
            | TxType::ReduceDeposit
            | TxType::YellowCard
            | TxType::RedCard => {
                let height = self.poc_execution_height(0, false)?;
                self.poc_begin_staged(height, &mut states, &mut privacy_updates)?;
                self.apply_poc_transaction(transaction, height, &mut states, &mut privacy_updates)?;
            }
            TxType::CoinBase => {
                let block_height = transaction
                    .coinbase_height()
                    .map_err(|err| LedgerError::Transaction(err.to_string()))?;
                Self::apply_coinbase_to_states(transaction, &mut states, block_height)?
            }
            TxType::Transfer
            | TxType::CreateContract
            | TxType::CallContract
            | TxType::DeleteContract => {
                Self::apply_verified_transfer_to_states(transaction, &mut states)?
            }
            TxType::BurnForEnergy => {
                transaction
                    .validate_basic()
                    .map_err(|err| LedgerError::Transaction(err.to_string()))?;
                self.load_missing_burn_for_energy_state(
                    transaction,
                    &mut states,
                    &mut ai_energy_updates,
                )?;
                Self::apply_verified_burn_for_energy_to_states(
                    transaction,
                    &mut states,
                    &mut ai_energy_updates,
                )?;
                self.update_ai_rental_grants(transaction, 0, &mut states, &mut privacy_updates)?;
            }
            TxType::RegisterModel
            | TxType::UnregisterModel
            | TxType::StakeForEnergy
            | TxType::UnstakeEnergy
            | TxType::ClaimEnergy
            | TxType::EnergyConsumption
            | TxType::DelegateEnergy
            | TxType::ReclaimEnergyDelegation
            | TxType::PlaceRentalOrder
            | TxType::CancelRentalOrder
            | TxType::MatchRentalOrder
            | TxType::SettleEnergyRental
            | TxType::ServiceEpochTransition => {
                transaction
                    .validate_basic()
                    .map_err(|err| LedgerError::Transaction(err.to_string()))?;
                if !is_ai_service_system_transaction(transaction.tx_type) {
                    self.load_missing_transfer_states(
                        transaction,
                        &mut states,
                        None,
                        &mut AccountCreationUpdates::new(),
                    )?;
                }
                self.apply_ai_service_to_states(transaction, 0, &mut states, &mut privacy_updates)?;
            }
            TxType::ShieldTransfer | TxType::ShieldedTransfer | TxType::UnshieldTransfer => self
                .apply_verified_privacy_to_states(
                    transaction,
                    &mut states,
                    &mut privacy_updates,
                    0,
                )?,
            TxType::RegisterAiMiner | TxType::StopAiMiner | TxType::SubmitComputeProof => {
                Self::apply_verified_aipow_consensus_to_states(transaction, &mut states)?
            }
            TxType::EpochTransition | TxType::SlashMiner => {
                Self::apply_aipow_system_to_states(transaction, &mut states)?
            }
        }
        Ok(())
    }

    pub fn apply_transfer_with_registry(
        &self,
        transaction: &Transaction,
        registry: &CryptoRegistry,
    ) -> Result<NulsHash>
    where
        C: Clone,
    {
        self.commit_block_txs_with_registry(std::slice::from_ref(transaction), registry)
    }

    pub fn commit_block_txs_with_registry(
        &self,
        transactions: &[Transaction],
        registry: &CryptoRegistry,
    ) -> Result<NulsHash>
    where
        C: Clone,
    {
        let block_height = Self::execution_height_from_transactions(0, transactions)?;
        self.commit_block_txs_at_height_with_registry(block_height, transactions, registry)
    }

    pub fn commit_block_txs_at_height_with_registry(
        &self,
        block_height: u64,
        transactions: &[Transaction],
        registry: &CryptoRegistry,
    ) -> Result<NulsHash>
    where
        C: Clone,
    {
        let _execution = self
            .execution_lock
            .lock()
            .map_err(|_| LedgerError::Transaction("execution lock poisoned".into()))?;
        let block_height = self.poc_execution_height(block_height, false)?;
        if self
            .privacy_policy
            .spend_output_v1_verifying_key_hash
            .is_some()
        {
            self.validate_formal_privacy_profile()?;
        }
        let mut states = BTreeMap::<Vec<u8>, AccountState>::new();
        let mut privacy_updates = PrivacyStateUpdates::new(self.load_privacy_next_position()?);
        let mut ai_energy_updates = AiEnergyStateUpdates::new();
        let mut account_creation_updates = AccountCreationUpdates::new();
        let mut multisig_updates = MultiSigStateUpdates::new();
        self.poc_begin_staged(block_height, &mut states, &mut privacy_updates)?;

        for transaction in transactions {
            match transaction.tx_type {
                TxType::RegisterAgent
                | TxType::Delegate
                | TxType::CancelDelegate
                | TxType::StopAgent
                | TxType::AppendDeposit
                | TxType::ReduceDeposit
                | TxType::YellowCard
                | TxType::RedCard => {
                    transaction
                        .verify_authorization_with_registry(registry)
                        .map_err(|err| LedgerError::Transaction(err.to_string()))?;
                    self.apply_poc_transaction(
                        transaction,
                        block_height,
                        &mut states,
                        &mut privacy_updates,
                    )?;
                }
                TxType::CoinBase => {
                    transaction
                        .validate_basic()
                        .map_err(|err| LedgerError::Transaction(err.to_string()))?;
                    self.load_missing_coinbase_states(transaction, &mut states)?;
                    Self::release_matured_coinbase_rewards(&mut states, block_height, transaction)?;
                    Self::apply_coinbase_to_states(transaction, &mut states, block_height)?;
                }
                TxType::Transfer
                | TxType::CreateContract
                | TxType::CallContract
                | TxType::DeleteContract => {
                    transaction
                        .verify_authorization_with_registry(registry)
                        .map_err(|err| LedgerError::Transaction(err.to_string()))?;
                    self.ensure_multisig_account_record(transaction, &mut multisig_updates)?;
                    self.load_missing_transfer_states(
                        transaction,
                        &mut states,
                        Some(block_height),
                        &mut account_creation_updates,
                    )?;
                    Self::release_matured_coinbase_rewards(&mut states, block_height, transaction)?;
                    Self::apply_verified_transfer_to_states(transaction, &mut states)?;
                }
                TxType::BurnForEnergy => {
                    transaction
                        .verify_authorization_with_registry(registry)
                        .map_err(|err| LedgerError::Transaction(err.to_string()))?;
                    self.load_missing_burn_for_energy_state(
                        transaction,
                        &mut states,
                        &mut ai_energy_updates,
                    )?;
                    Self::release_matured_coinbase_rewards(&mut states, block_height, transaction)?;
                    Self::apply_verified_burn_for_energy_to_states(
                        transaction,
                        &mut states,
                        &mut ai_energy_updates,
                    )?;
                    self.update_ai_rental_grants(
                        transaction,
                        block_height,
                        &mut states,
                        &mut privacy_updates,
                    )?;
                }
                TxType::RegisterModel
                | TxType::UnregisterModel
                | TxType::StakeForEnergy
                | TxType::UnstakeEnergy
                | TxType::ClaimEnergy
                | TxType::EnergyConsumption
                | TxType::DelegateEnergy
                | TxType::ReclaimEnergyDelegation
                | TxType::PlaceRentalOrder
                | TxType::CancelRentalOrder
                | TxType::MatchRentalOrder
                | TxType::SettleEnergyRental
                | TxType::ServiceEpochTransition => {
                    transaction
                        .verify_authorization_with_registry(registry)
                        .map_err(|err| LedgerError::Transaction(err.to_string()))?;
                    if !is_ai_service_system_transaction(transaction.tx_type) {
                        self.load_missing_transfer_states(
                            transaction,
                            &mut states,
                            Some(block_height),
                            &mut account_creation_updates,
                        )?;
                        Self::release_matured_coinbase_rewards(
                            &mut states,
                            block_height,
                            transaction,
                        )?;
                    }
                    self.apply_ai_service_to_states(
                        transaction,
                        block_height,
                        &mut states,
                        &mut privacy_updates,
                    )?;
                }
                TxType::ShieldTransfer | TxType::ShieldedTransfer | TxType::UnshieldTransfer => {
                    verify_privacy_authorization_for_ledger(
                        transaction,
                        registry,
                        &self.privacy_policy,
                    )
                    .map_err(|err| LedgerError::Transaction(err.to_string()))?;
                    self.load_missing_privacy_states(transaction, &mut states)?;
                    Self::release_matured_coinbase_rewards(&mut states, block_height, transaction)?;
                    self.apply_verified_privacy_to_states(
                        transaction,
                        &mut states,
                        &mut privacy_updates,
                        block_height,
                    )?;
                }
                TxType::RegisterAiMiner | TxType::StopAiMiner | TxType::SubmitComputeProof => {
                    transaction
                        .verify_signature_with_registry(registry)
                        .map_err(|err| LedgerError::Transaction(err.to_string()))?;
                    self.load_missing_aipow_consensus_states(transaction, &mut states)?;
                    Self::release_matured_coinbase_rewards(&mut states, block_height, transaction)?;
                    Self::apply_verified_aipow_consensus_to_states(transaction, &mut states)?;
                }
                TxType::EpochTransition | TxType::SlashMiner => {
                    transaction
                        .validate_basic()
                        .map_err(|err| LedgerError::Transaction(err.to_string()))?;
                    self.load_missing_aipow_consensus_states(transaction, &mut states)?;
                    Self::release_matured_coinbase_rewards(&mut states, block_height, transaction)?;
                    Self::apply_aipow_system_to_states(transaction, &mut states)?;
                }
            }
        }

        self.write_states_privacy_and_commit(
            &states,
            &BTreeMap::new(),
            &account_creation_updates,
            &privacy_updates,
            &multisig_updates,
            &ai_energy_updates,
        )
    }

    pub fn rollback_block_txs_with_registry(
        &self,
        transactions: &[Transaction],
        registry: &CryptoRegistry,
    ) -> Result<NulsHash>
    where
        C: Clone,
    {
        let block_height = Self::execution_height_from_transactions(0, transactions)?;
        self.rollback_block_txs_at_height_with_registry(block_height, transactions, registry)
    }

    pub fn rollback_block_txs_at_height_with_registry(
        &self,
        block_height: u64,
        transactions: &[Transaction],
        registry: &CryptoRegistry,
    ) -> Result<NulsHash>
    where
        C: Clone,
    {
        let _execution = self
            .execution_lock
            .lock()
            .map_err(|_| LedgerError::Transaction("execution lock poisoned".into()))?;
        let block_height = self.poc_execution_height(block_height, true)?;
        if self
            .privacy_policy
            .spend_output_v1_verifying_key_hash
            .is_some()
        {
            self.validate_formal_privacy_profile()?;
        }
        self.ensure_rollback_height_allowed(block_height)?;
        let mut states = BTreeMap::<Vec<u8>, AccountState>::new();
        let mut privacy_updates = PrivacyStateUpdates::new(self.load_privacy_next_position()?);
        let mut ai_energy_updates = AiEnergyStateUpdates::new();
        let mut account_creation_updates = AccountCreationUpdates::new();
        let mut account_deletes = BTreeMap::<Vec<u8>, ()>::new();
        let mut multisig_updates = MultiSigStateUpdates::new();

        for transaction in transactions.iter().rev() {
            match transaction.tx_type {
                TxType::RegisterAgent
                | TxType::Delegate
                | TxType::CancelDelegate
                | TxType::StopAgent
                | TxType::AppendDeposit
                | TxType::ReduceDeposit
                | TxType::YellowCard
                | TxType::RedCard => {
                    transaction
                        .verify_authorization_with_registry(registry)
                        .map_err(|err| LedgerError::Transaction(err.to_string()))?;
                    self.rollback_poc_transaction(
                        transaction,
                        block_height,
                        &mut states,
                        &mut account_deletes,
                        &mut privacy_updates,
                    )?;
                }
                TxType::CoinBase => {
                    transaction
                        .validate_basic()
                        .map_err(|err| LedgerError::Transaction(err.to_string()))?;
                    self.load_missing_existing_coinbase_states(transaction, &mut states)?;
                    Self::rollback_coinbase_from_states(transaction, &mut states, block_height)?;
                }
                TxType::Transfer
                | TxType::CreateContract
                | TxType::CallContract
                | TxType::DeleteContract => {
                    transaction
                        .verify_authorization_with_registry(registry)
                        .map_err(|err| LedgerError::Transaction(err.to_string()))?;
                    self.rollback_multisig_account_record(transaction, &mut multisig_updates)?;
                    self.load_missing_transfer_states(
                        transaction,
                        &mut states,
                        None,
                        &mut account_creation_updates,
                    )?;
                    Self::rollback_verified_transfer_from_states(transaction, &mut states)?;
                    self.mark_rolled_back_created_recipient(
                        transaction,
                        block_height,
                        &states,
                        &mut account_deletes,
                        &mut account_creation_updates,
                    )?;
                }
                TxType::BurnForEnergy => {
                    transaction
                        .verify_authorization_with_registry(registry)
                        .map_err(|err| LedgerError::Transaction(err.to_string()))?;
                    self.load_missing_burn_for_energy_state(
                        transaction,
                        &mut states,
                        &mut ai_energy_updates,
                    )?;
                    Self::rollback_verified_burn_for_energy_from_states(
                        transaction,
                        &mut states,
                        &mut ai_energy_updates,
                    )?;
                    self.rollback_ai_rental_grants(
                        transaction,
                        block_height,
                        &mut states,
                        &mut account_deletes,
                        &mut privacy_updates,
                    )?;
                }
                TxType::RegisterModel
                | TxType::UnregisterModel
                | TxType::StakeForEnergy
                | TxType::UnstakeEnergy
                | TxType::ClaimEnergy
                | TxType::EnergyConsumption
                | TxType::DelegateEnergy
                | TxType::ReclaimEnergyDelegation
                | TxType::PlaceRentalOrder
                | TxType::CancelRentalOrder
                | TxType::MatchRentalOrder
                | TxType::SettleEnergyRental
                | TxType::ServiceEpochTransition => {
                    transaction
                        .verify_authorization_with_registry(registry)
                        .map_err(|err| LedgerError::Transaction(err.to_string()))?;
                    if !is_ai_service_system_transaction(transaction.tx_type) {
                        self.load_missing_transfer_states(
                            transaction,
                            &mut states,
                            None,
                            &mut account_creation_updates,
                        )?;
                    }
                    self.rollback_ai_service_from_states(
                        transaction,
                        block_height,
                        &mut states,
                        &mut account_deletes,
                        &mut privacy_updates,
                    )?;
                }
                TxType::ShieldTransfer | TxType::ShieldedTransfer | TxType::UnshieldTransfer => {
                    verify_privacy_authorization_for_ledger(
                        transaction,
                        registry,
                        &self.privacy_policy,
                    )
                    .map_err(|err| LedgerError::Transaction(err.to_string()))?;
                    self.load_missing_privacy_states(transaction, &mut states)?;
                    self.rollback_verified_privacy_from_states(
                        transaction,
                        &mut states,
                        &mut privacy_updates,
                    )?;
                }
                TxType::RegisterAiMiner | TxType::StopAiMiner | TxType::SubmitComputeProof => {
                    transaction
                        .verify_signature_with_registry(registry)
                        .map_err(|err| LedgerError::Transaction(err.to_string()))?;
                    self.load_missing_aipow_consensus_states(transaction, &mut states)?;
                    Self::rollback_verified_aipow_consensus_from_states(transaction, &mut states)?;
                }
                TxType::EpochTransition | TxType::SlashMiner => {
                    transaction
                        .validate_basic()
                        .map_err(|err| LedgerError::Transaction(err.to_string()))?;
                    self.load_missing_aipow_consensus_states(transaction, &mut states)?;
                    Self::rollback_aipow_system_from_states(transaction, &mut states)?;
                }
            }
        }

        Self::undo_coinbase_rewards_released_at(&mut states, block_height)?;
        self.rollback_poc_maturity(
            block_height,
            &mut states,
            &mut account_deletes,
            &mut privacy_updates,
        )?;

        self.write_states_privacy_and_commit(
            &states,
            &account_deletes,
            &account_creation_updates,
            &privacy_updates,
            &multisig_updates,
            &ai_energy_updates,
        )
    }

    fn execution_height_from_transactions(
        explicit_height: u64,
        transactions: &[Transaction],
    ) -> Result<u64> {
        if explicit_height > 0 {
            return Ok(explicit_height);
        }
        transactions
            .iter()
            .find(|transaction| transaction.tx_type == TxType::CoinBase)
            .map(|transaction| {
                transaction
                    .coinbase_height()
                    .map_err(|err| LedgerError::Transaction(err.to_string()))
            })
            .transpose()
            .map(|height| height.unwrap_or(0))
    }

    fn reorg_floor(&self) -> Result<u64> {
        let Some(value) = self
            .engine
            .get(LEDGER_STATE_CF, LEDGER_REORG_FLOOR_KEY)
            .map_err(storage_error_to_ledger)?
        else {
            return Ok(0);
        };
        let mut reader = NulsReader::new(&value);
        let floor = u64::decode(&mut reader)?;
        if !reader.is_finished() {
            return Err(LedgerError::Transaction(
                "trailing bytes after ledger reorg floor".to_owned(),
            ));
        }
        Ok(floor)
    }

    fn ensure_rollback_height_allowed(&self, block_height: u64) -> Result<()> {
        let reorg_floor = self.reorg_floor()?;
        if reorg_floor > 0 && block_height <= reorg_floor {
            return Err(LedgerError::RollbackPastFinality {
                block_height,
                reorg_floor,
            });
        }
        Ok(())
    }

    fn write_states_privacy_and_commit(
        &self,
        states: &BTreeMap<Vec<u8>, AccountState>,
        account_deletes: &BTreeMap<Vec<u8>, ()>,
        account_creation_updates: &AccountCreationUpdates,
        privacy_updates: &PrivacyStateUpdates,
        multisig_updates: &MultiSigStateUpdates,
        ai_energy_updates: &AiEnergyStateUpdates,
    ) -> Result<NulsHash>
    where
        C: Clone,
    {
        let mut mutations = Vec::new();
        for state in states.values() {
            if !account_deletes.contains_key(&state.key()) {
                mutations.push((state.key(), Some(state.encode_value())));
            }
        }
        for key in account_deletes.keys() {
            mutations.push((key.clone(), None));
        }
        for (key, height) in account_creation_updates {
            match height {
                Some(height) => {
                    let mut value = Vec::new();
                    height.encode(&mut value);
                    mutations.push((key.clone(), Some(value)));
                }
                None => mutations.push((key.clone(), None)),
            }
        }
        for key in &privacy_updates.deletes {
            mutations.push((key.clone(), None));
        }
        for (key, value) in &privacy_updates.puts {
            mutations.push((key.clone(), Some(value.clone())));
        }
        for (key, value) in multisig_updates {
            match value {
                Some(value) => mutations.push((key.clone(), Some(value.clone()))),
                None => mutations.push((key.clone(), None)),
            }
        }
        for (key, state) in ai_energy_updates {
            match state {
                Some(state) => mutations.push((key.clone(), Some(state.encode_value()))),
                None => mutations.push((key.clone(), None)),
            }
        }
        self.write_mutations_and_commit(mutations)
    }

    /// Stages the state commitment before publishing the storage batch. A
    /// failed commitment leaves storage untouched; a failed storage batch
    /// leaves the live commitment untouched. `StorageEngine::write_batch` is
    /// the durability boundary and must apply the supplied operations
    /// atomically.
    fn write_mutations_and_commit(
        &self,
        mutations: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    ) -> Result<NulsHash>
    where
        C: Clone,
    {
        let mut commitment = self
            .commitment
            .lock()
            .map_err(|_| LedgerError::Storage(StorageError::LockPoisoned.to_string()))?;
        let mut staged = commitment.clone();
        for (key, value) in &mutations {
            match value {
                Some(value) => staged.update(key, value).map_err(storage_error_to_ledger)?,
                None => staged.delete(key).map_err(storage_error_to_ledger)?,
            }
        }
        let state_root = staged.commit().map_err(storage_error_to_ledger)?;

        let mut batch = WriteBatch::new();
        for (key, value) in mutations {
            match value {
                Some(value) => batch.put(LEDGER_STATE_CF, key, value),
                None => batch.delete(LEDGER_STATE_CF, key),
            }
        }
        self.engine
            .write_batch(batch)
            .map_err(storage_error_to_ledger)?;
        *commitment = staged;
        Ok(state_root)
    }

    fn load_transaction_states(
        &self,
        transaction: &Transaction,
    ) -> Result<BTreeMap<Vec<u8>, AccountState>> {
        let mut states = BTreeMap::new();
        let mut account_creation_updates = AccountCreationUpdates::new();
        match transaction.tx_type {
            TxType::RegisterAgent
            | TxType::Delegate
            | TxType::CancelDelegate
            | TxType::StopAgent
            | TxType::AppendDeposit
            | TxType::ReduceDeposit
            | TxType::YellowCard
            | TxType::RedCard => {}
            TxType::CoinBase => self.load_missing_coinbase_states(transaction, &mut states)?,
            TxType::Transfer
            | TxType::BurnForEnergy
            | TxType::CreateContract
            | TxType::CallContract
            | TxType::DeleteContract => self.load_missing_transfer_states(
                transaction,
                &mut states,
                None,
                &mut account_creation_updates,
            )?,
            TxType::ShieldTransfer | TxType::ShieldedTransfer | TxType::UnshieldTransfer => {
                self.load_missing_privacy_states(transaction, &mut states)?
            }
            TxType::RegisterAiMiner
            | TxType::StopAiMiner
            | TxType::SubmitComputeProof
            | TxType::EpochTransition
            | TxType::SlashMiner => {
                self.load_missing_aipow_consensus_states(transaction, &mut states)?
            }
            TxType::RegisterModel
            | TxType::UnregisterModel
            | TxType::StakeForEnergy
            | TxType::UnstakeEnergy
            | TxType::ClaimEnergy
            | TxType::EnergyConsumption
            | TxType::DelegateEnergy
            | TxType::ReclaimEnergyDelegation
            | TxType::PlaceRentalOrder
            | TxType::CancelRentalOrder
            | TxType::MatchRentalOrder => self.load_missing_transfer_states(
                transaction,
                &mut states,
                None,
                &mut account_creation_updates,
            )?,
            TxType::SettleEnergyRental | TxType::ServiceEpochTransition => {}
        }
        Ok(states)
    }

    fn load_missing_transfer_states(
        &self,
        transaction: &Transaction,
        states: &mut BTreeMap<Vec<u8>, AccountState>,
        creation_height: Option<u64>,
        creation_updates: &mut AccountCreationUpdates,
    ) -> Result<()> {
        for address in transaction.coin_data.from.iter().map(|coin| coin.address) {
            let key = account_key(&address);
            if let std::collections::btree_map::Entry::Vacant(entry) = states.entry(key) {
                let state = self
                    .load_account(&address)?
                    .ok_or(LedgerError::AccountNotFound)?;
                entry.insert(state);
            }
        }
        for address in transaction.coin_data.to.iter().map(|coin| coin.address) {
            let key = account_key(&address);
            if let std::collections::btree_map::Entry::Vacant(entry) = states.entry(key) {
                let state = match self.load_account(&address)? {
                    Some(state) => state,
                    None => {
                        if let Some(height) = creation_height {
                            creation_updates
                                .insert(account_creation_height_key(&address), Some(height));
                        }
                        AccountState::new(address)
                    }
                };
                entry.insert(state);
            }
        }
        Ok(())
    }

    fn load_missing_burn_for_energy_state(
        &self,
        transaction: &Transaction,
        states: &mut BTreeMap<Vec<u8>, AccountState>,
        ai_energy_updates: &mut AiEnergyStateUpdates,
    ) -> Result<()> {
        let mut account_creation_updates = AccountCreationUpdates::new();
        self.load_missing_transfer_states(
            transaction,
            states,
            None,
            &mut account_creation_updates,
        )?;
        let data = transaction
            .burn_for_energy_data()
            .map_err(|err| LedgerError::Transaction(err.to_string()))?;
        let key = ai_energy_state_key_v1(&data.owner);
        if let std::collections::btree_map::Entry::Vacant(entry) = ai_energy_updates.entry(key) {
            entry.insert(self.ai_energy_state(&data.owner)?);
        }
        Ok(())
    }

    fn load_missing_privacy_states(
        &self,
        transaction: &Transaction,
        states: &mut BTreeMap<Vec<u8>, AccountState>,
    ) -> Result<()> {
        for address in transaction.coin_data.from.iter().map(|coin| coin.address) {
            let key = account_key(&address);
            if let std::collections::btree_map::Entry::Vacant(entry) = states.entry(key) {
                let state = self
                    .load_account(&address)?
                    .ok_or(LedgerError::AccountNotFound)?;
                entry.insert(state);
            }
        }

        for address in transaction.coin_data.to.iter().map(|coin| coin.address) {
            let key = account_key(&address);
            if let std::collections::btree_map::Entry::Vacant(entry) = states.entry(key) {
                let state = self
                    .load_account(&address)?
                    .unwrap_or_else(|| AccountState::new(address));
                entry.insert(state);
            }
        }
        Ok(())
    }

    fn load_missing_coinbase_states(
        &self,
        transaction: &Transaction,
        states: &mut BTreeMap<Vec<u8>, AccountState>,
    ) -> Result<()> {
        for address in transaction.coin_data.to.iter().map(|coin| coin.address) {
            let key = account_key(&address);
            if let std::collections::btree_map::Entry::Vacant(entry) = states.entry(key) {
                let state = self
                    .load_account(&address)?
                    .unwrap_or_else(|| AccountState::new(address));
                entry.insert(state);
            }
        }
        Ok(())
    }

    fn load_missing_aipow_consensus_states(
        &self,
        transaction: &Transaction,
        states: &mut BTreeMap<Vec<u8>, AccountState>,
    ) -> Result<()> {
        for address in transaction.coin_data.from.iter().map(|coin| coin.address) {
            let key = account_key(&address);
            if let std::collections::btree_map::Entry::Vacant(entry) = states.entry(key) {
                let state = self
                    .load_account(&address)?
                    .ok_or(LedgerError::AccountNotFound)?;
                entry.insert(state);
            }
        }
        for address in transaction.coin_data.to.iter().map(|coin| coin.address) {
            let key = account_key(&address);
            if let std::collections::btree_map::Entry::Vacant(entry) = states.entry(key) {
                let state = self
                    .load_account(&address)?
                    .unwrap_or_else(|| AccountState::new(address));
                entry.insert(state);
            }
        }
        Ok(())
    }

    fn load_missing_existing_coinbase_states(
        &self,
        transaction: &Transaction,
        states: &mut BTreeMap<Vec<u8>, AccountState>,
    ) -> Result<()> {
        for address in transaction.coin_data.to.iter().map(|coin| coin.address) {
            let key = account_key(&address);
            if let std::collections::btree_map::Entry::Vacant(entry) = states.entry(key) {
                let state = self
                    .load_account(&address)?
                    .ok_or(LedgerError::AccountNotFound)?;
                entry.insert(state);
            }
        }
        Ok(())
    }

    fn release_matured_coinbase_rewards(
        states: &mut BTreeMap<Vec<u8>, AccountState>,
        block_height: u64,
        transaction: &Transaction,
    ) -> Result<()> {
        // Only this transaction authorizes touching these accounts. In
        // particular, a PoC maturity prelude may preload other accounts;
        // batching must not release extra rewards compared with per-tx replay.
        let addresses = transaction
            .coin_data
            .from
            .iter()
            .map(|coin| coin.address)
            .chain(transaction.coin_data.to.iter().map(|coin| coin.address));
        for address in addresses {
            if let Some(state) = states.get_mut(&account_key(&address)) {
                state.release_matured_coinbase_rewards(block_height)?;
            }
        }
        Ok(())
    }

    fn undo_coinbase_rewards_released_at(
        states: &mut BTreeMap<Vec<u8>, AccountState>,
        block_height: u64,
    ) -> Result<()> {
        for state in states.values_mut() {
            state.undo_coinbase_rewards_released_at(block_height)?;
        }
        Ok(())
    }

    fn apply_coinbase_to_states(
        transaction: &Transaction,
        states: &mut BTreeMap<Vec<u8>, AccountState>,
        block_height: u64,
    ) -> Result<()> {
        let unlock_height = transaction
            .coinbase_unlock_height()
            .map_err(|err| LedgerError::Transaction(err.to_string()))?;
        for output in &transaction.coin_data.to {
            let recipient_state = states
                .get_mut(&account_key(&output.address))
                .ok_or(LedgerError::AccountNotFound)?;
            recipient_state.add_coinbase_reward(output.amount, block_height, unlock_height)?;
        }
        Ok(())
    }

    fn rollback_coinbase_from_states(
        transaction: &Transaction,
        states: &mut BTreeMap<Vec<u8>, AccountState>,
        block_height: u64,
    ) -> Result<()> {
        let unlock_height = transaction
            .coinbase_unlock_height()
            .map_err(|err| LedgerError::Transaction(err.to_string()))?;
        for output in transaction.coin_data.to.iter().rev() {
            let recipient_state = states
                .get_mut(&account_key(&output.address))
                .ok_or(LedgerError::AccountNotFound)?;
            if unlock_height > block_height {
                recipient_state.remove_unreleased_coinbase_reward(output.amount, unlock_height)?;
                continue;
            }
            if recipient_state.balance < output.amount {
                return Err(LedgerError::InsufficientBalance {
                    available: recipient_state.balance,
                    required: output.amount,
                });
            }
            recipient_state.balance -= output.amount;
        }
        Ok(())
    }

    fn apply_verified_transfer_to_states(
        transaction: &Transaction,
        states: &mut BTreeMap<Vec<u8>, AccountState>,
    ) -> Result<()> {
        let sender = transaction
            .primary_sender()
            .map_err(|err| LedgerError::Transaction(err.to_string()))?;
        let recipient = transaction
            .primary_recipient()
            .map_err(|err| LedgerError::Transaction(err.to_string()))?;
        let amount = transaction
            .transfer_amount()
            .map_err(|err| LedgerError::Transaction(err.to_string()))?;
        let input_amount = transaction
            .transfer_input_amount()
            .map_err(|err| LedgerError::Transaction(err.to_string()))?;

        {
            let sender_state = states
                .get(&account_key(&sender))
                .ok_or(LedgerError::AccountNotFound)?;
            if sender_state.nonce != transaction.nonce {
                return Err(LedgerError::InvalidNonce {
                    expected: sender_state.nonce,
                    actual: transaction.nonce,
                });
            }
            if sender_state.balance < input_amount {
                return Err(LedgerError::InsufficientBalance {
                    available: sender_state.balance,
                    required: input_amount,
                });
            }
        }

        let sender_state = states
            .get_mut(&account_key(&sender))
            .ok_or(LedgerError::AccountNotFound)?;
        sender_state.balance -= input_amount;
        sender_state.nonce = sender_state
            .nonce
            .checked_add(1)
            .ok_or(LedgerError::AmountOverflow)?;

        let recipient_state = states
            .get_mut(&account_key(&recipient))
            .ok_or(LedgerError::AccountNotFound)?;
        recipient_state.balance = recipient_state
            .balance
            .checked_add(amount)
            .ok_or(LedgerError::AmountOverflow)?;
        Ok(())
    }

    fn energy_stake_lock_key(owner: &Address) -> Vec<u8> {
        let mut key = ENERGY_STAKE_LOCK_PREFIX.to_vec();
        key.extend_from_slice(owner.as_bytes());
        key
    }

    fn energy_stake_with_updates(
        &self,
        owner: &Address,
        updates: &PrivacyStateUpdates,
    ) -> Result<Amount> {
        let key = Self::energy_stake_lock_key(owner);
        let bytes = if updates.deletes.iter().any(|deleted| deleted == &key) {
            None
        } else if let Some(value) = updates.puts.get(&key) {
            Some(value.clone())
        } else {
            self.engine
                .get(LEDGER_STATE_CF, &key)
                .map_err(storage_error_to_ledger)?
        };
        match bytes {
            None => Ok(0),
            Some(bytes) => {
                let mut reader = NulsReader::new(&bytes);
                let amount = Amount::decode(&mut reader)?;
                if !reader.is_finished() {
                    return Err(LedgerError::Transaction(
                        "trailing energy stake allocation bytes".to_owned(),
                    ));
                }
                Ok(amount)
            }
        }
    }

    pub fn energy_stake_locked(&self, owner: &Address) -> Result<Amount> {
        self.energy_stake_with_updates(owner, &PrivacyStateUpdates::new(0))
    }

    fn write_energy_stake_scope(
        owner: &Address,
        amount: Amount,
        updates: &mut PrivacyStateUpdates,
    ) {
        let key = Self::energy_stake_lock_key(owner);
        if amount == 0 {
            updates.delete(key);
        } else {
            updates.put(key, amount.to_bytes());
        }
    }

    fn apply_ai_service_to_states(
        &self,
        transaction: &Transaction,
        height: u64,
        states: &mut BTreeMap<Vec<u8>, AccountState>,
        updates: &mut PrivacyStateUpdates,
    ) -> Result<()> {
        let data = AiServiceTxDataV1::decode_from_transaction(transaction)
            .map_err(|err| LedgerError::Transaction(err.to_string()))?;
        if transaction.tx_type.is_ai_rental()
            || (self.rental_policy.is_some() && transaction.tx_type == TxType::DelegateEnergy)
        {
            return self.apply_ai_rental(transaction, height, states, updates);
        }
        self.check_rental_energy_capacity(&data, height, updates)?;
        let Some(owner) = data.owner() else {
            return self.update_ai_rental_grants(transaction, height, states, updates);
        };
        let next_scope = match &data {
            AiServiceTxDataV1::StakeForEnergy { amount_na, .. } => Some(
                self.energy_stake_with_updates(&owner, updates)?
                    .checked_add(*amount_na)
                    .ok_or(LedgerError::AmountOverflow)?,
            ),
            AiServiceTxDataV1::UnstakeEnergy { amount_na, .. } => {
                let scope = self.energy_stake_with_updates(&owner, updates)?;
                Some(scope.checked_sub(*amount_na).ok_or(
                    LedgerError::InsufficientLockedBalance {
                        locked: scope,
                        required: *amount_na,
                    },
                )?)
            }
            _ => None,
        };
        let state = states
            .get_mut(&account_key(&owner))
            .ok_or(LedgerError::AccountNotFound)?;
        if state.nonce != transaction.nonce {
            return Err(LedgerError::InvalidNonce {
                expected: state.nonce,
                actual: transaction.nonce,
            });
        }
        match data {
            AiServiceTxDataV1::StakeForEnergy { amount_na, .. } => {
                if state.balance < amount_na {
                    return Err(LedgerError::InsufficientBalance {
                        available: state.balance,
                        required: amount_na,
                    });
                }
                state.balance -= amount_na;
                state.locked_balance = state
                    .locked_balance
                    .checked_add(amount_na)
                    .ok_or(LedgerError::AmountOverflow)?;
            }
            AiServiceTxDataV1::UnstakeEnergy { amount_na, .. } => {
                if state.locked_balance < amount_na {
                    return Err(LedgerError::InsufficientLockedBalance {
                        locked: state.locked_balance,
                        required: amount_na,
                    });
                }
                state.locked_balance -= amount_na;
                state.balance = state
                    .balance
                    .checked_add(amount_na)
                    .ok_or(LedgerError::AmountOverflow)?;
            }
            AiServiceTxDataV1::BurnForEnergy(_)
            | AiServiceTxDataV1::SettleEnergyRental { .. }
            | AiServiceTxDataV1::ServiceEpochTransition { .. } => {
                return Err(LedgerError::Transaction(
                    "unexpected AI service transaction in generic executor".to_owned(),
                ));
            }
            AiServiceTxDataV1::RegisterModel { .. }
            | AiServiceTxDataV1::UnregisterModel { .. }
            | AiServiceTxDataV1::ClaimEnergy { .. }
            | AiServiceTxDataV1::EnergyConsumption { .. }
            | AiServiceTxDataV1::DelegateEnergy { .. }
            | AiServiceTxDataV1::ReclaimEnergyDelegation { .. }
            | AiServiceTxDataV1::PlaceRentalOrder { .. }
            | AiServiceTxDataV1::CancelRentalOrder { .. }
            | AiServiceTxDataV1::MatchRentalOrder { .. } => {}
        }
        Self::advance_nonce(state)?;
        if let Some(scope) = next_scope {
            Self::write_energy_stake_scope(&owner, scope, updates);
        }
        self.update_ai_rental_grants(transaction, height, states, updates)
    }

    fn rollback_ai_service_from_states(
        &self,
        transaction: &Transaction,
        height: u64,
        states: &mut BTreeMap<Vec<u8>, AccountState>,
        deletes: &mut BTreeMap<Vec<u8>, ()>,
        updates: &mut PrivacyStateUpdates,
    ) -> Result<()> {
        let data = AiServiceTxDataV1::decode_from_transaction(transaction)
            .map_err(|err| LedgerError::Transaction(err.to_string()))?;
        if transaction.tx_type.is_ai_rental()
            || (self.rental_policy.is_some() && transaction.tx_type == TxType::DelegateEnergy)
        {
            return self.rollback_ai_rental(transaction, height, states, deletes, updates);
        }
        let Some(owner) = data.owner() else {
            return self.rollback_ai_rental_grants(transaction, height, states, deletes, updates);
        };
        let next_scope = match &data {
            AiServiceTxDataV1::StakeForEnergy { amount_na, .. } => {
                let scope = self.energy_stake_with_updates(&owner, updates)?;
                Some(scope.checked_sub(*amount_na).ok_or(
                    LedgerError::InsufficientLockedBalance {
                        locked: scope,
                        required: *amount_na,
                    },
                )?)
            }
            AiServiceTxDataV1::UnstakeEnergy { amount_na, .. } => Some(
                self.energy_stake_with_updates(&owner, updates)?
                    .checked_add(*amount_na)
                    .ok_or(LedgerError::AmountOverflow)?,
            ),
            _ => None,
        };
        let state = states
            .get_mut(&account_key(&owner))
            .ok_or(LedgerError::AccountNotFound)?;
        let expected_nonce = transaction
            .nonce
            .checked_add(1)
            .ok_or(LedgerError::AmountOverflow)?;
        if state.nonce != expected_nonce {
            return Err(LedgerError::InvalidNonce {
                expected: expected_nonce,
                actual: state.nonce,
            });
        }
        match data {
            AiServiceTxDataV1::StakeForEnergy { amount_na, .. } => {
                if state.locked_balance < amount_na {
                    return Err(LedgerError::InsufficientLockedBalance {
                        locked: state.locked_balance,
                        required: amount_na,
                    });
                }
                state.locked_balance -= amount_na;
                state.balance = state
                    .balance
                    .checked_add(amount_na)
                    .ok_or(LedgerError::AmountOverflow)?;
            }
            AiServiceTxDataV1::UnstakeEnergy { amount_na, .. } => {
                if state.balance < amount_na {
                    return Err(LedgerError::InsufficientBalance {
                        available: state.balance,
                        required: amount_na,
                    });
                }
                state.balance -= amount_na;
                state.locked_balance = state
                    .locked_balance
                    .checked_add(amount_na)
                    .ok_or(LedgerError::AmountOverflow)?;
            }
            AiServiceTxDataV1::BurnForEnergy(_)
            | AiServiceTxDataV1::SettleEnergyRental { .. }
            | AiServiceTxDataV1::ServiceEpochTransition { .. } => {
                return Err(LedgerError::Transaction(
                    "unexpected AI service transaction in generic rollback".to_owned(),
                ));
            }
            AiServiceTxDataV1::RegisterModel { .. }
            | AiServiceTxDataV1::UnregisterModel { .. }
            | AiServiceTxDataV1::ClaimEnergy { .. }
            | AiServiceTxDataV1::EnergyConsumption { .. }
            | AiServiceTxDataV1::DelegateEnergy { .. }
            | AiServiceTxDataV1::ReclaimEnergyDelegation { .. }
            | AiServiceTxDataV1::PlaceRentalOrder { .. }
            | AiServiceTxDataV1::CancelRentalOrder { .. }
            | AiServiceTxDataV1::MatchRentalOrder { .. } => {}
        }
        state.nonce -= 1;
        if let Some(scope) = next_scope {
            Self::write_energy_stake_scope(&owner, scope, updates);
        }
        self.rollback_ai_rental_grants(transaction, height, states, deletes, updates)
    }

    fn apply_verified_burn_for_energy_to_states(
        transaction: &Transaction,
        states: &mut BTreeMap<Vec<u8>, AccountState>,
        ai_energy_updates: &mut AiEnergyStateUpdates,
    ) -> Result<()> {
        let data = transaction
            .burn_for_energy_data()
            .map_err(|err| LedgerError::Transaction(err.to_string()))?;
        let acquired_energy = burn_energy_v1(data.amount_na)
            .map_err(|err| LedgerError::Transaction(err.to_string()))?;
        let owner_key = account_key(&data.owner);
        let owner_state = states.get(&owner_key).ok_or(LedgerError::AccountNotFound)?;
        if owner_state.nonce != transaction.nonce {
            return Err(LedgerError::InvalidNonce {
                expected: owner_state.nonce,
                actual: transaction.nonce,
            });
        }
        if owner_state.balance < data.amount_na {
            return Err(LedgerError::InsufficientBalance {
                available: owner_state.balance,
                required: data.amount_na,
            });
        }
        let next_nonce = owner_state
            .nonce
            .checked_add(1)
            .ok_or(LedgerError::AmountOverflow)?;

        let energy_key = ai_energy_state_key_v1(&data.owner);
        let current_energy_state = ai_energy_updates
            .get(&energy_key)
            .ok_or_else(|| {
                LedgerError::AiEnergy("AI energy state was not loaded before execution".to_owned())
            })?
            .clone();
        let (current_burned_na, current_energy) = current_energy_state
            .as_ref()
            .map(|state| (state.cumulative_burned_na, state.energy_from_burn))
            .unwrap_or((0, 0));
        let next_energy_state = AiEnergyStateV1 {
            owner: data.owner,
            cumulative_burned_na: current_burned_na
                .checked_add(data.amount_na)
                .ok_or(LedgerError::AmountOverflow)?,
            energy_from_burn: current_energy
                .checked_add(acquired_energy)
                .ok_or(LedgerError::AmountOverflow)?,
        };

        let owner_state = states
            .get_mut(&owner_key)
            .ok_or(LedgerError::AccountNotFound)?;
        owner_state.balance -= data.amount_na;
        owner_state.nonce = next_nonce;
        ai_energy_updates.insert(energy_key, Some(next_energy_state));
        Ok(())
    }

    fn apply_verified_privacy_to_states(
        &self,
        transaction: &Transaction,
        states: &mut BTreeMap<Vec<u8>, AccountState>,
        privacy_updates: &mut PrivacyStateUpdates,
        block_height: u64,
    ) -> Result<()> {
        let data = transaction
            .privacy_transfer_data()
            .map_err(|err| LedgerError::Transaction(err.to_string()))?;
        if data.proof.verifier_id == PRIVACY_PROOF_SPEND_OUTPUT_V1 {
            self.ensure_formal_privacy_profile(privacy_updates, transaction.hash())?;
        }
        verify_privacy_proof_for_ledger(transaction, &self.privacy_policy)
            .map_err(|err| LedgerError::Transaction(err.to_string()))?;
        self.ensure_privacy_outputs_are_new(&data, privacy_updates)?;
        self.ensure_privacy_inputs_are_unspent(&data, privacy_updates)?;
        self.update_privacy_shielded_asset_total(transaction, &data, privacy_updates, false)?;
        if data.proof.verifier_id == PRIVACY_PROOF_SPEND_OUTPUT_V1 && !data.outputs.is_empty() {
            self.record_formal_anchor(privacy_updates)?;
        }

        match transaction.tx_type {
            TxType::RegisterAgent
            | TxType::Delegate
            | TxType::CancelDelegate
            | TxType::StopAgent
            | TxType::AppendDeposit
            | TxType::ReduceDeposit
            | TxType::YellowCard
            | TxType::RedCard => {
                return Err(LedgerError::Poc(
                    "PoC transaction routed to a different executor".to_owned(),
                ));
            }
            TxType::ShieldTransfer => {
                let sender = transaction
                    .primary_sender()
                    .map_err(|err| LedgerError::Transaction(err.to_string()))?;
                let input_amount = transaction
                    .coin_data
                    .input_total()
                    .map_err(|err| LedgerError::Transaction(err.to_string()))?;
                let sender_state = states
                    .get_mut(&account_key(&sender))
                    .ok_or(LedgerError::AccountNotFound)?;
                if sender_state.nonce != transaction.nonce {
                    return Err(LedgerError::InvalidNonce {
                        expected: sender_state.nonce,
                        actual: transaction.nonce,
                    });
                }
                if sender_state.balance < input_amount {
                    return Err(LedgerError::InsufficientBalance {
                        available: sender_state.balance,
                        required: input_amount,
                    });
                }
                sender_state.balance -= input_amount;
                Self::advance_nonce(sender_state)?;
            }
            TxType::ShieldedTransfer => {}
            TxType::UnshieldTransfer => {
                for output in &transaction.coin_data.to {
                    let recipient_state = states
                        .get_mut(&account_key(&output.address))
                        .ok_or(LedgerError::AccountNotFound)?;
                    recipient_state.balance = recipient_state
                        .balance
                        .checked_add(output.amount)
                        .ok_or(LedgerError::AmountOverflow)?;
                }
            }
            TxType::CoinBase
            | TxType::Transfer
            | TxType::BurnForEnergy
            | TxType::CreateContract
            | TxType::CallContract
            | TxType::DeleteContract
            | TxType::RegisterAiMiner
            | TxType::StopAiMiner
            | TxType::SubmitComputeProof
            | TxType::EpochTransition
            | TxType::SlashMiner => {
                return Err(LedgerError::Privacy(
                    "unexpected non-privacy transaction in privacy executor".to_owned(),
                ));
            }
            TxType::RegisterModel
            | TxType::UnregisterModel
            | TxType::StakeForEnergy
            | TxType::UnstakeEnergy
            | TxType::ClaimEnergy
            | TxType::EnergyConsumption
            | TxType::DelegateEnergy
            | TxType::ReclaimEnergyDelegation
            | TxType::PlaceRentalOrder
            | TxType::CancelRentalOrder
            | TxType::MatchRentalOrder
            | TxType::SettleEnergyRental
            | TxType::ServiceEpochTransition => {
                return Err(LedgerError::Privacy(
                    "unexpected non-privacy transaction in privacy executor".to_owned(),
                ));
            }
        }

        let tx_hash = transaction.hash();
        for input in &data.inputs {
            let record = PrivacyNullifierRecord {
                spent_height: block_height,
                tx_hash,
            };
            privacy_updates.put(
                privacy_nullifier_key(&input.nullifier),
                record.encode_value(),
            );
        }
        for output in &data.outputs {
            let record = PrivacyCommitmentRecord {
                position: privacy_updates.next_position,
                tx_hash,
                encrypted_note: output.encrypted_note.clone(),
            };
            privacy_updates.put(
                privacy_commitment_key(&output.commitment),
                record.encode_value(),
            );
            privacy_updates.put(
                privacy_position_key(record.position),
                output.commitment.as_bytes().to_vec(),
            );
            privacy_updates.next_position = privacy_updates
                .next_position
                .checked_add(1)
                .ok_or(LedgerError::AmountOverflow)?;
        }
        if !data.outputs.is_empty() {
            privacy_updates.set_next_position();
            self.refresh_privacy_tree_root(privacy_updates)?;
            if data.proof.verifier_id == PRIVACY_PROOF_SPEND_OUTPUT_V1 {
                self.record_formal_anchor(privacy_updates)?;
            }
        }
        Ok(())
    }

    fn apply_verified_aipow_consensus_to_states(
        transaction: &Transaction,
        states: &mut BTreeMap<Vec<u8>, AccountState>,
    ) -> Result<()> {
        let signer = transaction
            .primary_sender()
            .map_err(|err| LedgerError::Transaction(err.to_string()))?;
        transaction
            .coin_data
            .validate_balanced()
            .map_err(|err| LedgerError::Transaction(err.to_string()))?;
        Self::ensure_aipow_nonce(transaction, states, &signer, transaction.nonce)?;

        match transaction.tx_type {
            TxType::RegisterAgent
            | TxType::Delegate
            | TxType::CancelDelegate
            | TxType::StopAgent
            | TxType::AppendDeposit
            | TxType::ReduceDeposit
            | TxType::YellowCard
            | TxType::RedCard => {
                return Err(LedgerError::Poc(
                    "PoC transaction routed to a different executor".to_owned(),
                ));
            }
            TxType::RegisterAiMiner => {
                let deposit = Self::mirrored_aipow_amount(transaction, &signer, "register miner")?;
                let signer_state = states
                    .get_mut(&account_key(&signer))
                    .ok_or(LedgerError::AccountNotFound)?;
                if signer_state.balance < deposit {
                    return Err(LedgerError::InsufficientBalance {
                        available: signer_state.balance,
                        required: deposit,
                    });
                }
                signer_state.balance -= deposit;
                signer_state.locked_balance = signer_state
                    .locked_balance
                    .checked_add(deposit)
                    .ok_or(LedgerError::AmountOverflow)?;
                Self::advance_nonce(signer_state)?;
            }
            TxType::StopAiMiner => {
                let deposit = Self::mirrored_aipow_amount(transaction, &signer, "stop miner")?;
                let signer_state = states
                    .get_mut(&account_key(&signer))
                    .ok_or(LedgerError::AccountNotFound)?;
                if signer_state.locked_balance < deposit {
                    return Err(LedgerError::InsufficientLockedBalance {
                        locked: signer_state.locked_balance,
                        required: deposit,
                    });
                }
                signer_state.locked_balance -= deposit;
                signer_state.balance = signer_state
                    .balance
                    .checked_add(deposit)
                    .ok_or(LedgerError::AmountOverflow)?;
                Self::advance_nonce(signer_state)?;
            }
            TxType::SubmitComputeProof => {
                Self::ensure_zero_value_aipow_control(transaction, &signer)?;
                let signer_state = states
                    .get_mut(&account_key(&signer))
                    .ok_or(LedgerError::AccountNotFound)?;
                Self::advance_nonce(signer_state)?;
            }
            TxType::CoinBase
            | TxType::Transfer
            | TxType::BurnForEnergy
            | TxType::CreateContract
            | TxType::CallContract
            | TxType::DeleteContract
            | TxType::ShieldTransfer
            | TxType::ShieldedTransfer
            | TxType::UnshieldTransfer
            | TxType::EpochTransition
            | TxType::SlashMiner => {
                return Err(LedgerError::Transaction(
                    "unexpected non-AIPOW transaction in AIPOW executor".to_owned(),
                ));
            }
            TxType::RegisterModel
            | TxType::UnregisterModel
            | TxType::StakeForEnergy
            | TxType::UnstakeEnergy
            | TxType::ClaimEnergy
            | TxType::EnergyConsumption
            | TxType::DelegateEnergy
            | TxType::ReclaimEnergyDelegation
            | TxType::PlaceRentalOrder
            | TxType::CancelRentalOrder
            | TxType::MatchRentalOrder
            | TxType::SettleEnergyRental
            | TxType::ServiceEpochTransition => {
                return Err(LedgerError::Transaction(
                    "unexpected non-AIPOW transaction in AIPOW executor".to_owned(),
                ));
            }
        }
        Ok(())
    }

    fn apply_aipow_system_to_states(
        transaction: &Transaction,
        states: &mut BTreeMap<Vec<u8>, AccountState>,
    ) -> Result<()> {
        match transaction.tx_type {
            TxType::RegisterAgent
            | TxType::Delegate
            | TxType::CancelDelegate
            | TxType::StopAgent
            | TxType::AppendDeposit
            | TxType::ReduceDeposit
            | TxType::YellowCard
            | TxType::RedCard => {
                return Err(LedgerError::Poc(
                    "PoC transaction routed to a different executor".to_owned(),
                ));
            }
            TxType::EpochTransition => {
                if !transaction.coin_data.from.is_empty() || !transaction.coin_data.to.is_empty() {
                    return Err(LedgerError::Transaction(
                        "AIPOW epoch transition must not contain coin data".to_owned(),
                    ));
                }
            }
            TxType::SlashMiner => Self::apply_slash_miner_to_states(transaction, states)?,
            TxType::CoinBase
            | TxType::Transfer
            | TxType::BurnForEnergy
            | TxType::CreateContract
            | TxType::CallContract
            | TxType::DeleteContract
            | TxType::ShieldTransfer
            | TxType::ShieldedTransfer
            | TxType::UnshieldTransfer
            | TxType::RegisterAiMiner
            | TxType::StopAiMiner
            | TxType::SubmitComputeProof => {
                return Err(LedgerError::Transaction(
                    "unexpected non-system transaction in AIPOW system executor".to_owned(),
                ));
            }
            TxType::RegisterModel
            | TxType::UnregisterModel
            | TxType::StakeForEnergy
            | TxType::UnstakeEnergy
            | TxType::ClaimEnergy
            | TxType::EnergyConsumption
            | TxType::DelegateEnergy
            | TxType::ReclaimEnergyDelegation
            | TxType::PlaceRentalOrder
            | TxType::CancelRentalOrder
            | TxType::MatchRentalOrder
            | TxType::SettleEnergyRental
            | TxType::ServiceEpochTransition => {
                return Err(LedgerError::Transaction(
                    "unexpected non-system transaction in AIPOW system executor".to_owned(),
                ));
            }
        }
        Ok(())
    }

    fn rollback_verified_aipow_consensus_from_states(
        transaction: &Transaction,
        states: &mut BTreeMap<Vec<u8>, AccountState>,
    ) -> Result<()> {
        let signer = transaction
            .primary_sender()
            .map_err(|err| LedgerError::Transaction(err.to_string()))?;
        transaction
            .coin_data
            .validate_balanced()
            .map_err(|err| LedgerError::Transaction(err.to_string()))?;
        let expected_signer_nonce = transaction
            .nonce
            .checked_add(1)
            .ok_or(LedgerError::AmountOverflow)?;
        Self::ensure_aipow_nonce(transaction, states, &signer, expected_signer_nonce)?;

        match transaction.tx_type {
            TxType::RegisterAgent
            | TxType::Delegate
            | TxType::CancelDelegate
            | TxType::StopAgent
            | TxType::AppendDeposit
            | TxType::ReduceDeposit
            | TxType::YellowCard
            | TxType::RedCard => {
                return Err(LedgerError::Poc(
                    "PoC transaction routed to a different executor".to_owned(),
                ));
            }
            TxType::RegisterAiMiner => {
                let deposit = Self::mirrored_aipow_amount(transaction, &signer, "register miner")?;
                let signer_state = states
                    .get_mut(&account_key(&signer))
                    .ok_or(LedgerError::AccountNotFound)?;
                if signer_state.locked_balance < deposit {
                    return Err(LedgerError::InsufficientLockedBalance {
                        locked: signer_state.locked_balance,
                        required: deposit,
                    });
                }
                signer_state.locked_balance -= deposit;
                signer_state.balance = signer_state
                    .balance
                    .checked_add(deposit)
                    .ok_or(LedgerError::AmountOverflow)?;
                signer_state.nonce -= 1;
            }
            TxType::StopAiMiner => {
                let deposit = Self::mirrored_aipow_amount(transaction, &signer, "stop miner")?;
                let signer_state = states
                    .get_mut(&account_key(&signer))
                    .ok_or(LedgerError::AccountNotFound)?;
                if signer_state.balance < deposit {
                    return Err(LedgerError::InsufficientBalance {
                        available: signer_state.balance,
                        required: deposit,
                    });
                }
                signer_state.balance -= deposit;
                signer_state.locked_balance = signer_state
                    .locked_balance
                    .checked_add(deposit)
                    .ok_or(LedgerError::AmountOverflow)?;
                signer_state.nonce -= 1;
            }
            TxType::SubmitComputeProof => {
                Self::ensure_zero_value_aipow_control(transaction, &signer)?;
                let signer_state = states
                    .get_mut(&account_key(&signer))
                    .ok_or(LedgerError::AccountNotFound)?;
                signer_state.nonce -= 1;
            }
            TxType::CoinBase
            | TxType::Transfer
            | TxType::BurnForEnergy
            | TxType::CreateContract
            | TxType::CallContract
            | TxType::DeleteContract
            | TxType::ShieldTransfer
            | TxType::ShieldedTransfer
            | TxType::UnshieldTransfer
            | TxType::EpochTransition
            | TxType::SlashMiner => {
                return Err(LedgerError::Transaction(
                    "unexpected non-AIPOW transaction in AIPOW rollback".to_owned(),
                ));
            }
            TxType::RegisterModel
            | TxType::UnregisterModel
            | TxType::StakeForEnergy
            | TxType::UnstakeEnergy
            | TxType::ClaimEnergy
            | TxType::EnergyConsumption
            | TxType::DelegateEnergy
            | TxType::ReclaimEnergyDelegation
            | TxType::PlaceRentalOrder
            | TxType::CancelRentalOrder
            | TxType::MatchRentalOrder
            | TxType::SettleEnergyRental
            | TxType::ServiceEpochTransition => {
                return Err(LedgerError::Transaction(
                    "unexpected non-AIPOW transaction in AIPOW rollback".to_owned(),
                ));
            }
        }
        Ok(())
    }

    fn rollback_aipow_system_from_states(
        transaction: &Transaction,
        states: &mut BTreeMap<Vec<u8>, AccountState>,
    ) -> Result<()> {
        match transaction.tx_type {
            TxType::RegisterAgent
            | TxType::Delegate
            | TxType::CancelDelegate
            | TxType::StopAgent
            | TxType::AppendDeposit
            | TxType::ReduceDeposit
            | TxType::YellowCard
            | TxType::RedCard => {
                return Err(LedgerError::Poc(
                    "PoC transaction routed to a different executor".to_owned(),
                ));
            }
            TxType::EpochTransition => {
                if !transaction.coin_data.from.is_empty() || !transaction.coin_data.to.is_empty() {
                    return Err(LedgerError::Transaction(
                        "AIPOW epoch transition must not contain coin data".to_owned(),
                    ));
                }
            }
            TxType::SlashMiner => Self::rollback_slash_miner_from_states(transaction, states)?,
            TxType::CoinBase
            | TxType::Transfer
            | TxType::BurnForEnergy
            | TxType::CreateContract
            | TxType::CallContract
            | TxType::DeleteContract
            | TxType::ShieldTransfer
            | TxType::ShieldedTransfer
            | TxType::UnshieldTransfer
            | TxType::RegisterAiMiner
            | TxType::StopAiMiner
            | TxType::SubmitComputeProof => {
                return Err(LedgerError::Transaction(
                    "unexpected non-system transaction in AIPOW system rollback".to_owned(),
                ));
            }
            TxType::RegisterModel
            | TxType::UnregisterModel
            | TxType::StakeForEnergy
            | TxType::UnstakeEnergy
            | TxType::ClaimEnergy
            | TxType::EnergyConsumption
            | TxType::DelegateEnergy
            | TxType::ReclaimEnergyDelegation
            | TxType::PlaceRentalOrder
            | TxType::CancelRentalOrder
            | TxType::MatchRentalOrder
            | TxType::SettleEnergyRental
            | TxType::ServiceEpochTransition => {
                return Err(LedgerError::Transaction(
                    "unexpected non-system transaction in AIPOW system rollback".to_owned(),
                ));
            }
        }
        Ok(())
    }

    fn rollback_verified_privacy_from_states(
        &self,
        transaction: &Transaction,
        states: &mut BTreeMap<Vec<u8>, AccountState>,
        privacy_updates: &mut PrivacyStateUpdates,
    ) -> Result<()> {
        let data = transaction
            .privacy_transfer_data()
            .map_err(|err| LedgerError::Transaction(err.to_string()))?;
        if data.proof.verifier_id == PRIVACY_PROOF_SPEND_OUTPUT_V1 {
            self.check_formal_privacy_profile(privacy_updates)?;
        }
        verify_privacy_proof_for_ledger(transaction, &self.privacy_policy)
            .map_err(|err| LedgerError::Transaction(err.to_string()))?;

        match transaction.tx_type {
            TxType::RegisterAgent
            | TxType::Delegate
            | TxType::CancelDelegate
            | TxType::StopAgent
            | TxType::AppendDeposit
            | TxType::ReduceDeposit
            | TxType::YellowCard
            | TxType::RedCard => {
                return Err(LedgerError::Poc(
                    "PoC transaction routed to a different executor".to_owned(),
                ));
            }
            TxType::ShieldTransfer => {
                let sender = transaction
                    .primary_sender()
                    .map_err(|err| LedgerError::Transaction(err.to_string()))?;
                let input_amount = transaction
                    .coin_data
                    .input_total()
                    .map_err(|err| LedgerError::Transaction(err.to_string()))?;
                let expected_sender_nonce = transaction
                    .nonce
                    .checked_add(1)
                    .ok_or(LedgerError::AmountOverflow)?;
                let sender_state = states
                    .get_mut(&account_key(&sender))
                    .ok_or(LedgerError::AccountNotFound)?;
                if sender_state.nonce != expected_sender_nonce {
                    return Err(LedgerError::InvalidNonce {
                        expected: expected_sender_nonce,
                        actual: sender_state.nonce,
                    });
                }
                sender_state.balance = sender_state
                    .balance
                    .checked_add(input_amount)
                    .ok_or(LedgerError::AmountOverflow)?;
                sender_state.nonce -= 1;
            }
            TxType::ShieldedTransfer => {}
            TxType::UnshieldTransfer => {
                for output in transaction.coin_data.to.iter().rev() {
                    let recipient_state = states
                        .get_mut(&account_key(&output.address))
                        .ok_or(LedgerError::AccountNotFound)?;
                    if recipient_state.balance < output.amount {
                        return Err(LedgerError::InsufficientBalance {
                            available: recipient_state.balance,
                            required: output.amount,
                        });
                    }
                    recipient_state.balance -= output.amount;
                }
            }
            TxType::CoinBase
            | TxType::Transfer
            | TxType::BurnForEnergy
            | TxType::CreateContract
            | TxType::CallContract
            | TxType::DeleteContract
            | TxType::RegisterAiMiner
            | TxType::StopAiMiner
            | TxType::SubmitComputeProof
            | TxType::EpochTransition
            | TxType::SlashMiner => {
                return Err(LedgerError::Privacy(
                    "unexpected non-privacy transaction in privacy rollback".to_owned(),
                ));
            }
            TxType::RegisterModel
            | TxType::UnregisterModel
            | TxType::StakeForEnergy
            | TxType::UnstakeEnergy
            | TxType::ClaimEnergy
            | TxType::EnergyConsumption
            | TxType::DelegateEnergy
            | TxType::ReclaimEnergyDelegation
            | TxType::PlaceRentalOrder
            | TxType::CancelRentalOrder
            | TxType::MatchRentalOrder
            | TxType::SettleEnergyRental
            | TxType::ServiceEpochTransition => {
                return Err(LedgerError::Privacy(
                    "unexpected non-privacy transaction in privacy rollback".to_owned(),
                ));
            }
        }

        for output in data.outputs.iter().rev() {
            let key = privacy_commitment_key(&output.commitment);
            let Some(record) = self.pending_or_stored_privacy_commitment(&key, privacy_updates)?
            else {
                return Err(LedgerError::Privacy(
                    "privacy commitment to rollback does not exist".to_owned(),
                ));
            };
            let expected_position =
                privacy_updates
                    .next_position
                    .checked_sub(1)
                    .ok_or_else(|| {
                        LedgerError::Privacy("privacy commitment position underflow".to_owned())
                    })?;
            if record.position != expected_position || record.tx_hash != transaction.hash() {
                return Err(LedgerError::Privacy(
                    "privacy commitment rollback order mismatch".to_owned(),
                ));
            }
            privacy_updates.next_position = expected_position;
            privacy_updates.delete(key);
            privacy_updates.delete(privacy_position_key(record.position));
        }

        for input in &data.inputs {
            let key = privacy_nullifier_key(&input.nullifier);
            let Some(record) = self.pending_or_stored_privacy_nullifier(&key, privacy_updates)?
            else {
                return Err(LedgerError::Privacy(
                    "privacy nullifier to rollback does not exist".to_owned(),
                ));
            };
            if record.tx_hash != transaction.hash() {
                return Err(LedgerError::Privacy(
                    "privacy nullifier rollback transaction mismatch".to_owned(),
                ));
            }
            privacy_updates.delete(key);
        }

        self.update_privacy_shielded_asset_total(transaction, &data, privacy_updates, true)?;

        if !data.outputs.is_empty() {
            privacy_updates.set_next_position();
            self.refresh_privacy_tree_root(privacy_updates)?;
            if data.proof.verifier_id == PRIVACY_PROOF_SPEND_OUTPUT_V1 {
                self.rebuild_formal_anchors_after_rollback(privacy_updates)?;
                if privacy_updates.next_position == 0 {
                    self.restore_formal_initial_metadata(privacy_updates, transaction.hash())?;
                }
            }
        }
        Ok(())
    }

    fn apply_slash_miner_to_states(
        transaction: &Transaction,
        states: &mut BTreeMap<Vec<u8>, AccountState>,
    ) -> Result<()> {
        transaction
            .coin_data
            .validate_inputs_cover_outputs()
            .map_err(|err| LedgerError::Transaction(err.to_string()))?;
        if transaction.coin_data.from.len() != 1 {
            return Err(LedgerError::Transaction(
                "AIPOW slash transaction must contain one locked-balance input".to_owned(),
            ));
        }
        let input = &transaction.coin_data.from[0];
        if input.amount == 0 {
            return Err(LedgerError::Transaction(
                "AIPOW slash amount must be greater than zero".to_owned(),
            ));
        }
        let miner_state = states
            .get_mut(&account_key(&input.address))
            .ok_or(LedgerError::AccountNotFound)?;
        if miner_state.locked_balance < input.amount {
            return Err(LedgerError::InsufficientLockedBalance {
                locked: miner_state.locked_balance,
                required: input.amount,
            });
        }
        miner_state.locked_balance -= input.amount;
        for output in &transaction.coin_data.to {
            if output.amount == 0 {
                return Err(LedgerError::Transaction(
                    "AIPOW slash governance output must be greater than zero".to_owned(),
                ));
            }
            let recipient_state = states
                .get_mut(&account_key(&output.address))
                .ok_or(LedgerError::AccountNotFound)?;
            recipient_state.balance = recipient_state
                .balance
                .checked_add(output.amount)
                .ok_or(LedgerError::AmountOverflow)?;
        }
        Ok(())
    }

    fn rollback_slash_miner_from_states(
        transaction: &Transaction,
        states: &mut BTreeMap<Vec<u8>, AccountState>,
    ) -> Result<()> {
        transaction
            .coin_data
            .validate_inputs_cover_outputs()
            .map_err(|err| LedgerError::Transaction(err.to_string()))?;
        if transaction.coin_data.from.len() != 1 {
            return Err(LedgerError::Transaction(
                "AIPOW slash transaction must contain one locked-balance input".to_owned(),
            ));
        }
        for output in transaction.coin_data.to.iter().rev() {
            let recipient_state = states
                .get_mut(&account_key(&output.address))
                .ok_or(LedgerError::AccountNotFound)?;
            if recipient_state.balance < output.amount {
                return Err(LedgerError::InsufficientBalance {
                    available: recipient_state.balance,
                    required: output.amount,
                });
            }
            recipient_state.balance -= output.amount;
        }
        let input = &transaction.coin_data.from[0];
        let miner_state = states
            .get_mut(&account_key(&input.address))
            .ok_or(LedgerError::AccountNotFound)?;
        miner_state.locked_balance = miner_state
            .locked_balance
            .checked_add(input.amount)
            .ok_or(LedgerError::AmountOverflow)?;
        Ok(())
    }

    fn ensure_aipow_nonce(
        transaction: &Transaction,
        states: &BTreeMap<Vec<u8>, AccountState>,
        signer: &Address,
        expected: u64,
    ) -> Result<()> {
        let signer_state = states
            .get(&account_key(signer))
            .ok_or(LedgerError::AccountNotFound)?;
        if signer_state.nonce != expected {
            return Err(LedgerError::InvalidNonce {
                expected,
                actual: signer_state.nonce,
            });
        }
        let input = transaction.coin_data.from.first().ok_or_else(|| {
            LedgerError::Transaction("AIPOW transaction missing signer input".to_owned())
        })?;
        if input.address != *signer {
            return Err(LedgerError::Transaction(
                "AIPOW signer input does not match primary signer".to_owned(),
            ));
        }
        Ok(())
    }

    fn mirrored_aipow_amount(
        transaction: &Transaction,
        signer: &Address,
        purpose: &str,
    ) -> Result<Amount> {
        if transaction.coin_data.from.len() != 1 || transaction.coin_data.to.len() != 1 {
            return Err(LedgerError::Transaction(format!(
                "AIPOW {purpose} transaction must contain one input and one mirrored output"
            )));
        }
        let input = &transaction.coin_data.from[0];
        let output = &transaction.coin_data.to[0];
        if input.address != *signer || output.address != *signer || input.amount != output.amount {
            return Err(LedgerError::Transaction(format!(
                "AIPOW {purpose} coin data must mirror the signer deposit"
            )));
        }
        if input.amount == 0 {
            return Err(LedgerError::Transaction(format!(
                "AIPOW {purpose} deposit amount must be greater than zero"
            )));
        }
        Ok(input.amount)
    }

    fn ensure_zero_value_aipow_control(transaction: &Transaction, signer: &Address) -> Result<()> {
        if transaction.coin_data.from.len() != 1
            || transaction.coin_data.from[0].address != *signer
            || transaction.coin_data.from[0].amount != 0
            || !transaction.coin_data.to.is_empty()
        {
            return Err(LedgerError::Transaction(
                "AIPOW compute proof transaction must only advance signer nonce".to_owned(),
            ));
        }
        Ok(())
    }

    fn ensure_privacy_outputs_are_new(
        &self,
        data: &PrivacyTransferData,
        privacy_updates: &PrivacyStateUpdates,
    ) -> Result<()> {
        for output in &data.outputs {
            let key = privacy_commitment_key(&output.commitment);
            if privacy_updates.puts.contains_key(&key) {
                return Err(LedgerError::Privacy(
                    "shielded output commitment already exists in pending block".to_owned(),
                ));
            }
            if self
                .engine
                .get(LEDGER_STATE_CF, &key)
                .map_err(storage_error_to_ledger)?
                .is_some()
                && !privacy_updates
                    .deletes
                    .iter()
                    .any(|deleted| deleted == &key)
            {
                return Err(LedgerError::Privacy(
                    "shielded output commitment already exists".to_owned(),
                ));
            }
        }
        Ok(())
    }

    fn ensure_privacy_inputs_are_unspent(
        &self,
        data: &PrivacyTransferData,
        privacy_updates: &PrivacyStateUpdates,
    ) -> Result<()> {
        if data.proof.verifier_id == PRIVACY_PROOF_SPEND_OUTPUT_V1 {
            let commitments = self.formal_privacy_leaves(privacy_updates)?;
            let expected_anchor = privacy_circuit_merkle_root_from_commitments(commitments);
            let history = self.load_formal_anchors(privacy_updates)?;
            for input in &data.inputs {
                if input.anchor != expected_anchor
                    && !history.iter().any(|entry| entry.root == input.anchor)
                {
                    return Err(LedgerError::Privacy(
                        "formal privacy spend anchor is unknown or outside the canonical history window"
                            .to_owned(),
                    ));
                }
            }
        }
        for input in &data.inputs {
            let key = privacy_nullifier_key(&input.nullifier);
            if privacy_updates.puts.contains_key(&key) {
                return Err(LedgerError::Privacy(
                    "privacy nullifier already spent in pending block".to_owned(),
                ));
            }
            if self
                .engine
                .get(LEDGER_STATE_CF, &key)
                .map_err(storage_error_to_ledger)?
                .is_some()
                && !privacy_updates
                    .deletes
                    .iter()
                    .any(|deleted| deleted == &key)
            {
                return Err(LedgerError::Privacy(
                    "privacy nullifier already spent".to_owned(),
                ));
            }
        }
        Ok(())
    }

    fn update_privacy_shielded_asset_total(
        &self,
        transaction: &Transaction,
        data: &PrivacyTransferData,
        privacy_updates: &mut PrivacyStateUpdates,
        rollback: bool,
    ) -> Result<()> {
        // Legacy binding/Groth16 compatibility proofs do not prove hidden
        // value conservation. Fail closed by invalidating the aggregate
        // rather than publishing a misleading total.
        if data.proof.verifier_id != PRIVACY_PROOF_SPEND_OUTPUT_V1 {
            privacy_updates.delete(PRIVACY_NATIVE_ASSET_TOTAL_KEY.to_vec());
            return Ok(());
        }

        let current = self
            .pending_or_stored_privacy_shielded_asset_total(privacy_updates)?
            .map(|total| total.amount);
        if rollback && current.is_none() {
            return Ok(());
        }
        let current = current.unwrap_or_default();
        let delta = match transaction.tx_type {
            TxType::ShieldTransfer => data.transparent_input,
            TxType::ShieldedTransfer => data.fee,
            TxType::UnshieldTransfer => data
                .transparent_output
                .checked_add(data.fee)
                .ok_or(LedgerError::AmountOverflow)?,
            _ => {
                return Err(LedgerError::Privacy(
                    "unexpected transaction in privacy total update".to_owned(),
                ));
            }
        };
        let next = match (transaction.tx_type, rollback) {
            (TxType::ShieldTransfer, false)
            | (TxType::ShieldedTransfer, true)
            | (TxType::UnshieldTransfer, true) => current.checked_add(delta),
            (TxType::ShieldTransfer, true)
            | (TxType::ShieldedTransfer, false)
            | (TxType::UnshieldTransfer, false) => current.checked_sub(delta),
            _ => None,
        }
        .ok_or(LedgerError::Privacy(
            "privacy shielded total would become negative or overflow".to_owned(),
        ))?;
        privacy_updates.put(
            PRIVACY_NATIVE_ASSET_TOTAL_KEY.to_vec(),
            PrivacyShieldedAssetTotal::native(transaction.chain_id.get(), next).encode_value(),
        );
        Ok(())
    }

    fn pending_or_stored_privacy_shielded_asset_total(
        &self,
        privacy_updates: &PrivacyStateUpdates,
    ) -> Result<Option<PrivacyShieldedAssetTotal>> {
        if let Some(value) = privacy_updates.puts.get(PRIVACY_NATIVE_ASSET_TOTAL_KEY) {
            return PrivacyShieldedAssetTotal::decode_value(value).map(Some);
        }
        if privacy_updates
            .deletes
            .iter()
            .any(|key| key.as_slice() == PRIVACY_NATIVE_ASSET_TOTAL_KEY)
        {
            return Ok(None);
        }
        self.engine
            .get(LEDGER_STATE_CF, PRIVACY_NATIVE_ASSET_TOTAL_KEY)
            .map_err(storage_error_to_ledger)?
            .map(|bytes| PrivacyShieldedAssetTotal::decode_value(&bytes))
            .transpose()
    }

    fn advance_nonce(state: &mut AccountState) -> Result<()> {
        state.nonce = state
            .nonce
            .checked_add(1)
            .ok_or(LedgerError::AmountOverflow)?;
        Ok(())
    }

    fn rollback_verified_transfer_from_states(
        transaction: &Transaction,
        states: &mut BTreeMap<Vec<u8>, AccountState>,
    ) -> Result<()> {
        let sender = transaction
            .primary_sender()
            .map_err(|err| LedgerError::Transaction(err.to_string()))?;
        let recipient = transaction
            .primary_recipient()
            .map_err(|err| LedgerError::Transaction(err.to_string()))?;
        let amount = transaction
            .transfer_amount()
            .map_err(|err| LedgerError::Transaction(err.to_string()))?;
        let input_amount = transaction
            .transfer_input_amount()
            .map_err(|err| LedgerError::Transaction(err.to_string()))?;
        let expected_sender_nonce = transaction
            .nonce
            .checked_add(1)
            .ok_or(LedgerError::AmountOverflow)?;
        let sender_key = account_key(&sender);
        let recipient_key = account_key(&recipient);

        {
            let sender_state = states
                .get(&sender_key)
                .ok_or(LedgerError::AccountNotFound)?;
            if sender_state.nonce != expected_sender_nonce {
                return Err(LedgerError::InvalidNonce {
                    expected: expected_sender_nonce,
                    actual: sender_state.nonce,
                });
            }
            sender_state
                .balance
                .checked_add(input_amount)
                .ok_or(LedgerError::AmountOverflow)?;

            let recipient_state = states
                .get(&recipient_key)
                .ok_or(LedgerError::AccountNotFound)?;
            if recipient_state.balance < amount {
                return Err(LedgerError::InsufficientBalance {
                    available: recipient_state.balance,
                    required: amount,
                });
            }
        }

        let recipient_state = states
            .get_mut(&recipient_key)
            .ok_or(LedgerError::AccountNotFound)?;
        recipient_state.balance -= amount;

        let sender_state = states
            .get_mut(&sender_key)
            .ok_or(LedgerError::AccountNotFound)?;
        sender_state.balance += input_amount;
        sender_state.nonce -= 1;
        Ok(())
    }

    fn mark_rolled_back_created_recipient(
        &self,
        transaction: &Transaction,
        block_height: u64,
        states: &BTreeMap<Vec<u8>, AccountState>,
        account_deletes: &mut BTreeMap<Vec<u8>, ()>,
        account_creation_updates: &mut AccountCreationUpdates,
    ) -> Result<()> {
        let recipient = transaction
            .primary_recipient()
            .map_err(|err| LedgerError::Transaction(err.to_string()))?;
        if self.account_creation_height(&recipient)? != Some(block_height) {
            return Ok(());
        }
        let key = account_key(&recipient);
        let state = states.get(&key).ok_or(LedgerError::AccountNotFound)?;
        if state.is_empty() {
            account_deletes.insert(key, ());
            account_creation_updates.insert(account_creation_height_key(&recipient), None);
        }
        Ok(())
    }

    fn rollback_verified_burn_for_energy_from_states(
        transaction: &Transaction,
        states: &mut BTreeMap<Vec<u8>, AccountState>,
        ai_energy_updates: &mut AiEnergyStateUpdates,
    ) -> Result<()> {
        let data = transaction
            .burn_for_energy_data()
            .map_err(|err| LedgerError::Transaction(err.to_string()))?;
        let acquired_energy = burn_energy_v1(data.amount_na)
            .map_err(|err| LedgerError::Transaction(err.to_string()))?;
        let expected_nonce = transaction
            .nonce
            .checked_add(1)
            .ok_or(LedgerError::AmountOverflow)?;
        let owner_key = account_key(&data.owner);
        let owner_state = states.get(&owner_key).ok_or(LedgerError::AccountNotFound)?;
        if owner_state.nonce != expected_nonce {
            return Err(LedgerError::InvalidNonce {
                expected: expected_nonce,
                actual: owner_state.nonce,
            });
        }
        let restored_balance = owner_state
            .balance
            .checked_add(data.amount_na)
            .ok_or(LedgerError::AmountOverflow)?;

        let energy_key = ai_energy_state_key_v1(&data.owner);
        let current_energy_state = ai_energy_updates
            .get(&energy_key)
            .ok_or_else(|| {
                LedgerError::AiEnergy("AI energy state was not loaded before rollback".to_owned())
            })?
            .as_ref()
            .ok_or_else(|| {
                LedgerError::AiEnergy("AI energy state to rollback does not exist".to_owned())
            })?;
        let restored_burned_na = current_energy_state
            .cumulative_burned_na
            .checked_sub(data.amount_na)
            .ok_or_else(|| {
                LedgerError::AiEnergy(
                    "AI burned amount is smaller than the rollback amount".to_owned(),
                )
            })?;
        let restored_energy = current_energy_state
            .energy_from_burn
            .checked_sub(acquired_energy)
            .ok_or_else(|| {
                LedgerError::AiEnergy(
                    "AI burn energy is smaller than the rollback credit".to_owned(),
                )
            })?;
        let restored_energy_state = AiEnergyStateV1 {
            owner: data.owner,
            cumulative_burned_na: restored_burned_na,
            energy_from_burn: restored_energy,
        };

        let owner_state = states
            .get_mut(&owner_key)
            .ok_or(LedgerError::AccountNotFound)?;
        owner_state.balance = restored_balance;
        owner_state.nonce = transaction.nonce;
        ai_energy_updates.insert(
            energy_key,
            (!restored_energy_state.is_empty()).then_some(restored_energy_state),
        );
        Ok(())
    }

    fn load_privacy_next_position(&self) -> Result<u64> {
        let Some(bytes) = self
            .engine
            .get(LEDGER_STATE_CF, PRIVACY_NEXT_POSITION_KEY)
            .map_err(storage_error_to_ledger)?
        else {
            return Ok(0);
        };
        let mut reader = NulsReader::new(&bytes);
        let next_position = u64::decode(&mut reader)?;
        if !reader.is_finished() {
            return Err(LedgerError::Privacy(
                "trailing bytes after privacy next position".to_owned(),
            ));
        }
        Ok(next_position)
    }

    fn refresh_privacy_tree_root(&self, privacy_updates: &mut PrivacyStateUpdates) -> Result<()> {
        let commitments = self.privacy_commitments_by_position_with_updates(privacy_updates)?;
        let leaves = contiguous_privacy_commitments(&commitments)?;
        if privacy_updates.next_position != leaves.len() as u64 {
            return Err(LedgerError::Privacy(
                "privacy next position does not match Merkle leaf count".to_owned(),
            ));
        }
        let tree_root = PrivacyTreeRoot::new(
            leaves.len() as u64,
            privacy_merkle_root_from_commitments(leaves.iter().copied()),
        );
        privacy_updates.put(PRIVACY_CURRENT_ROOT_KEY.to_vec(), tree_root.encode_value());
        Ok(())
    }

    fn formal_privacy_leaves(&self, updates: &PrivacyStateUpdates) -> Result<Vec<NulsHash>> {
        let leaves = contiguous_privacy_commitments(
            &self.privacy_commitments_by_position_with_updates(updates)?,
        )?;
        if leaves.len() as u64 > (1u64 << 32) {
            return Err(LedgerError::Privacy(
                "formal privacy tree capacity exceeded".to_owned(),
            ));
        }
        for leaf in &leaves {
            nuls_transaction::privacy_circuit_validate_commitment(leaf).map_err(|_| {
                LedgerError::Privacy(
                    "non-formal commitment requires an explicit profile migration".to_owned(),
                )
            })?;
        }
        Ok(leaves)
    }

    fn load_formal_anchors(&self, updates: &PrivacyStateUpdates) -> Result<Vec<FormalAnchor>> {
        let bytes = if let Some(bytes) = updates.puts.get(PRIVACY_FORMAL_ANCHORS_KEY) {
            Some(bytes.clone())
        } else if updates
            .deletes
            .iter()
            .any(|key| key == PRIVACY_FORMAL_ANCHORS_KEY)
        {
            None
        } else {
            self.engine
                .get(LEDGER_STATE_CF, PRIVACY_FORMAL_ANCHORS_KEY)
                .map_err(storage_error_to_ledger)?
        };
        let Some(bytes) = bytes else {
            return Ok(Vec::new());
        };
        let mut reader = NulsReader::new(&bytes);
        if u8::decode(&mut reader)? != 3 {
            return Err(LedgerError::Privacy(
                "unsupported formal anchor history version".to_owned(),
            ));
        }
        let count = u64::decode(&mut reader)?;
        if count > MAX_FORMAL_PRIVACY_ANCHORS as u64 {
            return Err(LedgerError::Privacy(
                "formal anchor history exceeds its bound".to_owned(),
            ));
        }
        let mut history = Vec::<FormalAnchor>::new();
        let commitments = self.privacy_commitments_by_position_with_updates(updates)?;
        for _ in 0..count {
            let entry = FormalAnchor {
                leaf_count: u64::decode(&mut reader)?,
                root: NulsHash::decode(&mut reader)?,
                source_tx: NulsHash::decode(&mut reader)?,
            };
            if entry.leaf_count == 0
                || entry.leaf_count > updates.next_position
                || history
                    .last()
                    .is_some_and(|previous| previous.leaf_count >= entry.leaf_count)
            {
                return Err(LedgerError::Privacy(
                    "invalid formal anchor provenance order".to_owned(),
                ));
            }
            let last = commitments
                .get(&(entry.leaf_count - 1))
                .ok_or_else(|| LedgerError::Privacy("formal anchor source missing".to_owned()))?;
            let source = self
                .pending_or_stored_privacy_commitment(&privacy_commitment_key(last), updates)?
                .ok_or_else(|| {
                    LedgerError::Privacy("formal anchor source record missing".to_owned())
                })?;
            if source.tx_hash != entry.source_tx {
                return Err(LedgerError::Privacy(
                    "formal anchor source transaction mismatch".to_owned(),
                ));
            }
            nuls_transaction::privacy_circuit_validate_commitment(&entry.root)
                .map_err(|e| LedgerError::Privacy(e.to_string()))?;
            history.push(entry);
        }
        if !reader.is_finished() {
            return Err(LedgerError::Privacy(
                "trailing formal anchor history bytes".to_owned(),
            ));
        }
        Ok(history)
    }

    fn store_formal_anchors(updates: &mut PrivacyStateUpdates, history: &[FormalAnchor]) {
        let mut bytes = vec![3u8];
        (history.len() as u64).encode(&mut bytes);
        for entry in history {
            entry.leaf_count.encode(&mut bytes);
            entry.root.encode(&mut bytes);
            entry.source_tx.encode(&mut bytes);
        }
        updates.put(PRIVACY_FORMAL_ANCHORS_KEY.to_vec(), bytes);
    }

    fn record_formal_anchor(&self, updates: &mut PrivacyStateUpdates) -> Result<()> {
        let leaves = self.formal_privacy_leaves(updates)?;
        let Some(last) = leaves.last() else {
            return Ok(());
        };
        let source = self
            .pending_or_stored_privacy_commitment(&privacy_commitment_key(last), updates)?
            .ok_or_else(|| {
                LedgerError::Privacy("formal anchor source record missing".to_owned())
            })?;
        let mut history = self.load_formal_anchors(updates)?;
        let entry = FormalAnchor {
            leaf_count: leaves.len() as u64,
            root: privacy_circuit_merkle_root_from_commitments(leaves),
            source_tx: source.tx_hash,
        };
        if history.last() != Some(&entry) {
            history.push(entry);
        }
        if history.len() > MAX_FORMAL_PRIVACY_ANCHORS {
            history.drain(..history.len() - MAX_FORMAL_PRIVACY_ANCHORS);
        }
        Self::store_formal_anchors(updates, &history);
        Ok(())
    }

    fn rebuild_formal_anchors_after_rollback(
        &self,
        updates: &mut PrivacyStateUpdates,
    ) -> Result<()> {
        // Derive the bounded window from canonical remaining commitment records.
        // Thus rollback restores evicted ancestors without retaining unbounded
        // undo blobs, and no root from the removed branch remains authorized.
        let leaves = self.formal_privacy_leaves(updates)?;
        let mut history = Vec::new();
        let mut next_source = None;
        for index in (0..leaves.len()).rev() {
            let source = self
                .pending_or_stored_privacy_commitment(
                    &privacy_commitment_key(&leaves[index]),
                    updates,
                )?
                .ok_or_else(|| {
                    LedgerError::Privacy("formal anchor source record missing".to_owned())
                })?;
            if next_source != Some(source.tx_hash) {
                history.push(FormalAnchor {
                    leaf_count: index as u64 + 1,
                    root: privacy_circuit_merkle_root_from_commitments(
                        leaves[..=index].iter().copied(),
                    ),
                    source_tx: source.tx_hash,
                });
                if history.len() == MAX_FORMAL_PRIVACY_ANCHORS {
                    break;
                }
            }
            next_source = Some(source.tx_hash);
        }
        history.reverse();
        Self::store_formal_anchors(updates, &history);
        Ok(())
    }

    fn privacy_commitments_by_position(&self) -> Result<BTreeMap<u64, NulsHash>> {
        self.privacy_commitments_by_position_with_updates(&PrivacyStateUpdates::new(
            self.load_privacy_next_position()?,
        ))
    }

    fn privacy_commitments_by_position_with_updates(
        &self,
        privacy_updates: &PrivacyStateUpdates,
    ) -> Result<BTreeMap<u64, NulsHash>> {
        let mut commitments = BTreeMap::new();
        for (key, value) in self
            .engine
            .iterator(LEDGER_STATE_CF, PRIVACY_POSITION_PREFIX)
        {
            let position = privacy_position_from_key(&key)?;
            let commitment = privacy_commitment_from_position_value(&value)?;
            commitments.insert(position, commitment);
        }
        if commitments.is_empty() {
            for (key, value) in self
                .engine
                .iterator(LEDGER_STATE_CF, PRIVACY_COMMITMENT_PREFIX)
            {
                let Some(commitment) = privacy_commitment_from_key(&key) else {
                    continue;
                };
                let record = PrivacyCommitmentRecord::decode_value(&value)?;
                commitments.insert(record.position, commitment);
            }
        }

        for key in &privacy_updates.deletes {
            if let Ok(position) = privacy_position_from_key(key) {
                commitments.remove(&position);
            }
        }
        for (key, value) in &privacy_updates.puts {
            if let Ok(position) = privacy_position_from_key(key) {
                commitments.insert(position, privacy_commitment_from_position_value(value)?);
            }
        }
        Ok(commitments)
    }

    fn pending_or_stored_privacy_commitment(
        &self,
        key: &[u8],
        privacy_updates: &PrivacyStateUpdates,
    ) -> Result<Option<PrivacyCommitmentRecord>> {
        if privacy_updates.deletes.iter().any(|deleted| deleted == key) {
            return Ok(None);
        }
        if let Some(value) = privacy_updates.puts.get(key) {
            return PrivacyCommitmentRecord::decode_value(value).map(Some);
        }
        self.engine
            .get(LEDGER_STATE_CF, key)
            .map_err(storage_error_to_ledger)?
            .map(|bytes| PrivacyCommitmentRecord::decode_value(&bytes))
            .transpose()
    }

    fn pending_or_stored_privacy_nullifier(
        &self,
        key: &[u8],
        privacy_updates: &PrivacyStateUpdates,
    ) -> Result<Option<PrivacyNullifierRecord>> {
        if privacy_updates.deletes.iter().any(|deleted| deleted == key) {
            return Ok(None);
        }
        if let Some(value) = privacy_updates.puts.get(key) {
            return PrivacyNullifierRecord::decode_value(value).map(Some);
        }
        self.engine
            .get(LEDGER_STATE_CF, key)
            .map_err(storage_error_to_ledger)?
            .map(|bytes| PrivacyNullifierRecord::decode_value(&bytes))
            .transpose()
    }

    fn load_account(&self, address: &Address) -> Result<Option<AccountState>> {
        self.engine
            .get(LEDGER_STATE_CF, &account_key(address))
            .map_err(storage_error_to_ledger)?
            .map(|bytes| AccountState::decode_value(&bytes))
            .transpose()
    }

    fn account_creation_height(&self, address: &Address) -> Result<Option<u64>> {
        self.engine
            .get(LEDGER_STATE_CF, &account_creation_height_key(address))
            .map_err(storage_error_to_ledger)?
            .map(|bytes| {
                let mut reader = NulsReader::new(&bytes);
                let height = u64::decode(&mut reader)?;
                if !reader.is_finished() {
                    return Err(LedgerError::Transaction(
                        "trailing bytes after account creation height".to_owned(),
                    ));
                }
                Ok(height)
            })
            .transpose()
    }
}

pub struct LedgerBlockExecutor<E: ?Sized, C> {
    ledger: Ledger<E, C>,
    registry: CryptoRegistry,
}

impl<E, C> LedgerBlockExecutor<E, C>
where
    E: StorageEngine + ?Sized,
    C: StateCommitment,
{
    pub fn new(ledger: Ledger<E, C>, registry: CryptoRegistry) -> Self {
        Self { ledger, registry }
    }

    pub fn ledger(&self) -> &Ledger<E, C> {
        &self.ledger
    }
}

impl<E, C> BlockStateExecutor for LedgerBlockExecutor<E, C>
where
    E: StorageEngine + ?Sized,
    C: StateCommitment + Clone,
{
    fn execute_block(&self, block: &Block) -> nuls_block::Result<NulsHash> {
        self.ledger
            .commit_block_txs_at_height_with_registry(
                block.header.height,
                &block.transactions,
                &self.registry,
            )
            .map_err(|err| BlockError::Execution(err.to_string()))
    }
}

pub fn account_key(address: &Address) -> Vec<u8> {
    address.as_bytes().to_vec()
}

fn account_creation_height_key(address: &Address) -> Vec<u8> {
    let mut key =
        Vec::with_capacity(ACCOUNT_CREATION_HEIGHT_PREFIX.len() + address.as_bytes().len());
    key.extend_from_slice(ACCOUNT_CREATION_HEIGHT_PREFIX);
    key.extend_from_slice(address.as_bytes());
    key
}

pub fn ai_energy_state_key_v1(owner: &Address) -> Vec<u8> {
    let mut key = Vec::with_capacity(AI_ENERGY_STATE_PREFIX_V1.len() + owner.as_bytes().len());
    key.extend_from_slice(AI_ENERGY_STATE_PREFIX_V1);
    key.extend_from_slice(owner.as_bytes());
    key
}

pub fn privacy_commitment_key(commitment: &NulsHash) -> Vec<u8> {
    let mut key = Vec::with_capacity(PRIVACY_COMMITMENT_PREFIX.len() + NulsHash::LENGTH);
    key.extend_from_slice(PRIVACY_COMMITMENT_PREFIX);
    key.extend_from_slice(commitment.as_bytes());
    key
}

pub fn privacy_nullifier_key(nullifier: &NulsHash) -> Vec<u8> {
    let mut key = Vec::with_capacity(PRIVACY_NULLIFIER_PREFIX.len() + NulsHash::LENGTH);
    key.extend_from_slice(PRIVACY_NULLIFIER_PREFIX);
    key.extend_from_slice(nullifier.as_bytes());
    key
}

pub fn privacy_position_key(position: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(PRIVACY_POSITION_PREFIX.len() + std::mem::size_of::<u64>());
    key.extend_from_slice(PRIVACY_POSITION_PREFIX);
    key.extend_from_slice(&position.to_be_bytes());
    key
}

fn privacy_position_from_key(key: &[u8]) -> Result<u64> {
    let Some(position_bytes) = key.strip_prefix(PRIVACY_POSITION_PREFIX) else {
        return Err(LedgerError::Privacy(
            "privacy position key prefix mismatch".to_owned(),
        ));
    };
    let position_bytes: [u8; 8] = position_bytes.try_into().map_err(|_| {
        LedgerError::Privacy("privacy position key must contain an 8-byte position".to_owned())
    })?;
    Ok(u64::from_be_bytes(position_bytes))
}

fn privacy_commitment_from_key(key: &[u8]) -> Option<NulsHash> {
    let commitment_bytes = key.strip_prefix(PRIVACY_COMMITMENT_PREFIX)?;
    let commitment_bytes: [u8; NulsHash::LENGTH] = commitment_bytes.try_into().ok()?;
    Some(NulsHash::from_bytes(commitment_bytes))
}

fn privacy_commitment_from_position_value(value: &[u8]) -> Result<NulsHash> {
    let commitment_bytes: [u8; NulsHash::LENGTH] = value.try_into().map_err(|_| {
        LedgerError::Privacy("privacy position value must contain a 32-byte commitment".to_owned())
    })?;
    Ok(NulsHash::from_bytes(commitment_bytes))
}

fn contiguous_privacy_commitments(commitments: &BTreeMap<u64, NulsHash>) -> Result<Vec<NulsHash>> {
    let mut leaves = Vec::with_capacity(commitments.len());
    for (expected_position, (position, commitment)) in commitments.iter().enumerate() {
        if *position != expected_position as u64 {
            return Err(LedgerError::Privacy(
                "privacy commitment positions must be contiguous".to_owned(),
            ));
        }
        leaves.push(*commitment);
    }
    Ok(leaves)
}

fn privacy_merkle_root_from_commitments(
    commitments: impl IntoIterator<Item = NulsHash>,
) -> NulsHash {
    let mut level = commitments
        .into_iter()
        .map(|commitment| privacy_merkle_leaf_hash(&commitment))
        .collect::<Vec<_>>();
    if level.is_empty() {
        return NulsHash::default();
    }
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for chunk in level.chunks(2) {
            if let [left, right] = chunk {
                next.push(privacy_merkle_node_hash(left, right));
            } else {
                next.push(chunk[0]);
            }
        }
        level = next;
    }
    level[0]
}

fn privacy_merkle_witness_path(
    commitments: &[NulsHash],
    position: usize,
) -> Result<Vec<PrivacyWitnessNode>> {
    if position >= commitments.len() {
        return Err(LedgerError::Privacy(
            "privacy witness position is out of bounds".to_owned(),
        ));
    }
    let mut index = position;
    let mut level = commitments
        .iter()
        .map(privacy_merkle_leaf_hash)
        .collect::<Vec<_>>();
    let mut path = Vec::new();
    while level.len() > 1 {
        if index.is_multiple_of(2) {
            let sibling_index = index + 1;
            if sibling_index < level.len() {
                path.push(PrivacyWitnessNode {
                    sibling: level[sibling_index],
                    sibling_is_left: false,
                });
            }
        } else {
            path.push(PrivacyWitnessNode {
                sibling: level[index - 1],
                sibling_is_left: true,
            });
        }

        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for chunk in level.chunks(2) {
            if let [left, right] = chunk {
                next.push(privacy_merkle_node_hash(left, right));
            } else {
                next.push(chunk[0]);
            }
        }
        index /= 2;
        level = next;
    }
    Ok(path)
}

fn privacy_merkle_leaf_hash(commitment: &NulsHash) -> NulsHash {
    let mut preimage = Vec::with_capacity(PRIVACY_MERKLE_DOMAIN_LEAF.len() + NulsHash::LENGTH);
    preimage.extend_from_slice(PRIVACY_MERKLE_DOMAIN_LEAF);
    preimage.extend_from_slice(commitment.as_bytes());
    NulsHash::digest(preimage)
}

fn privacy_merkle_node_hash(left: &NulsHash, right: &NulsHash) -> NulsHash {
    let mut preimage = Vec::with_capacity(PRIVACY_MERKLE_DOMAIN_NODE.len() + 2 * NulsHash::LENGTH);
    preimage.extend_from_slice(PRIVACY_MERKLE_DOMAIN_NODE);
    preimage.extend_from_slice(left.as_bytes());
    preimage.extend_from_slice(right.as_bytes());
    NulsHash::digest(preimage)
}

fn storage_error_to_ledger(error: StorageError) -> LedgerError {
    LedgerError::Storage(error.to_string())
}

fn verify_privacy_proof_for_ledger(
    transaction: &Transaction,
    privacy_policy: &PrivacyProofPolicy,
) -> nuls_transaction::Result<()> {
    transaction.verify_privacy_proof_with_policy(privacy_policy)
}

fn verify_privacy_authorization_for_ledger(
    transaction: &Transaction,
    registry: &CryptoRegistry,
    privacy_policy: &PrivacyProofPolicy,
) -> nuls_transaction::Result<()> {
    transaction.verify_authorization_with_registry_and_privacy_policy(registry, privacy_policy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nuls_block::{Block, BlockExtension, BlockValidator};
    use nuls_core::{ChainId, NA_PER_NULS};
    use nuls_crypto::{Ed25519Engine, KeyPair};
    use nuls_storage::{DeterministicStateCommitment, MemoryEngine, StateCommitment, StateProof};
    use nuls_transaction::PrivacyValueBalanceWitness;

    fn ledger() -> Ledger<MemoryEngine, DeterministicStateCommitment> {
        Ledger::new_for_test(
            Arc::new(MemoryEngine::new()),
            Arc::new(Mutex::new(DeterministicStateCommitment::new())),
        )
    }

    fn append_formal_test_note(
        ledger: &Ledger<MemoryEngine, DeterministicStateCommitment>,
        updates: &mut PrivacyStateUpdates,
        index: u64,
    ) -> NulsHash {
        updates.put(
            PRIVACY_FORMAL_PROFILE_KEY.to_vec(),
            formal_privacy_profile_marker_value(),
        );
        let mut bytes = [0u8; NulsHash::LENGTH];
        bytes[..8].copy_from_slice(&(index + 1).to_le_bytes());
        let commitment = NulsHash::from_bytes(bytes);
        let record = PrivacyCommitmentRecord {
            position: updates.next_position,
            tx_hash: NulsHash::digest(index.to_le_bytes()),
            encrypted_note: vec![1],
        };
        updates.put(privacy_commitment_key(&commitment), record.encode_value());
        updates.put(
            privacy_position_key(record.position),
            commitment.as_bytes().to_vec(),
        );
        updates.next_position += 1;
        updates.set_next_position();
        ledger.record_formal_anchor(updates).unwrap();
        commitment
    }

    #[test]
    fn formal_profile_requires_explicit_identity_for_existing_privacy_state() {
        let ledger = ledger();
        ledger.validate_formal_privacy_profile().unwrap();
        assert!(
            ledger
                .engine
                .get(LEDGER_STATE_CF, PRIVACY_FORMAL_PROFILE_KEY)
                .unwrap()
                .is_none(),
            "read-only startup check must not mutate genesis"
        );
        let mut batch = WriteBatch::new();
        let legacy = PrivacyTreeRoot::new(1, NulsHash::digest(b"legacy"));
        batch.put(
            LEDGER_STATE_CF,
            PRIVACY_CURRENT_ROOT_KEY.to_vec(),
            legacy.encode_value(),
        );
        ledger.engine.write_batch(batch).unwrap();
        let error = ledger
            .validate_formal_privacy_profile()
            .unwrap_err()
            .to_string();
        assert!(error.contains("new genesis") && error.contains("offline migration"));
        assert!(ledger.formal_privacy_tree_root().is_err());
        assert_eq!(
            ledger.privacy_tree_root().unwrap(),
            legacy,
            "legacy query remains explicitly legacy"
        );
        let mut batch = WriteBatch::new();
        batch.put(
            LEDGER_STATE_CF,
            PRIVACY_FORMAL_PROFILE_KEY.to_vec(),
            b"old-profile".to_vec(),
        );
        ledger.engine.write_batch(batch).unwrap();
        assert!(ledger
            .validate_formal_privacy_profile()
            .unwrap_err()
            .to_string()
            .contains("profile/VK mismatch"));
    }

    #[test]
    fn local_secret_scan_pages_anonymous_notes_and_reads_historical_nvk2() {
        use nuls_transaction::{PrivacyNoteV2, ViewingKeyNoteEnvelopeV2};
        let ledger = ledger();
        let registry = CryptoRegistry::new();
        let (public, secret) = registry.kem_keygen(nuls_core::CryptoSuite::PqHigh).unwrap();
        let (other, other_secret) = registry.kem_keygen(nuls_core::CryptoSuite::PqHigh).unwrap();
        let mut batch = WriteBatch::new();
        for index in 0u64..3 {
            let receiver = if index == 1 { &other } else { &public };
            let note = PrivacyNoteV2 {
                amount: 7,
                asset_chain_id: 1,
                asset_id: 1,
                recipient_viewing_key: receiver.bytes.clone(),
                spending_key_commitment: nuls_transaction::privacy_circuit_spending_key_commitment(
                    &[7; 32],
                ),
                randomness: [index as u8 + 1; 32],
            };
            let encrypted_note = if index == 2 {
                ViewingKeyNoteEnvelopeV2::seal_for_viewing_key(
                    &registry,
                    receiver,
                    &note.to_bytes(),
                    b"scan",
                )
                .unwrap()
                .to_bytes()
            } else {
                note.encrypt(&registry, receiver, b"scan").unwrap()
            };
            let commitment = nuls_transaction::privacy_circuit_note_commitment(&note).unwrap();
            let record = PrivacyCommitmentRecord {
                position: index,
                tx_hash: NulsHash::digest(index.to_le_bytes()),
                encrypted_note,
            };
            batch.put(
                LEDGER_STATE_CF,
                privacy_commitment_key(&commitment),
                record.encode_value(),
            );
            batch.put(
                LEDGER_STATE_CF,
                privacy_position_key(index),
                commitment.as_bytes().to_vec(),
            );
        }
        batch.put(
            LEDGER_STATE_CF,
            PRIVACY_NEXT_POSITION_KEY.to_vec(),
            3u64.to_bytes(),
        );
        ledger.engine.write_batch(batch).unwrap();
        // Read compatibility does not activate or migrate this unmarked state.
        assert!(ledger.validate_formal_privacy_profile().is_err());
        let (first, cursor) = ledger
            .scan_privacy_notes_with_viewing_secret(
                &registry,
                &public.bytes,
                &secret,
                b"scan",
                1,
                None,
            )
            .unwrap();
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].position, 0);
        assert_eq!(cursor, Some(1));
        let (second, cursor) = ledger
            .scan_privacy_notes_with_viewing_secret(
                &registry,
                &public.bytes,
                &secret,
                b"scan",
                1,
                cursor,
            )
            .unwrap();
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].position, 2);
        assert_eq!(cursor, None);
        assert!(ledger
            .scan_privacy_notes_with_viewing_secret(
                &registry,
                &public.bytes,
                &other_secret,
                b"scan",
                10,
                None
            )
            .unwrap()
            .0
            .is_empty());
        assert!(ledger
            .scan_privacy_notes_with_viewing_secret(
                &registry,
                &public.bytes,
                &secret,
                b"wrong",
                10,
                None
            )
            .unwrap()
            .0
            .is_empty());
    }

    #[test]
    fn formal_initialization_metadata_rollback_preserves_genesis_profile_selection() {
        for preselected in [false, true] {
            let ledger = ledger();
            if preselected {
                ledger
                    .engine
                    .put(
                        LEDGER_STATE_CF,
                        PRIVACY_FORMAL_PROFILE_KEY,
                        &formal_privacy_profile_marker_value(),
                    )
                    .unwrap();
                ledger
                    .engine
                    .put(
                        LEDGER_STATE_CF,
                        PRIVACY_CURRENT_ROOT_KEY,
                        &PrivacyTreeRoot::empty().encode_value(),
                    )
                    .unwrap();
            }
            let source = NulsHash::digest(b"first formal transaction");
            let mut updates = PrivacyStateUpdates::new(0);
            ledger
                .ensure_formal_privacy_profile(&mut updates, source)
                .unwrap();
            updates.put(PRIVACY_CURRENT_ROOT_KEY.to_vec(), vec![99]);
            updates.put(PRIVACY_NATIVE_ASSET_TOTAL_KEY.to_vec(), vec![99]);
            ledger
                .restore_formal_initial_metadata(&mut updates, source)
                .unwrap();
            assert!(updates
                .deletes
                .iter()
                .any(|key| key == PRIVACY_FORMAL_INITIAL_STATE_KEY));
            if preselected {
                assert_eq!(
                    updates.puts.get(PRIVACY_FORMAL_PROFILE_KEY).unwrap(),
                    &formal_privacy_profile_marker_value()
                );
                assert_eq!(
                    updates.puts.get(PRIVACY_CURRENT_ROOT_KEY).unwrap(),
                    &PrivacyTreeRoot::empty().encode_value()
                );
            } else {
                assert!(!updates.puts.contains_key(PRIVACY_FORMAL_PROFILE_KEY));
                assert!(updates
                    .deletes
                    .iter()
                    .any(|key| key == PRIVACY_CURRENT_ROOT_KEY));
            }
            assert!(!updates.puts.contains_key(PRIVACY_NATIVE_ASSET_TOTAL_KEY));
        }
    }

    #[test]
    fn formal_tree_has_versioned_poseidon_witness_and_legacy_tree_is_unchanged() {
        let ledger = ledger();
        let mut updates = PrivacyStateUpdates::new(0);
        let commitment = append_formal_test_note(&ledger, &mut updates, 1);
        ledger.refresh_privacy_tree_root(&mut updates).unwrap();
        ledger
            .write_states_privacy_and_commit(
                &BTreeMap::new(),
                &BTreeMap::new(),
                &BTreeMap::new(),
                &updates,
                &BTreeMap::new(),
                &BTreeMap::new(),
            )
            .unwrap();
        let formal = ledger.formal_privacy_tree_root().unwrap();
        let witness = ledger.formal_privacy_witness(&commitment).unwrap().unwrap();
        assert_eq!(formal.profile, FORMAL_PRIVACY_TREE_PROFILE);
        assert_eq!(formal.root, witness.root);
        assert_eq!(witness.path.len(), 32);
        assert!(witness.verify());
        assert_ne!(ledger.privacy_tree_root().unwrap().root, formal.root);
        assert!(ledger
            .privacy_witness(&commitment)
            .unwrap()
            .unwrap()
            .verify());
    }

    #[test]
    fn formal_anchor_window_is_bounded_and_rollback_restores_canonical_sources() {
        let ledger = ledger();
        let mut updates = PrivacyStateUpdates::new(0);
        let mut commitments = Vec::new();
        for index in 0..MAX_FORMAL_PRIVACY_ANCHORS as u64 + 1 {
            commitments.push(append_formal_test_note(&ledger, &mut updates, index));
        }
        let history = ledger.load_formal_anchors(&updates).unwrap();
        assert_eq!(history.len(), MAX_FORMAL_PRIVACY_ANCHORS);
        assert_eq!(history[0].leaf_count, 2);
        let removed = history.last().unwrap().root;
        let last = commitments.pop().unwrap();
        updates.next_position -= 1;
        updates.delete(privacy_commitment_key(&last));
        updates.delete(privacy_position_key(updates.next_position));
        ledger
            .rebuild_formal_anchors_after_rollback(&mut updates)
            .unwrap();
        let history = ledger.load_formal_anchors(&updates).unwrap();
        assert_eq!(history.len(), MAX_FORMAL_PRIVACY_ANCHORS);
        assert_eq!(history[0].leaf_count, 1);
        assert!(!history.iter().any(|entry| entry.root == removed));
        let anchor = history[0].root;
        let mut nullifier = [0u8; NulsHash::LENGTH];
        nullifier[0] = 1;
        let mut data = PrivacyTransferData {
            inputs: vec![nuls_transaction::ShieldedInput {
                nullifier: NulsHash::from_bytes(nullifier),
                anchor,
            }],
            outputs: Vec::new(),
            transparent_input: 0,
            transparent_output: 1,
            fee: 0,
            proof: nuls_transaction::PrivacyProof::spend_output_v1(Vec::new()),
        };
        ledger
            .ensure_privacy_inputs_are_unspent(&data, &updates)
            .unwrap();
        data.inputs[0].anchor = removed;
        assert!(ledger
            .ensure_privacy_inputs_are_unspent(&data, &updates)
            .is_err());
        data.inputs[0].anchor = NulsHash::digest(b"unknown anchor");
        assert!(ledger
            .ensure_privacy_inputs_are_unspent(&data, &updates)
            .is_err());
        data.inputs[0].anchor = anchor;
        updates.put(
            privacy_nullifier_key(&data.inputs[0].nullifier),
            PrivacyNullifierRecord {
                spent_height: 1,
                tx_hash: NulsHash::digest(b"spent"),
            }
            .encode_value(),
        );
        assert!(ledger
            .ensure_privacy_inputs_are_unspent(&data, &updates)
            .is_err());
    }

    #[test]
    #[ignore = "real formal-profile Groth16 proving and ledger lifecycle"]
    fn formal_privacy_real_proof_shield_spend_unshield_and_shared_anchor() {
        use ark_groth16::Groth16;
        use ark_serialize::CanonicalSerialize;
        use ark_snark::SNARK;
        use ark_std::rand::{rngs::StdRng, SeedableRng};
        use nuls_transaction::*;
        let mut setup_public =
            vec![ark_bls12_381::Fr::from(0u64); PRIVACY_SPEND_OUTPUT_V1_PUBLIC_INPUTS];
        setup_public[0] = ark_bls12_381::Fr::from(PRIVACY_CIRCUIT_VERSION);
        setup_public[1] = ark_bls12_381::Fr::from(1u64);
        setup_public[2] = ark_bls12_381::Fr::from(TxType::ShieldTransfer as u16);
        let mut rng = StdRng::seed_from_u64(0x4e55_4c53_5a4b_5631);
        let (pk, vk) = Groth16::<ark_bls12_381::Bls12_381>::circuit_specific_setup(
            PrivacySpendOutputCircuit::setup(setup_public),
            &mut rng,
        )
        .unwrap();
        eprintln!("NSP3 fixture setup complete");
        let mut vk_bytes = Vec::new();
        vk.serialize_compressed(&mut vk_bytes).unwrap();
        assert_eq!(vk_bytes, privacy_spend_output_v1_verifying_key_bytes());
        let ledger = Ledger::new_with_privacy_policy(
            Arc::new(MemoryEngine::new()),
            Arc::new(Mutex::new(DeterministicStateCommitment::new())),
            PrivacyProofPolicy::production_with_fixed_spend_output_v1(),
        );
        let registry = CryptoRegistry::new();
        let chain = ChainId::new(1).unwrap();
        let sender = key(33);
        let address = sender.address(chain);
        let recipient = key(34).address(chain);
        ledger.create_account(address).unwrap();
        ledger.create_account(recipient).unwrap();
        ledger.credit(address, 1000).unwrap();
        let initial_state_root = ledger.state_root().unwrap();
        let mut shields = Vec::new();
        let (view_public, view_secret) =
            registry.kem_keygen(nuls_core::CryptoSuite::PqHigh).unwrap();
        let note = |amount, random| PrivacyNoteV2 {
            amount,
            asset_chain_id: 1,
            asset_id: 1,
            recipient_viewing_key: view_public.bytes.clone(),
            spending_key_commitment: privacy_circuit_spending_key_commitment(&[7; 32]),
            randomness: [random; 32],
        };
        let output = |note: &PrivacyNoteV2| {
            ShieldedOutput::from_note_for_spend_output_v1(
                &registry,
                &view_public,
                note,
                b"lifecycle",
            )
            .unwrap()
        };
        let mut prove_rng = StdRng::seed_from_u64(777);
        let mut proof_index = 0;
        let mut attach = |mut tx: Transaction, witness| {
            proof_index += 1;
            eprintln!("NSP3 lifecycle ordinary proof {proof_index}/5 started");
            let proof = prove_privacy_spend_output_v1_for_transaction_with_key(
                &pk,
                &tx,
                witness,
                &mut prove_rng,
            )
            .unwrap();
            eprintln!("NSP3 lifecycle ordinary proof {proof_index}/5 complete");
            let mut data = tx.privacy_transfer_data().unwrap();
            data.proof = PrivacyProof::spend_output_v1(proof);
            tx.tx_data = data.to_bytes();
            tx
        };
        let first_note = note(100, 1);
        let second_note = note(50, 2);
        for (nonce, value) in [(0, &first_note), (1, &second_note)] {
            let tx = Transaction::shield_transfer(
                chain,
                address,
                value.amount,
                1,
                output(value),
                nonce,
                nonce + 1,
            )
            .unwrap();
            let mut tx = attach(
                tx,
                PrivacySpendOutputWitnessBundle {
                    inputs: vec![],
                    outputs: vec![PrivacySpendOutputWitness {
                        note: value.clone(),
                    }],
                },
            );
            tx.sign(&Ed25519Engine, &sender).unwrap();
            shields.push(tx.clone());
            ledger
                .commit_block_txs_at_height_with_registry(nonce + 1, &[tx], &registry)
                .unwrap();
        }
        let first_cm = privacy_circuit_note_commitment(&first_note).unwrap();
        let second_cm = privacy_circuit_note_commitment(&second_note).unwrap();
        let first_path = ledger.formal_privacy_witness(&first_cm).unwrap().unwrap();
        let second_path = ledger.formal_privacy_witness(&second_cm).unwrap().unwrap();
        assert_eq!(first_path.root, second_path.root);
        let change = note(90, 3);
        let transfer = attach(
            Transaction::shielded_transfer(
                chain,
                vec![ShieldedInput::from_note_for_spend_output_v1(
                    &first_note,
                    &[7; 32],
                    first_path.root,
                )
                .unwrap()],
                vec![output(&change)],
                10,
                0,
                3,
            ),
            PrivacySpendOutputWitnessBundle {
                inputs: vec![PrivacySpendInputWitness {
                    note: first_note,
                    spending_key: [7; 32],
                    merkle_path: first_path.path,
                }],
                outputs: vec![PrivacySpendOutputWitness {
                    note: change.clone(),
                }],
            },
        );
        let withdraw = attach(
            Transaction::unshield_transfer(
                chain,
                vec![ShieldedInput::from_note_for_spend_output_v1(
                    &second_note,
                    &[7; 32],
                    second_path.root,
                )
                .unwrap()],
                vec![],
                vec![CoinTo {
                    address: recipient,
                    amount: 40,
                }],
                10,
                0,
                4,
            )
            .unwrap(),
            PrivacySpendOutputWitnessBundle {
                inputs: vec![PrivacySpendInputWitness {
                    note: second_note,
                    spending_key: [7; 32],
                    merkle_path: second_path.path,
                }],
                outputs: vec![],
            },
        );
        ledger
            .commit_block_txs_at_height_with_registry(
                3,
                &[transfer.clone(), withdraw.clone()],
                &registry,
            )
            .unwrap();
        assert_eq!(ledger.balance(&recipient).unwrap().unwrap().available, 40);
        assert_eq!(
            ledger
                .privacy_shielded_asset_total()
                .unwrap()
                .unwrap()
                .amount,
            90
        );
        assert!(ledger
            .commit_block_txs_at_height_with_registry(4, &[withdraw.clone()], &registry)
            .is_err());
        let (matches, _) = ledger
            .scan_privacy_notes_with_viewing_secret(
                &registry,
                &view_public.bytes,
                &view_secret,
                b"lifecycle",
                10,
                None,
            )
            .unwrap();
        assert_eq!(matches.len(), 3);
        let change_cm = privacy_circuit_note_commitment(&change).unwrap();
        let change_path = ledger.formal_privacy_witness(&change_cm).unwrap().unwrap();
        let final_withdraw = attach(
            Transaction::unshield_transfer(
                chain,
                vec![ShieldedInput::from_note_for_spend_output_v1(
                    &change,
                    &[7; 32],
                    change_path.root,
                )
                .unwrap()],
                vec![],
                vec![CoinTo {
                    address: recipient,
                    amount: 90,
                }],
                0,
                0,
                5,
            )
            .unwrap(),
            PrivacySpendOutputWitnessBundle {
                inputs: vec![PrivacySpendInputWitness {
                    note: change,
                    spending_key: [7; 32],
                    merkle_path: change_path.path,
                }],
                outputs: vec![],
            },
        );
        ledger
            .commit_block_txs_at_height_with_registry(4, &[final_withdraw.clone()], &registry)
            .unwrap();
        assert_eq!(ledger.balance(&recipient).unwrap().unwrap().available, 130);
        assert_eq!(
            ledger
                .privacy_shielded_asset_total()
                .unwrap()
                .unwrap()
                .amount,
            0
        );
        ledger
            .rollback_block_txs_at_height_with_registry(4, &[final_withdraw], &registry)
            .unwrap();
        ledger
            .rollback_block_txs_at_height_with_registry(
                3,
                &[transfer.clone(), withdraw.clone()],
                &registry,
            )
            .unwrap();
        assert_eq!(
            ledger.formal_privacy_tree_root().unwrap().root,
            first_path.root
        );
        ledger
            .commit_block_txs_at_height_with_registry(
                3,
                &[transfer.clone(), withdraw.clone()],
                &registry,
            )
            .unwrap();
        ledger
            .rollback_block_txs_at_height_with_registry(3, &[transfer, withdraw], &registry)
            .unwrap();
        ledger
            .rollback_block_txs_at_height_with_registry(2, &[shields[1].clone()], &registry)
            .unwrap();
        ledger
            .rollback_block_txs_at_height_with_registry(1, &[shields[0].clone()], &registry)
            .unwrap();
        assert_eq!(ledger.state_root().unwrap(), initial_state_root);
        ledger.validate_formal_privacy_profile().unwrap();
        assert!(ledger
            .engine
            .get(LEDGER_STATE_CF, PRIVACY_FORMAL_PROFILE_KEY)
            .unwrap()
            .is_none());
    }

    #[derive(Clone, Default)]
    struct CommitFailureInjection {
        inner: DeterministicStateCommitment,
    }

    impl StateCommitment for CommitFailureInjection {
        fn root(&self) -> NulsHash {
            self.inner.root()
        }

        fn get_proof(&self, key: &[u8]) -> nuls_storage::Result<StateProof> {
            self.inner.get_proof(key)
        }

        fn verify_proof(
            root: &NulsHash,
            key: &[u8],
            value: &[u8],
            proof: &StateProof,
        ) -> nuls_storage::Result<bool> {
            DeterministicStateCommitment::verify_proof(root, key, value, proof)
        }

        fn update(&mut self, key: &[u8], value: &[u8]) -> nuls_storage::Result<()> {
            self.inner.update(key, value)
        }

        fn delete(&mut self, key: &[u8]) -> nuls_storage::Result<()> {
            self.inner.delete(key)
        }

        fn commit(&mut self) -> nuls_storage::Result<NulsHash> {
            Err(StorageError::Io("injected commitment failure".to_owned()))
        }
    }

    fn key(seed: u8) -> KeyPair {
        KeyPair::from_ed25519_seed([seed; 32])
    }

    fn privacy_hash(label: &[u8], seed: u8) -> NulsHash {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(label);
        bytes.push(seed);
        NulsHash::digest(bytes)
    }

    fn shielded_input(seed: u8) -> nuls_transaction::ShieldedInput {
        nuls_transaction::ShieldedInput {
            nullifier: privacy_hash(b"nf", seed),
            anchor: privacy_hash(b"anchor", seed),
        }
    }

    fn shielded_output(seed: u8) -> nuls_transaction::ShieldedOutput {
        nuls_transaction::ShieldedOutput {
            commitment: privacy_hash(b"cm", seed),
            encrypted_note: vec![seed; 64],
        }
    }

    fn shielded_output_for_viewing_key(
        seed: u8,
        viewing_key: &[u8],
    ) -> nuls_transaction::ShieldedOutput {
        nuls_transaction::ShieldedOutput {
            commitment: privacy_hash(b"cm", seed),
            encrypted_note: nuls_transaction::encode_viewing_key_note(viewing_key, &[seed; 24]),
        }
    }

    fn signed_transfer(
        sender: &KeyPair,
        recipient: Address,
        chain_id: ChainId,
        amount: Amount,
        nonce: u64,
    ) -> Transaction {
        let engine = Ed25519Engine;
        let mut tx = Transaction::transfer(
            chain_id,
            sender.address(chain_id),
            recipient,
            amount,
            nonce,
            1,
        );
        tx.sign(&engine, sender).unwrap();
        tx
    }

    fn signed_transfer_with_fee(
        sender: &KeyPair,
        recipient: Address,
        chain_id: ChainId,
        amount: Amount,
        fee: Amount,
        nonce: u64,
    ) -> Transaction {
        let engine = Ed25519Engine;
        let mut tx = Transaction::transfer(
            chain_id,
            sender.address(chain_id),
            recipient,
            amount,
            nonce,
            1,
        );
        tx.coin_data.from[0].amount = amount.checked_add(fee).unwrap();
        tx.sign(&engine, sender).unwrap();
        tx
    }

    fn signed_burn_for_energy(
        owner: &KeyPair,
        chain_id: ChainId,
        amount_na: Amount,
        nonce: u64,
    ) -> Transaction {
        let mut tx = Transaction::burn_for_energy_v1(
            chain_id,
            owner.address(chain_id),
            amount_na,
            nonce,
            204,
        );
        tx.sign(&Ed25519Engine, owner).unwrap();
        tx
    }

    fn funded_ledger(
        alice: &KeyPair,
        bob: &KeyPair,
        chain_id: ChainId,
    ) -> Ledger<MemoryEngine, DeterministicStateCommitment> {
        let ledger = ledger();
        ledger.create_account(alice.address(chain_id)).unwrap();
        ledger.create_account(bob.address(chain_id)).unwrap();
        ledger
            .credit(alice.address(chain_id), 5 * NA_PER_NULS)
            .unwrap();
        ledger
    }

    #[test]
    fn account_state_round_trips_through_protocol_bytes() {
        let chain_id = ChainId::new(1).unwrap();
        let address = key(1).address(chain_id);
        let state = AccountState {
            address,
            balance: 42,
            nonce: 7,
            locked_balance: 11,
            locked_coinbase_rewards: vec![LockedCoinbaseReward {
                amount: 5,
                unlock_height: 9,
                released_at_height: None,
            }],
        };

        assert_eq!(
            AccountState::decode_value(&state.encode_value()).unwrap(),
            state
        );

        let mut legacy = Vec::new();
        address.encode(&mut legacy);
        42u128.encode(&mut legacy);
        7u64.encode(&mut legacy);
        assert_eq!(
            AccountState::decode_value(&legacy).unwrap(),
            AccountState {
                address,
                balance: 42,
                nonce: 7,
                locked_balance: 0,
                locked_coinbase_rewards: Vec::new(),
            }
        );
    }

    #[test]
    fn create_credit_and_query_balance() {
        let ledger = ledger();
        let chain_id = ChainId::new(1).unwrap();
        let address = key(1).address(chain_id);

        ledger.create_account(address).unwrap();
        ledger.credit(address, 10 * NA_PER_NULS).unwrap();

        assert_eq!(
            ledger.balance(&address).unwrap(),
            Some(Balance {
                available: 10 * NA_PER_NULS,
                frozen: 0,
                total: 10 * NA_PER_NULS,
                nonce: 0,
            })
        );
    }

    #[test]
    fn commitment_failure_leaves_storage_and_live_root_unchanged() {
        let chain_id = ChainId::new(1).unwrap();
        let address = key(42).address(chain_id);
        let engine = Arc::new(MemoryEngine::new());
        let ledger = Ledger::new_for_test(
            Arc::clone(&engine),
            Arc::new(Mutex::new(CommitFailureInjection::default())),
        );

        assert!(matches!(
            ledger.create_account(address),
            Err(LedgerError::Storage(_))
        ));
        assert_eq!(
            engine.get(LEDGER_STATE_CF, address.as_bytes()).unwrap(),
            None
        );
        assert_eq!(ledger.state_root().unwrap(), NulsHash::default());
    }

    #[test]
    fn synchronize_evm_eoa_states_keeps_native_ledger_canonical() {
        let ledger = ledger();
        let chain_id = ChainId::new(1).unwrap();
        let alice = key(11).address(chain_id);
        let bob = key(12).address(chain_id);
        ledger.create_account(alice).unwrap();
        ledger.credit(alice, 10 * NA_PER_NULS).unwrap();

        ledger
            .synchronize_evm_eoa_states(&[
                EvmEoaState {
                    address: alice,
                    balance: 7 * NA_PER_NULS,
                    nonce: 3,
                },
                EvmEoaState {
                    address: bob,
                    balance: 3 * NA_PER_NULS,
                    nonce: 0,
                },
            ])
            .unwrap();

        assert_eq!(
            ledger.balance(&alice).unwrap().unwrap().available,
            7 * NA_PER_NULS
        );
        assert_eq!(ledger.nonce(&alice).unwrap(), Some(3));
        assert_eq!(
            ledger.balance(&bob).unwrap().unwrap().available,
            3 * NA_PER_NULS
        );
        assert_eq!(ledger.nonce(&bob).unwrap(), Some(0));
    }

    #[test]
    fn verify_coin_data_checks_nonce_and_balance_without_mutation() {
        let ledger = ledger();
        let chain_id = ChainId::new(1).unwrap();
        let alice = key(1);
        let bob = key(2);
        let alice_address = alice.address(chain_id);
        let bob_address = bob.address(chain_id);
        ledger.create_account(alice_address).unwrap();
        ledger.create_account(bob_address).unwrap();
        ledger.credit(alice_address, 2 * NA_PER_NULS).unwrap();

        let tx = signed_transfer(&alice, bob_address, chain_id, NA_PER_NULS, 0);
        ledger.verify_coin_data(&tx).unwrap();

        assert_eq!(
            ledger.account(&alice_address).unwrap().unwrap().balance,
            2 * NA_PER_NULS
        );
        assert_eq!(ledger.account(&alice_address).unwrap().unwrap().nonce, 0);
    }

    #[test]
    fn commit_block_transfers_updates_balances_nonces_and_state_root() {
        let ledger = ledger();
        let registry = CryptoRegistry::new();
        let chain_id = ChainId::new(1).unwrap();
        let alice = key(1);
        let bob = key(2);
        let alice_address = alice.address(chain_id);
        let bob_address = bob.address(chain_id);
        ledger.create_account(alice_address).unwrap();
        ledger.create_account(bob_address).unwrap();
        ledger.credit(alice_address, 5 * NA_PER_NULS).unwrap();

        let tx_0 = signed_transfer(&alice, bob_address, chain_id, NA_PER_NULS, 0);
        let tx_1 = signed_transfer(&alice, bob_address, chain_id, 2 * NA_PER_NULS, 1);
        let root = ledger
            .commit_block_txs_with_registry(&[tx_0, tx_1], &registry)
            .unwrap();

        assert_ne!(root, NulsHash::default());
        assert_eq!(
            ledger.account(&alice_address).unwrap().unwrap().balance,
            2 * NA_PER_NULS
        );
        assert_eq!(ledger.account(&alice_address).unwrap().unwrap().nonce, 2);
        assert_eq!(
            ledger.account(&bob_address).unwrap().unwrap().balance,
            3 * NA_PER_NULS
        );
    }

    #[test]
    fn transfer_creates_a_new_recipient_and_rollback_restores_the_original_state() {
        let ledger = ledger();
        let registry = CryptoRegistry::new();
        let chain_id = ChainId::new(1).unwrap();
        let alice = key(41);
        let recipient = key(42).address(chain_id);
        let alice_address = alice.address(chain_id);
        ledger.create_account(alice_address).unwrap();
        ledger.credit(alice_address, 2 * NA_PER_NULS).unwrap();
        let root_before = ledger.state_root().unwrap();
        let transaction = signed_transfer(&alice, recipient, chain_id, NA_PER_NULS, 0);

        ledger.verify_coin_data(&transaction).unwrap();
        ledger
            .commit_block_txs_at_height_with_registry(
                77,
                std::slice::from_ref(&transaction),
                &registry,
            )
            .unwrap();

        assert_eq!(
            ledger.balance(&recipient).unwrap().unwrap(),
            Balance {
                available: NA_PER_NULS,
                frozen: 0,
                total: NA_PER_NULS,
                nonce: 0,
            }
        );
        assert_eq!(
            ledger.account_creation_height(&recipient).unwrap(),
            Some(77)
        );

        let rolled_back = ledger
            .rollback_block_txs_at_height_with_registry(
                77,
                std::slice::from_ref(&transaction),
                &registry,
            )
            .unwrap();
        assert_eq!(rolled_back, root_before);
        assert_eq!(ledger.account(&recipient).unwrap(), None);
        assert_eq!(ledger.account_creation_height(&recipient).unwrap(), None);
        assert_eq!(
            ledger.balance(&alice_address).unwrap().unwrap().available,
            2 * NA_PER_NULS
        );
    }

    #[test]
    fn transfer_fee_debits_sender_without_crediting_recipient_and_rolls_back() {
        let ledger = ledger();
        let registry = CryptoRegistry::new();
        let chain_id = ChainId::new(1).unwrap();
        let alice = key(1);
        let bob = key(2);
        let alice_address = alice.address(chain_id);
        let bob_address = bob.address(chain_id);
        ledger.create_account(alice_address).unwrap();
        ledger.create_account(bob_address).unwrap();
        ledger.credit(alice_address, 5 * NA_PER_NULS).unwrap();

        let fee = 123;
        let tx = signed_transfer_with_fee(&alice, bob_address, chain_id, NA_PER_NULS, fee, 0);
        ledger
            .commit_block_txs_with_registry(std::slice::from_ref(&tx), &registry)
            .unwrap();

        assert_eq!(
            ledger.balance(&alice_address).unwrap().unwrap().available,
            4 * NA_PER_NULS - fee
        );
        assert_eq!(
            ledger.balance(&bob_address).unwrap().unwrap().available,
            NA_PER_NULS
        );

        ledger
            .rollback_block_txs_with_registry(std::slice::from_ref(&tx), &registry)
            .unwrap();
        assert_eq!(
            ledger.balance(&alice_address).unwrap().unwrap().available,
            5 * NA_PER_NULS
        );
        assert_eq!(ledger.balance(&bob_address).unwrap().unwrap().available, 0);
    }

    #[test]
    fn burn_for_energy_is_committed_replay_safe_and_exactly_rollbackable() {
        let ledger = ledger();
        let registry = CryptoRegistry::new();
        let chain_id = ChainId::new(1).unwrap();
        let owner = key(75);
        let owner_address = owner.address(chain_id);
        ledger.create_account(owner_address).unwrap();
        ledger.credit(owner_address, 200 * NA_PER_NULS).unwrap();
        let original_account = ledger.account(&owner_address).unwrap().unwrap();
        let original_root = ledger.state_root().unwrap();
        let tx = signed_burn_for_energy(&owner, chain_id, 101 * NA_PER_NULS, 0);

        let committed_root = ledger
            .commit_block_txs_with_registry(std::slice::from_ref(&tx), &registry)
            .unwrap();
        assert_ne!(committed_root, original_root);
        assert_eq!(
            ledger.account(&owner_address).unwrap().unwrap(),
            AccountState {
                balance: 99 * NA_PER_NULS,
                nonce: 1,
                ..original_account.clone()
            }
        );
        assert_eq!(
            ledger.ai_energy_state(&owner_address).unwrap(),
            Some(AiEnergyStateV1 {
                owner: owner_address,
                cumulative_burned_na: 101 * NA_PER_NULS,
                energy_from_burn: 111_200,
            })
        );

        let replay_account = ledger.account(&owner_address).unwrap().unwrap();
        let replay_energy = ledger.ai_energy_state(&owner_address).unwrap();
        assert!(matches!(
            ledger.commit_block_txs_with_registry(std::slice::from_ref(&tx), &registry),
            Err(LedgerError::InvalidNonce {
                expected: 1,
                actual: 0
            })
        ));
        assert_eq!(ledger.state_root().unwrap(), committed_root);
        assert_eq!(
            ledger.account(&owner_address).unwrap().unwrap(),
            replay_account
        );
        assert_eq!(
            ledger.ai_energy_state(&owner_address).unwrap(),
            replay_energy
        );

        let rolled_back_root = ledger
            .rollback_block_txs_with_registry(std::slice::from_ref(&tx), &registry)
            .unwrap();
        assert_eq!(rolled_back_root, original_root);
        assert_eq!(
            ledger.account(&owner_address).unwrap().unwrap(),
            original_account
        );
        assert_eq!(ledger.ai_energy_state(&owner_address).unwrap(), None);
    }

    #[test]
    fn rejected_burn_for_energy_leaves_account_energy_and_root_unchanged() {
        let ledger = ledger();
        let registry = CryptoRegistry::new();
        let chain_id = ChainId::new(1).unwrap();
        let owner = key(76);
        let owner_address = owner.address(chain_id);
        ledger.create_account(owner_address).unwrap();
        ledger.credit(owner_address, NA_PER_NULS).unwrap();
        let original_account = ledger.account(&owner_address).unwrap().unwrap();
        let original_root = ledger.state_root().unwrap();

        let insufficient = signed_burn_for_energy(&owner, chain_id, 2 * NA_PER_NULS, 0);
        assert!(matches!(
            ledger.commit_block_txs_with_registry(std::slice::from_ref(&insufficient), &registry),
            Err(LedgerError::InsufficientBalance { .. })
        ));
        assert_eq!(
            ledger.account(&owner_address).unwrap().unwrap(),
            original_account
        );
        assert_eq!(ledger.ai_energy_state(&owner_address).unwrap(), None);
        assert_eq!(ledger.state_root().unwrap(), original_root);

        let mut tampered = signed_burn_for_energy(&owner, chain_id, NA_PER_NULS, 0);
        tampered.tx_data.push(0);
        assert!(ledger
            .commit_block_txs_with_registry(std::slice::from_ref(&tampered), &registry)
            .is_err());
        assert_eq!(
            ledger.account(&owner_address).unwrap().unwrap(),
            original_account
        );
        assert_eq!(ledger.ai_energy_state(&owner_address).unwrap(), None);
        assert_eq!(ledger.state_root().unwrap(), original_root);
    }

    #[cfg(unix)]
    #[test]
    fn burn_for_energy_survives_redb_reopen_and_can_still_be_rolled_back() {
        use nuls_storage::{RedbEngine, StorageBackend, StorageConfig};
        use std::time::{SystemTime, UNIX_EPOCH};

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("nuls-ledger-burn-for-energy-reopen-{unique}.redb"));
        let config = StorageConfig {
            backend: StorageBackend::Redb,
        };
        let registry = CryptoRegistry::new();
        let chain_id = ChainId::new(1).unwrap();
        let owner = key(77);
        let owner_address = owner.address(chain_id);
        let tx = signed_burn_for_energy(&owner, chain_id, 101 * NA_PER_NULS, 0);

        let engine = Arc::new(RedbEngine::open(&path, &config).unwrap());
        let ledger = Ledger::new(
            Arc::clone(&engine),
            Arc::new(Mutex::new(DeterministicStateCommitment::new())),
        );
        ledger.create_account(owner_address).unwrap();
        ledger.credit(owner_address, 200 * NA_PER_NULS).unwrap();
        let original_root = ledger.state_root().unwrap();
        let committed_root = ledger
            .commit_block_txs_with_registry(std::slice::from_ref(&tx), &registry)
            .unwrap();
        drop(ledger);
        drop(engine);

        let engine = Arc::new(RedbEngine::open(&path, &config).unwrap());
        let mut commitment = DeterministicStateCommitment::new();
        for (key, value) in engine.iterator(LEDGER_STATE_CF, b"") {
            commitment.update(&key, &value).unwrap();
        }
        assert_eq!(commitment.commit().unwrap(), committed_root);
        let reopened = Ledger::new(Arc::clone(&engine), Arc::new(Mutex::new(commitment)));
        assert_eq!(
            reopened.ai_energy_state(&owner_address).unwrap(),
            Some(AiEnergyStateV1 {
                owner: owner_address,
                cumulative_burned_na: 101 * NA_PER_NULS,
                energy_from_burn: 111_200,
            })
        );
        assert!(matches!(
            reopened.commit_block_txs_with_registry(std::slice::from_ref(&tx), &registry),
            Err(LedgerError::InvalidNonce { .. })
        ));
        assert_eq!(reopened.state_root().unwrap(), committed_root);
        assert_eq!(
            reopened
                .rollback_block_txs_with_registry(std::slice::from_ref(&tx), &registry)
                .unwrap(),
            original_root
        );
        assert_eq!(reopened.ai_energy_state(&owner_address).unwrap(), None);
        drop(reopened);
        drop(engine);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn privacy_shield_and_shielded_transfer_update_commitments_nullifiers_and_rollback() {
        let ledger = ledger();
        let registry = CryptoRegistry::new();
        let chain_id = ChainId::new(1).unwrap();
        let alice = key(1);
        let alice_address = alice.address(chain_id);
        ledger.create_account(alice_address).unwrap();
        ledger.credit(alice_address, 5 * NA_PER_NULS).unwrap();

        let first_output = shielded_output(1);
        let mut shield = Transaction::shield_transfer(
            chain_id,
            alice_address,
            2 * NA_PER_NULS,
            100,
            first_output.clone(),
            0,
            42,
        )
        .unwrap();
        shield.sign(&Ed25519Engine, &alice).unwrap();

        ledger
            .commit_block_txs_at_height_with_registry(1, std::slice::from_ref(&shield), &registry)
            .unwrap();
        assert_eq!(
            ledger.balance(&alice_address).unwrap().unwrap(),
            Balance {
                available: 3 * NA_PER_NULS - 100,
                frozen: 0,
                total: 3 * NA_PER_NULS - 100,
                nonce: 1,
            }
        );
        let stored_first = ledger
            .privacy_commitment(&first_output.commitment)
            .unwrap()
            .unwrap();
        assert_eq!(stored_first.position, 0);
        assert_eq!(stored_first.encrypted_note, first_output.encrypted_note);
        let root_after_first = ledger.privacy_tree_root().unwrap();
        assert_eq!(root_after_first.leaf_count, 1);
        assert_ne!(root_after_first.root, NulsHash::default());
        let first_witness = ledger
            .privacy_witness(&first_output.commitment)
            .unwrap()
            .unwrap();
        assert_eq!(first_witness.position, 0);
        assert_eq!(first_witness.root, root_after_first.root);
        assert!(first_witness.path.is_empty());
        assert!(first_witness.verify());

        let spent_input = shielded_input(2);
        let second_output = shielded_output(3);
        let shielded = Transaction::shielded_transfer(
            chain_id,
            vec![spent_input.clone()],
            vec![second_output.clone()],
            7,
            0,
            43,
        );
        ledger
            .commit_block_txs_at_height_with_registry(2, std::slice::from_ref(&shielded), &registry)
            .unwrap();
        assert!(ledger
            .privacy_nullifier_spent(&spent_input.nullifier)
            .unwrap());
        assert_eq!(
            ledger
                .privacy_commitment(&second_output.commitment)
                .unwrap()
                .unwrap()
                .position,
            1
        );
        let root_after_second = ledger.privacy_tree_root().unwrap();
        assert_eq!(root_after_second.leaf_count, 2);
        assert_ne!(root_after_second.root, root_after_first.root);
        let first_witness_after_second = ledger
            .privacy_witness(&first_output.commitment)
            .unwrap()
            .unwrap();
        assert_eq!(first_witness_after_second.path.len(), 1);
        assert_eq!(first_witness_after_second.root, root_after_second.root);
        assert!(first_witness_after_second.verify());
        let second_witness = ledger
            .privacy_witness(&second_output.commitment)
            .unwrap()
            .unwrap();
        assert_eq!(second_witness.position, 1);
        assert_eq!(second_witness.path.len(), 1);
        assert!(second_witness.verify());

        let duplicate_spend = Transaction::shielded_transfer(
            chain_id,
            vec![spent_input.clone()],
            vec![shielded_output(4)],
            1,
            0,
            44,
        );
        assert!(matches!(
            ledger
                .commit_block_txs_at_height_with_registry(3, &[duplicate_spend], &registry)
                .unwrap_err(),
            LedgerError::Privacy(_)
        ));

        ledger
            .rollback_block_txs_at_height_with_registry(
                2,
                std::slice::from_ref(&shielded),
                &registry,
            )
            .unwrap();
        assert!(!ledger
            .privacy_nullifier_spent(&spent_input.nullifier)
            .unwrap());
        assert!(ledger
            .privacy_commitment(&second_output.commitment)
            .unwrap()
            .is_none());
        assert!(ledger
            .privacy_witness(&second_output.commitment)
            .unwrap()
            .is_none());
        assert_eq!(ledger.privacy_tree_root().unwrap(), root_after_first);

        ledger
            .rollback_block_txs_at_height_with_registry(1, std::slice::from_ref(&shield), &registry)
            .unwrap();
        assert_eq!(
            ledger.balance(&alice_address).unwrap().unwrap().available,
            5 * NA_PER_NULS
        );
        assert_eq!(ledger.nonce(&alice_address).unwrap(), Some(0));
        assert!(ledger
            .privacy_commitment(&first_output.commitment)
            .unwrap()
            .is_none());
        assert_eq!(
            ledger.privacy_tree_root().unwrap(),
            PrivacyTreeRoot::empty()
        );
    }

    #[test]
    fn privacy_ordinary_to_privacy_to_privacy_to_ordinary_transfer() {
        let ledger = ledger();
        let registry = CryptoRegistry::new();
        let chain_id = ChainId::new(1).unwrap();
        let ordinary_sender = key(31);
        let ordinary_recipient = key(32);
        let sender_address = ordinary_sender.address(chain_id);
        let recipient_address = ordinary_recipient.address(chain_id);
        let shield_amount = 2 * NA_PER_NULS;

        ledger.create_account(sender_address).unwrap();
        ledger.create_account(recipient_address).unwrap();
        ledger.credit(sender_address, 5 * NA_PER_NULS).unwrap();

        // Ordinary account -> privacy account B.
        let privacy_b_output = shielded_output_for_viewing_key(101, b"privacy-account-b");
        let shield_fee = 100;
        let mut shield = Transaction::shield_transfer(
            chain_id,
            sender_address,
            shield_amount,
            shield_fee,
            privacy_b_output.clone(),
            0,
            101,
        )
        .unwrap();
        shield.sign(&Ed25519Engine, &ordinary_sender).unwrap();
        PrivacyValueBalanceWitness {
            input_amounts: Vec::new(),
            output_amounts: vec![shield_amount],
            transparent_input: shield_amount,
            transparent_output: 0,
            fee: shield_fee,
        }
        .validate_for_transaction(TxType::ShieldTransfer)
        .unwrap();
        ledger
            .commit_block_txs_at_height_with_registry(1, std::slice::from_ref(&shield), &registry)
            .unwrap();
        assert_eq!(
            ledger.balance(&sender_address).unwrap().unwrap().available,
            5 * NA_PER_NULS - shield_amount - shield_fee
        );
        assert_eq!(ledger.nonce(&sender_address).unwrap(), Some(1));
        let root_after_shield = ledger.privacy_tree_root().unwrap();
        assert_eq!(root_after_shield.leaf_count, 1);

        // Privacy account B -> privacy account C.
        let privacy_b_input = nuls_transaction::ShieldedInput {
            nullifier: privacy_hash(b"nf", 101),
            anchor: root_after_shield.root,
        };
        let privacy_c_output = shielded_output_for_viewing_key(102, b"privacy-account-c");
        let privacy_change_output = shielded_output_for_viewing_key(103, b"privacy-account-b");
        let private_fee = 7;
        let private_recipient_amount = 15 * NA_PER_NULS / 10;
        let private_change_amount = shield_amount - private_recipient_amount - private_fee;
        let shielded = Transaction::shielded_transfer(
            chain_id,
            vec![privacy_b_input.clone()],
            vec![privacy_c_output.clone(), privacy_change_output.clone()],
            private_fee,
            0,
            102,
        );
        PrivacyValueBalanceWitness {
            input_amounts: vec![shield_amount],
            output_amounts: vec![private_recipient_amount, private_change_amount],
            transparent_input: 0,
            transparent_output: 0,
            fee: private_fee,
        }
        .validate_for_transaction(TxType::ShieldedTransfer)
        .unwrap();
        ledger
            .commit_block_txs_at_height_with_registry(2, std::slice::from_ref(&shielded), &registry)
            .unwrap();
        assert!(ledger
            .privacy_nullifier_spent(&privacy_b_input.nullifier)
            .unwrap());
        let root_after_private_transfer = ledger.privacy_tree_root().unwrap();
        assert_eq!(root_after_private_transfer.leaf_count, 3);
        assert_ne!(root_after_private_transfer.root, root_after_shield.root);

        let (privacy_b_notes, _) = ledger
            .scan_privacy_notes_by_viewing_key(b"privacy-account-b", 10, None)
            .unwrap();
        assert_eq!(privacy_b_notes.len(), 2);
        let (privacy_c_notes, _) = ledger
            .scan_privacy_notes_by_viewing_key(b"privacy-account-c", 10, None)
            .unwrap();
        assert_eq!(privacy_c_notes.len(), 1);

        // Privacy account C -> ordinary account.
        let privacy_c_input = nuls_transaction::ShieldedInput {
            nullifier: privacy_hash(b"nf", 102),
            anchor: root_after_private_transfer.root,
        };
        let unshield_fee = 33;
        let transparent_amount = private_recipient_amount - unshield_fee;
        let unshield = Transaction::unshield_transfer(
            chain_id,
            vec![privacy_c_input.clone()],
            Vec::new(),
            vec![nuls_transaction::CoinTo {
                address: recipient_address,
                amount: transparent_amount,
            }],
            unshield_fee,
            0,
            103,
        )
        .unwrap();
        ledger
            .commit_block_txs_at_height_with_registry(3, std::slice::from_ref(&unshield), &registry)
            .unwrap();
        assert!(ledger
            .privacy_nullifier_spent(&privacy_c_input.nullifier)
            .unwrap());
        assert_eq!(
            ledger
                .balance(&recipient_address)
                .unwrap()
                .unwrap()
                .available,
            transparent_amount
        );
        assert_eq!(
            ledger.balance(&sender_address).unwrap().unwrap().available,
            5 * NA_PER_NULS - shield_amount - shield_fee
        );

        ledger
            .rollback_block_txs_at_height_with_registry(
                3,
                std::slice::from_ref(&unshield),
                &registry,
            )
            .unwrap();
        ledger
            .rollback_block_txs_at_height_with_registry(
                2,
                std::slice::from_ref(&shielded),
                &registry,
            )
            .unwrap();
        ledger
            .rollback_block_txs_at_height_with_registry(1, std::slice::from_ref(&shield), &registry)
            .unwrap();
        assert_eq!(
            ledger.balance(&sender_address).unwrap().unwrap().available,
            5 * NA_PER_NULS
        );
        assert_eq!(
            ledger
                .balance(&recipient_address)
                .unwrap()
                .unwrap()
                .available,
            0
        );
        assert_eq!(ledger.nonce(&sender_address).unwrap(), Some(0));
        assert_eq!(
            ledger.privacy_tree_root().unwrap(),
            PrivacyTreeRoot::empty()
        );
    }

    #[test]
    fn production_ledger_rejects_legacy_unshield_mint_without_state_mutation() {
        let ledger = Ledger::new(
            Arc::new(MemoryEngine::new()),
            Arc::new(Mutex::new(DeterministicStateCommitment::new())),
        );
        let registry = CryptoRegistry::new();
        let chain_id = ChainId::new(1).unwrap();
        let recipient = key(90).address(chain_id);
        ledger.create_account(recipient).unwrap();

        // The legacy binding proof authenticates only a hash chosen by the
        // transaction builder. It carries no amount witness, so accepting it
        // in the production ledger would let this unshield mint transparent
        // balance from a made-up shielded input.
        let transaction = Transaction::unshield_transfer(
            chain_id,
            vec![shielded_input(91)],
            Vec::new(),
            vec![nuls_transaction::CoinTo {
                address: recipient,
                amount: NA_PER_NULS,
            }],
            0,
            0,
            91,
        )
        .unwrap();
        let root_before = ledger.state_root().unwrap();
        let error = ledger
            .commit_block_txs_at_height_with_registry(
                1,
                std::slice::from_ref(&transaction),
                &registry,
            )
            .unwrap_err();

        assert!(matches!(error, LedgerError::Transaction(_)));
        assert_eq!(ledger.state_root().unwrap(), root_before);
        assert_eq!(ledger.balance(&recipient).unwrap().unwrap().available, 0);
        assert!(!ledger
            .privacy_nullifier_spent(&shielded_input(91).nullifier)
            .unwrap());

        let mut unapproved_formal = Transaction::shielded_transfer(
            chain_id,
            vec![shielded_input(92)],
            vec![shielded_output(93)],
            1,
            0,
            92,
        );
        let mut formal_data = unapproved_formal.privacy_transfer_data().unwrap();
        formal_data.proof = nuls_transaction::PrivacyProof::spend_output_v1(Vec::new());
        unapproved_formal.tx_data.clear();
        formal_data.encode(&mut unapproved_formal.tx_data);
        assert!(matches!(
            ledger.commit_block_txs_at_height_with_registry(
                1,
                std::slice::from_ref(&unapproved_formal),
                &registry,
            ),
            Err(LedgerError::Transaction(_))
        ));
        assert_eq!(ledger.state_root().unwrap(), root_before);
    }

    #[test]
    fn privacy_viewing_key_scan_finds_matching_notes_with_cursor() {
        let ledger = ledger();
        let registry = CryptoRegistry::new();
        let chain_id = ChainId::new(1).unwrap();
        let alice_viewing_key = b"alice-viewing-key";
        let bob_viewing_key = b"bob-viewing-key";
        let alice_first = shielded_output_for_viewing_key(20, alice_viewing_key);
        let bob_output = shielded_output_for_viewing_key(21, bob_viewing_key);
        let raw_output = shielded_output(22);
        let alice_second = shielded_output_for_viewing_key(23, alice_viewing_key);
        let tx = Transaction::shielded_transfer(
            chain_id,
            vec![shielded_input(19)],
            vec![
                alice_first.clone(),
                bob_output,
                raw_output,
                alice_second.clone(),
            ],
            3,
            0,
            88,
        );

        ledger
            .commit_block_txs_at_height_with_registry(7, std::slice::from_ref(&tx), &registry)
            .unwrap();

        let (first_page, next_cursor) = ledger
            .scan_privacy_notes_by_viewing_key(alice_viewing_key, 1, None)
            .unwrap();
        assert_eq!(first_page.len(), 1);
        assert_eq!(first_page[0].position, 0);
        assert_eq!(first_page[0].commitment, alice_first.commitment);
        assert_eq!(first_page[0].encrypted_note, alice_first.encrypted_note);
        assert_eq!(next_cursor, Some(1));

        let (second_page, next_cursor) = ledger
            .scan_privacy_notes_by_viewing_key(alice_viewing_key, 10, next_cursor)
            .unwrap();
        assert_eq!(second_page.len(), 1);
        assert_eq!(second_page[0].position, 3);
        assert_eq!(second_page[0].commitment, alice_second.commitment);
        assert_eq!(next_cursor, None);

        let (missing, missing_cursor) = ledger
            .scan_privacy_notes_by_viewing_key(b"unknown-viewing-key", 10, None)
            .unwrap();
        assert!(missing.is_empty());
        assert_eq!(missing_cursor, None);
    }

    #[test]
    fn multisig_transfer_persists_immutable_descriptor_and_rolls_back_atomically() {
        let ledger = ledger();
        let registry = CryptoRegistry::new();
        let chain_id = ChainId::new(1).unwrap();
        let signer_a = key(121);
        let signer_b = key(122);
        let recipient = key(123).address(chain_id);
        let mut signers = vec![signer_a.address(chain_id), signer_b.address(chain_id)];
        signers.sort_by_key(|address| address.into_bytes());
        let descriptor = MultiSigAccountDataV1 {
            threshold: 2,
            signers,
        };
        let multisig_address = descriptor.account_address(chain_id).unwrap();
        ledger.create_account(multisig_address).unwrap();
        ledger.create_account(recipient).unwrap();
        ledger.credit(multisig_address, 100).unwrap();

        let mut transaction =
            Transaction::transfer(chain_id, multisig_address, recipient, 40, 0, 1);
        transaction.set_multisig_data(descriptor.clone()).unwrap();
        transaction
            .sign_multisig(&Ed25519Engine, &signer_a)
            .unwrap();
        transaction
            .sign_multisig(&Ed25519Engine, &signer_b)
            .unwrap();
        ledger
            .commit_block_txs_at_height_with_registry(
                1,
                std::slice::from_ref(&transaction),
                &registry,
            )
            .unwrap();

        assert_eq!(
            ledger
                .balance(&multisig_address)
                .unwrap()
                .unwrap()
                .available,
            60
        );
        assert_eq!(ledger.balance(&recipient).unwrap().unwrap().available, 40);
        let record = ledger
            .load_multisig_account_record(&multisig_address)
            .unwrap()
            .unwrap();
        assert_eq!(record.descriptor, descriptor);
        assert_eq!(record.created_by, transaction.hash());

        ledger
            .rollback_block_txs_at_height_with_registry(
                1,
                std::slice::from_ref(&transaction),
                &registry,
            )
            .unwrap();
        assert_eq!(
            ledger
                .balance(&multisig_address)
                .unwrap()
                .unwrap()
                .available,
            100
        );
        assert_eq!(ledger.balance(&recipient).unwrap().unwrap().available, 0);
        assert!(ledger
            .load_multisig_account_record(&multisig_address)
            .unwrap()
            .is_none());
    }

    #[test]
    fn privacy_unshield_credits_transparent_output_and_rolls_back() {
        let ledger = ledger();
        let registry = CryptoRegistry::new();
        let chain_id = ChainId::new(1).unwrap();
        let bob = key(2);
        let bob_address = bob.address(chain_id);
        let spent_input = shielded_input(9);
        let change_output = shielded_output(10);
        let unshield = Transaction::unshield_transfer(
            chain_id,
            vec![spent_input.clone()],
            vec![change_output.clone()],
            vec![nuls_transaction::CoinTo {
                address: bob_address,
                amount: NA_PER_NULS,
            }],
            33,
            0,
            77,
        )
        .unwrap();

        ledger
            .commit_block_txs_at_height_with_registry(5, std::slice::from_ref(&unshield), &registry)
            .unwrap();
        assert_eq!(
            ledger.balance(&bob_address).unwrap().unwrap(),
            Balance {
                available: NA_PER_NULS,
                frozen: 0,
                total: NA_PER_NULS,
                nonce: 0,
            }
        );
        assert!(ledger
            .privacy_nullifier_spent(&spent_input.nullifier)
            .unwrap());
        assert!(ledger
            .privacy_commitment(&change_output.commitment)
            .unwrap()
            .is_some());

        ledger
            .rollback_block_txs_at_height_with_registry(
                5,
                std::slice::from_ref(&unshield),
                &registry,
            )
            .unwrap();
        assert_eq!(
            ledger.balance(&bob_address).unwrap().unwrap(),
            Balance {
                available: 0,
                frozen: 0,
                total: 0,
                nonce: 0,
            }
        );
        assert!(!ledger
            .privacy_nullifier_spent(&spent_input.nullifier)
            .unwrap());
        assert!(ledger
            .privacy_commitment(&change_output.commitment)
            .unwrap()
            .is_none());
    }

    #[test]
    fn coinbase_mints_to_reward_account_and_rolls_back_without_signature() {
        let ledger = ledger();
        let registry = CryptoRegistry::new();
        let chain_id = ChainId::new(1).unwrap();
        let reward_address = key(9).address(chain_id);
        let coinbase = Transaction::coinbase(chain_id, reward_address, 158_548_188_310, 1, 42);

        let root_after_commit = ledger
            .commit_block_txs_with_registry(std::slice::from_ref(&coinbase), &registry)
            .unwrap();

        assert_ne!(root_after_commit, NulsHash::default());
        assert_eq!(
            ledger.balance(&reward_address).unwrap().unwrap().available,
            158_548_188_310
        );
        assert_eq!(ledger.nonce(&reward_address).unwrap(), Some(0));

        ledger
            .rollback_block_txs_with_registry(std::slice::from_ref(&coinbase), &registry)
            .unwrap();

        assert_eq!(
            ledger.balance(&reward_address).unwrap().unwrap().available,
            0
        );
        assert_eq!(ledger.nonce(&reward_address).unwrap(), Some(0));
    }

    #[test]
    fn coinbase_reward_locks_until_unlock_height_and_relocks_on_rollback() {
        let ledger = ledger();
        let registry = CryptoRegistry::new();
        let chain_id = ChainId::new(1).unwrap();
        let reward_address = key(9).address(chain_id);
        let reward = 158_548_188_310;
        let locked_coinbase = Transaction::coinbase_with_outputs_and_unlock_height(
            chain_id,
            vec![nuls_transaction::CoinTo {
                address: reward_address,
                amount: reward,
            }],
            1,
            3,
            42,
        );
        let maturity_touch_coinbase = Transaction::coinbase(chain_id, reward_address, 1, 3, 44);

        ledger
            .commit_block_txs_at_height_with_registry(
                1,
                std::slice::from_ref(&locked_coinbase),
                &registry,
            )
            .unwrap();
        assert_eq!(
            ledger.balance(&reward_address).unwrap().unwrap(),
            Balance {
                available: 0,
                frozen: reward,
                total: reward,
                nonce: 0,
            }
        );

        ledger
            .commit_block_txs_at_height_with_registry(
                3,
                std::slice::from_ref(&maturity_touch_coinbase),
                &registry,
            )
            .unwrap();
        assert_eq!(
            ledger.balance(&reward_address).unwrap().unwrap(),
            Balance {
                available: reward + 1,
                frozen: 0,
                total: reward + 1,
                nonce: 0,
            }
        );

        ledger
            .rollback_block_txs_at_height_with_registry(
                3,
                std::slice::from_ref(&maturity_touch_coinbase),
                &registry,
            )
            .unwrap();
        assert_eq!(
            ledger.balance(&reward_address).unwrap().unwrap(),
            Balance {
                available: 0,
                frozen: reward,
                total: reward,
                nonce: 0,
            }
        );
    }

    #[test]
    fn released_coinbase_history_does_not_halt_the_chain_at_four_thousand_entries() {
        let chain_id = ChainId::new(1).unwrap();
        let mut account = AccountState::new(key(91).address(chain_id));

        for height in 1..=4_097u64 {
            account.add_coinbase_reward(1, height, height + 1).unwrap();
            account
                .release_matured_coinbase_rewards(height + 1)
                .unwrap();
        }

        assert_eq!(account.locked_coinbase_rewards.len(), 4_097);
        assert_eq!(account.balance, 4_097);
        assert_eq!(account.frozen_coinbase_rewards().unwrap(), 0);
    }

    #[test]
    fn finalized_reorg_floor_prunes_only_irrevocable_history_and_rejects_old_rollback() {
        let ledger = ledger();
        let registry = CryptoRegistry::new();
        let chain_id = ChainId::new(1).unwrap();
        let reward_address = key(92).address(chain_id);
        let locked_coinbase = Transaction::coinbase_with_outputs_and_unlock_height(
            chain_id,
            vec![nuls_transaction::CoinTo {
                address: reward_address,
                amount: 10,
            }],
            1,
            3,
            42,
        );
        let maturity_touch = Transaction::coinbase(chain_id, reward_address, 1, 3, 43);

        ledger
            .commit_block_txs_at_height_with_registry(
                1,
                std::slice::from_ref(&locked_coinbase),
                &registry,
            )
            .unwrap();
        ledger
            .commit_block_txs_at_height_with_registry(
                3,
                std::slice::from_ref(&maturity_touch),
                &registry,
            )
            .unwrap();
        assert_eq!(
            ledger
                .account(&reward_address)
                .unwrap()
                .unwrap()
                .locked_coinbase_rewards
                .len(),
            1
        );

        ledger
            .finalize_through(MAX_LEDGER_REORG_HORIZON_BLOCKS + 3)
            .unwrap();
        assert_eq!(ledger.reorg_floor().unwrap(), 3);
        assert!(ledger
            .account(&reward_address)
            .unwrap()
            .unwrap()
            .locked_coinbase_rewards
            .is_empty());

        assert_eq!(
            ledger
                .rollback_block_txs_at_height_with_registry(
                    1,
                    std::slice::from_ref(&locked_coinbase),
                    &registry,
                )
                .unwrap_err(),
            LedgerError::RollbackPastFinality {
                block_height: 1,
                reorg_floor: 3,
            }
        );
        assert_eq!(
            ledger.balance(&reward_address).unwrap().unwrap().available,
            11
        );
    }

    #[test]
    fn aipow_consensus_transaction_advances_nonce_and_rolls_back() {
        let ledger = ledger();
        let registry = CryptoRegistry::new();
        let chain_id = ChainId::new(1).unwrap();
        let miner = key(7);
        let miner_address = miner.address(chain_id);
        ledger.create_account(miner_address).unwrap();
        ledger.credit(miner_address, 5 * NA_PER_NULS).unwrap();

        let mut tx = Transaction {
            chain_id,
            tx_type: TxType::SubmitComputeProof,
            nonce: 0,
            timestamp: 42,
            remark: Vec::new(),
            tx_data: b"proof-payload".to_vec(),
            coin_data: nuls_transaction::CoinData {
                from: vec![nuls_transaction::CoinFrom {
                    address: miner_address,
                    amount: 0,
                }],
                to: Vec::new(),
            },
            access_list: None,
            sponsor_data: None,
            signatures: Vec::new(),
        };
        tx.sign(&Ed25519Engine, &miner).unwrap();

        ledger
            .commit_block_txs_with_registry(std::slice::from_ref(&tx), &registry)
            .unwrap();
        assert_eq!(ledger.nonce(&miner_address).unwrap(), Some(1));
        assert_eq!(
            ledger.balance(&miner_address).unwrap().unwrap().available,
            5 * NA_PER_NULS
        );

        ledger
            .rollback_block_txs_with_registry(std::slice::from_ref(&tx), &registry)
            .unwrap();
        assert_eq!(ledger.nonce(&miner_address).unwrap(), Some(0));
        assert_eq!(
            ledger.balance(&miner_address).unwrap().unwrap().available,
            5 * NA_PER_NULS
        );
    }

    #[test]
    fn aipow_consensus_transaction_rejects_empty_coin_data_without_mutation() {
        let ledger = ledger();
        let registry = CryptoRegistry::new();
        let chain_id = ChainId::new(1).unwrap();
        let miner = key(18);
        let miner_address = miner.address(chain_id);
        ledger.create_account(miner_address).unwrap();
        ledger.credit(miner_address, 5 * NA_PER_NULS).unwrap();

        let mut tx = Transaction {
            chain_id,
            tx_type: TxType::SubmitComputeProof,
            nonce: 0,
            timestamp: 42,
            remark: Vec::new(),
            tx_data: b"proof-payload".to_vec(),
            coin_data: nuls_transaction::CoinData {
                from: vec![nuls_transaction::CoinFrom {
                    address: miner_address,
                    amount: 0,
                }],
                to: Vec::new(),
            },
            access_list: None,
            sponsor_data: None,
            signatures: Vec::new(),
        };
        tx.sign(&Ed25519Engine, &miner).unwrap();
        tx.coin_data.from.clear();

        assert!(ledger
            .commit_block_txs_with_registry(std::slice::from_ref(&tx), &registry)
            .is_err());
        assert_eq!(ledger.nonce(&miner_address).unwrap(), Some(0));
        assert_eq!(
            ledger.balance(&miner_address).unwrap().unwrap(),
            Balance {
                available: 5 * NA_PER_NULS,
                frozen: 0,
                total: 5 * NA_PER_NULS,
                nonce: 0,
            }
        );
    }

    #[test]
    fn aipow_register_locks_deposit_and_stop_releases_it() {
        let ledger = ledger();
        let registry = CryptoRegistry::new();
        let chain_id = ChainId::new(1).unwrap();
        let miner = key(8);
        let miner_address = miner.address(chain_id);
        let deposit = 5 * NA_PER_NULS;
        ledger.create_account(miner_address).unwrap();
        ledger.credit(miner_address, deposit).unwrap();

        let mut register = Transaction {
            chain_id,
            tx_type: TxType::RegisterAiMiner,
            nonce: 0,
            timestamp: 42,
            remark: Vec::new(),
            tx_data: b"register-payload".to_vec(),
            coin_data: nuls_transaction::CoinData {
                from: vec![nuls_transaction::CoinFrom {
                    address: miner_address,
                    amount: deposit,
                }],
                to: vec![nuls_transaction::CoinTo {
                    address: miner_address,
                    amount: deposit,
                }],
            },
            access_list: None,
            sponsor_data: None,
            signatures: Vec::new(),
        };
        register.sign(&Ed25519Engine, &miner).unwrap();
        let mut stop = Transaction {
            chain_id,
            tx_type: TxType::StopAiMiner,
            nonce: 1,
            timestamp: 43,
            remark: Vec::new(),
            tx_data: b"stop-payload".to_vec(),
            coin_data: register.coin_data.clone(),
            access_list: None,
            sponsor_data: None,
            signatures: Vec::new(),
        };
        stop.sign(&Ed25519Engine, &miner).unwrap();

        ledger
            .commit_block_txs_with_registry(std::slice::from_ref(&register), &registry)
            .unwrap();
        assert_eq!(
            ledger.balance(&miner_address).unwrap().unwrap(),
            Balance {
                available: 0,
                frozen: deposit,
                total: deposit,
                nonce: 1,
            }
        );

        ledger
            .commit_block_txs_with_registry(std::slice::from_ref(&stop), &registry)
            .unwrap();
        assert_eq!(
            ledger.balance(&miner_address).unwrap().unwrap(),
            Balance {
                available: deposit,
                frozen: 0,
                total: deposit,
                nonce: 2,
            }
        );

        ledger
            .rollback_block_txs_with_registry(std::slice::from_ref(&stop), &registry)
            .unwrap();
        assert_eq!(
            ledger.balance(&miner_address).unwrap().unwrap(),
            Balance {
                available: 0,
                frozen: deposit,
                total: deposit,
                nonce: 1,
            }
        );

        ledger
            .rollback_block_txs_with_registry(std::slice::from_ref(&register), &registry)
            .unwrap();
        assert_eq!(
            ledger.balance(&miner_address).unwrap().unwrap(),
            Balance {
                available: deposit,
                frozen: 0,
                total: deposit,
                nonce: 0,
            }
        );
    }

    #[test]
    fn aipow_slash_debits_locked_deposit_credits_governance_and_rolls_back() {
        let ledger = ledger();
        let registry = CryptoRegistry::new();
        let chain_id = ChainId::new(1).unwrap();
        let miner = key(28);
        let governance = key(29).address(chain_id);
        let miner_address = miner.address(chain_id);
        let deposit = 5 * NA_PER_NULS;
        let governance_amount = 2 * NA_PER_NULS;
        let burned_amount = deposit - governance_amount;
        ledger.create_account(miner_address).unwrap();
        ledger.credit(miner_address, deposit).unwrap();

        let mut register = Transaction {
            chain_id,
            tx_type: TxType::RegisterAiMiner,
            nonce: 0,
            timestamp: 42,
            remark: Vec::new(),
            tx_data: b"register-payload".to_vec(),
            coin_data: nuls_transaction::CoinData {
                from: vec![nuls_transaction::CoinFrom {
                    address: miner_address,
                    amount: deposit,
                }],
                to: vec![nuls_transaction::CoinTo {
                    address: miner_address,
                    amount: deposit,
                }],
            },
            access_list: None,
            sponsor_data: None,
            signatures: Vec::new(),
        };
        register.sign(&Ed25519Engine, &miner).unwrap();
        let slash = Transaction {
            chain_id,
            tx_type: TxType::SlashMiner,
            nonce: 1,
            timestamp: 43,
            remark: Vec::new(),
            tx_data: b"slash-payload".to_vec(),
            coin_data: nuls_transaction::CoinData {
                from: vec![nuls_transaction::CoinFrom {
                    address: miner_address,
                    amount: deposit,
                }],
                to: vec![nuls_transaction::CoinTo {
                    address: governance,
                    amount: governance_amount,
                }],
            },
            access_list: None,
            sponsor_data: None,
            signatures: Vec::new(),
        };

        ledger
            .commit_block_txs_with_registry(std::slice::from_ref(&register), &registry)
            .unwrap();
        ledger
            .commit_block_txs_with_registry(std::slice::from_ref(&slash), &registry)
            .unwrap();
        assert_eq!(
            ledger.balance(&miner_address).unwrap().unwrap(),
            Balance {
                available: 0,
                frozen: 0,
                total: 0,
                nonce: 1,
            }
        );
        assert_eq!(
            ledger.balance(&governance).unwrap().unwrap(),
            Balance {
                available: governance_amount,
                frozen: 0,
                total: governance_amount,
                nonce: 0,
            }
        );
        assert_eq!(burned_amount, 3 * NA_PER_NULS);

        ledger
            .rollback_block_txs_with_registry(std::slice::from_ref(&slash), &registry)
            .unwrap();
        assert_eq!(
            ledger.balance(&miner_address).unwrap().unwrap(),
            Balance {
                available: 0,
                frozen: deposit,
                total: deposit,
                nonce: 1,
            }
        );
        assert_eq!(
            ledger.balance(&governance).unwrap().unwrap(),
            Balance {
                available: 0,
                frozen: 0,
                total: 0,
                nonce: 0,
            }
        );
    }

    #[test]
    fn rollback_block_transfers_restores_pre_commit_state() {
        let ledger = ledger();
        let registry = CryptoRegistry::new();
        let chain_id = ChainId::new(1).unwrap();
        let alice = key(1);
        let bob = key(2);
        let alice_address = alice.address(chain_id);
        let bob_address = bob.address(chain_id);
        ledger.create_account(alice_address).unwrap();
        ledger.create_account(bob_address).unwrap();
        ledger.credit(alice_address, 5 * NA_PER_NULS).unwrap();
        let alice_before = ledger.account(&alice_address).unwrap().unwrap();
        let bob_before = ledger.account(&bob_address).unwrap().unwrap();

        let tx_0 = signed_transfer(&alice, bob_address, chain_id, NA_PER_NULS, 0);
        let tx_1 = signed_transfer(&alice, bob_address, chain_id, 2 * NA_PER_NULS, 1);
        ledger
            .commit_block_txs_with_registry(&[tx_0.clone(), tx_1.clone()], &registry)
            .unwrap();

        assert_eq!(
            ledger.account(&alice_address).unwrap().unwrap().balance,
            2 * NA_PER_NULS
        );
        assert_eq!(ledger.account(&alice_address).unwrap().unwrap().nonce, 2);
        assert_eq!(
            ledger.account(&bob_address).unwrap().unwrap().balance,
            3 * NA_PER_NULS
        );

        ledger
            .rollback_block_txs_with_registry(&[tx_0, tx_1], &registry)
            .unwrap();

        assert_eq!(
            ledger.account(&alice_address).unwrap().unwrap(),
            alice_before
        );
        assert_eq!(ledger.account(&bob_address).unwrap().unwrap(), bob_before);
    }

    #[test]
    fn rollback_block_is_atomic_when_transaction_cannot_be_reverted() {
        let ledger = ledger();
        let registry = CryptoRegistry::new();
        let chain_id = ChainId::new(1).unwrap();
        let alice = key(1);
        let bob = key(2);
        let alice_address = alice.address(chain_id);
        let bob_address = bob.address(chain_id);
        ledger.create_account(alice_address).unwrap();
        ledger.create_account(bob_address).unwrap();
        ledger.credit(alice_address, 5 * NA_PER_NULS).unwrap();

        let tx_0 = signed_transfer(&alice, bob_address, chain_id, NA_PER_NULS, 0);
        let tx_1 = signed_transfer(&alice, bob_address, chain_id, 2 * NA_PER_NULS, 1);
        ledger
            .commit_block_txs_with_registry(&[tx_0, tx_1.clone()], &registry)
            .unwrap();
        let alice_after_commit = ledger.account(&alice_address).unwrap().unwrap();
        let bob_after_commit = ledger.account(&bob_address).unwrap().unwrap();
        let wrong_nonce = signed_transfer(&alice, bob_address, chain_id, NA_PER_NULS, 1);

        assert_eq!(
            ledger
                .rollback_block_txs_with_registry(&[wrong_nonce, tx_1], &registry)
                .unwrap_err(),
            LedgerError::InvalidNonce {
                expected: 2,
                actual: 1,
            }
        );
        assert_eq!(
            ledger.account(&alice_address).unwrap().unwrap(),
            alice_after_commit
        );
        assert_eq!(
            ledger.account(&bob_address).unwrap().unwrap(),
            bob_after_commit
        );
    }

    #[test]
    fn rollback_block_rejects_bad_signature_without_mutation() {
        let ledger = ledger();
        let registry = CryptoRegistry::new();
        let chain_id = ChainId::new(1).unwrap();
        let alice = key(1);
        let bob = key(2);
        let alice_address = alice.address(chain_id);
        let bob_address = bob.address(chain_id);
        ledger.create_account(alice_address).unwrap();
        ledger.create_account(bob_address).unwrap();
        ledger.credit(alice_address, 2 * NA_PER_NULS).unwrap();

        let tx = signed_transfer(&alice, bob_address, chain_id, NA_PER_NULS, 0);
        ledger
            .commit_block_txs_with_registry(std::slice::from_ref(&tx), &registry)
            .unwrap();
        let alice_after_commit = ledger.account(&alice_address).unwrap().unwrap();
        let bob_after_commit = ledger.account(&bob_address).unwrap().unwrap();
        let mut tampered = tx;
        tampered.timestamp += 1;

        assert!(matches!(
            ledger
                .rollback_block_txs_with_registry(&[tampered], &registry)
                .unwrap_err(),
            LedgerError::Transaction(_)
        ));
        assert_eq!(
            ledger.account(&alice_address).unwrap().unwrap(),
            alice_after_commit
        );
        assert_eq!(
            ledger.account(&bob_address).unwrap().unwrap(),
            bob_after_commit
        );
    }

    #[test]
    fn block_commit_is_atomic_when_later_transaction_fails() {
        let ledger = ledger();
        let registry = CryptoRegistry::new();
        let chain_id = ChainId::new(1).unwrap();
        let alice = key(1);
        let bob = key(2);
        let alice_address = alice.address(chain_id);
        let bob_address = bob.address(chain_id);
        ledger.create_account(alice_address).unwrap();
        ledger.create_account(bob_address).unwrap();
        ledger.credit(alice_address, 2 * NA_PER_NULS).unwrap();

        let valid = signed_transfer(&alice, bob_address, chain_id, NA_PER_NULS, 0);
        let invalid_replay = signed_transfer(&alice, bob_address, chain_id, NA_PER_NULS, 0);

        assert_eq!(
            ledger
                .commit_block_txs_with_registry(&[valid, invalid_replay], &registry)
                .unwrap_err(),
            LedgerError::InvalidNonce {
                expected: 1,
                actual: 0,
            }
        );
        assert_eq!(
            ledger.account(&alice_address).unwrap().unwrap().balance,
            2 * NA_PER_NULS
        );
        assert_eq!(ledger.account(&alice_address).unwrap().unwrap().nonce, 0);
        assert_eq!(ledger.account(&bob_address).unwrap().unwrap().balance, 0);
    }

    #[test]
    fn apply_transfer_rejects_bad_signature() {
        let ledger = ledger();
        let registry = CryptoRegistry::new();
        let chain_id = ChainId::new(1).unwrap();
        let alice = key(1);
        let bob = key(2);
        let alice_address = alice.address(chain_id);
        let bob_address = bob.address(chain_id);
        ledger.create_account(alice_address).unwrap();
        ledger.create_account(bob_address).unwrap();
        ledger.credit(alice_address, 2 * NA_PER_NULS).unwrap();

        let mut tx = signed_transfer(&alice, bob_address, chain_id, NA_PER_NULS, 0);
        tx.coin_data.to[0].amount += 1;

        assert!(matches!(
            ledger
                .apply_transfer_with_registry(&tx, &registry)
                .unwrap_err(),
            LedgerError::Transaction(_)
        ));
    }

    #[test]
    fn block_validator_executes_ledger_and_checks_state_root() {
        let registry = CryptoRegistry::new();
        let chain_id = ChainId::new(1).unwrap();
        let alice = key(1);
        let bob = key(2);
        let bob_address = bob.address(chain_id);
        let tx = signed_transfer(&alice, bob_address, chain_id, 2 * NA_PER_NULS, 0);

        let preview = funded_ledger(&alice, &bob, chain_id);
        let expected_root = preview
            .commit_block_txs_with_registry(std::slice::from_ref(&tx), &registry)
            .unwrap();

        let block = Block::new(
            NulsHash::digest(b"parent"),
            1,
            1_700_000_000,
            vec![tx],
            expected_root,
            BlockExtension::default(),
        );
        let executor = LedgerBlockExecutor::new(funded_ledger(&alice, &bob, chain_id), registry);
        BlockValidator::new(executor)
            .validate_block(&block)
            .unwrap();
    }

    #[test]
    fn block_validator_rejects_wrong_ledger_state_root() {
        let registry = CryptoRegistry::new();
        let chain_id = ChainId::new(1).unwrap();
        let alice = key(1);
        let bob = key(2);
        let bob_address = bob.address(chain_id);
        let tx = signed_transfer(&alice, bob_address, chain_id, 2 * NA_PER_NULS, 0);
        let block = Block::new(
            NulsHash::digest(b"parent"),
            1,
            1_700_000_000,
            vec![tx],
            NulsHash::digest(b"wrong-root"),
            BlockExtension::default(),
        );
        let executor = LedgerBlockExecutor::new(funded_ledger(&alice, &bob, chain_id), registry);

        assert!(matches!(
            BlockValidator::new(executor)
                .validate_block(&block)
                .unwrap_err(),
            BlockError::StateRootMismatch { .. }
        ));
    }

    #[test]
    fn finalized_historical_snapshot_materialization_binds_block_and_root() {
        let chain_id = ChainId::new(1).unwrap();
        let owner = key(10).address(chain_id);
        let source = ledger();
        source.create_account(owner).unwrap();
        source.credit(owner, 3 * NA_PER_NULS).unwrap();
        let expected_root = source.state_root().unwrap();
        let block_hash = NulsHash::digest(b"finalized-block-42");

        let manifest = source
            .materialize_finalized_snapshot(42, block_hash, 1, 4096, true)
            .unwrap();
        assert_eq!(manifest.height, 42);
        assert_eq!(manifest.block_hash, block_hash);
        assert_eq!(manifest.state_root, expected_root);
        assert!(manifest.chunk_count >= 1);

        assert!(source
            .materialize_finalized_snapshot(43, NulsHash::digest(b"not-final"), 1, 4096, false)
            .is_err());
    }

    #[test]
    fn snap_sync_state_chunks_round_trip_root_and_accounts() {
        let chain_id = ChainId::new(1).unwrap();
        let alice = key(11);
        let bob = key(12);
        let carol = key(13);
        let alice_address = alice.address(chain_id);
        let bob_address = bob.address(chain_id);
        let carol_address = carol.address(chain_id);

        let source = ledger();
        for address in [alice_address, bob_address, carol_address] {
            source.create_account(address).unwrap();
        }
        source.credit(alice_address, 4 * NA_PER_NULS).unwrap();
        source.credit(bob_address, 2 * NA_PER_NULS).unwrap();
        source.credit(carol_address, NA_PER_NULS).unwrap();
        let source_root = source.state_root().unwrap();

        let target = ledger();
        let mut cursor: Option<Vec<u8>> = None;
        let mut chunk_count = 0usize;
        loop {
            let chunk = source.export_state_chunk(cursor.as_deref(), 2).unwrap();
            if chunk.entries.is_empty() {
                break;
            }
            target.apply_state_chunk(&chunk).unwrap();
            chunk_count += 1;
            cursor = chunk.next_key;
            if cursor.is_none() {
                break;
            }
        }

        assert!(chunk_count >= 2);
        assert_eq!(target.state_root().unwrap(), source_root);
        assert_eq!(
            target.account(&alice_address).unwrap(),
            source.account(&alice_address).unwrap()
        );
        assert_eq!(
            target.account(&bob_address).unwrap(),
            source.account(&bob_address).unwrap()
        );
        assert_eq!(
            target.account(&carol_address).unwrap(),
            source.account(&carol_address).unwrap()
        );
    }

    #[test]
    fn snap_sync_rejects_tampered_chunk_without_mutation() {
        let chain_id = ChainId::new(1).unwrap();
        let alice = key(21);
        let source = ledger();
        let alice_address = alice.address(chain_id);
        source.create_account(alice_address).unwrap();
        source.credit(alice_address, NA_PER_NULS).unwrap();

        let mut chunk = source.export_state_chunk(None, 16).unwrap();
        chunk.entries[0].value[0] ^= 0x01;

        let target = ledger();
        assert!(matches!(
            target.apply_state_chunk(&chunk).unwrap_err(),
            LedgerError::Storage(_) | LedgerError::StateProofVerificationFailed
        ));
        assert_eq!(target.state_root().unwrap(), NulsHash::default());
        assert_eq!(target.account(&alice_address).unwrap(), None);
    }
}
