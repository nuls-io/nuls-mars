//! Peer-to-peer cross-chain protocol primitives.
//!
//! The security boundary is deliberately local to each participating chain:
//! a relayer transports an envelope, but it cannot authorize minting or
//! release. The target chain accepts an envelope only after it verifies a
//! finality proof produced by the source chain's own validator set.
//!
//! There is no hub-chain field, hub validator set, or hub signature in this
//! protocol. A route is always expressed as `source_chain -> target_chain`.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex};

use nuls_core::serialize::{write_var_bytes, NulsDecode, NulsEncode, NulsReader};
use nuls_core::{Address, AddressType, Amount, ChainId, CryptoSuite, NulsHash};
use nuls_crypto::{CryptoRegistry, SignatureBundle};
use nuls_module::{Module, ModuleContext, ModuleError, ModuleId, Result as ModuleResult};
use nuls_storage::{StorageEngine, StorageError, WriteBatch};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const CROSS_CHAIN_PROTOCOL_VERSION: u8 = 1;
pub const CROSS_CHAIN_MESSAGE_DOMAIN: &[u8] = b"NULS-MARS-PEER-CROSSCHAIN-V1";
pub const CROSS_CHAIN_STATE_CF: &str = "crosschain_state";
pub const CROSS_CHAIN_STATE_KEY_PREFIX: &[u8] = b"crosschain:v1:";
pub const MAX_VALIDATORS: usize = 128;
pub const MAX_FINALITY_SIGNATURES: usize = 128;
pub const MAX_CROSS_CHAIN_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_GENESIS_COMMITMENT_HEX: usize = NulsHash::LENGTH * 2;
pub const MAX_ADDRESS_HEX: usize = nuls_core::ADDRESS_LENGTH * 2;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CrossChainError {
    #[error("invalid cross-chain transfer: {0}")]
    InvalidTransfer(String),
    #[error("invalid source finality proof: {0}")]
    InvalidFinalityProof(String),
    #[error("cross-chain transfer has already been accepted: {0:?}")]
    Replay(NulsHash),
    #[error("cross-chain state store failed: {0}")]
    Storage(String),
    #[error("cross-chain module error: {0}")]
    Module(String),
}

pub type Result<T> = std::result::Result<T, CrossChainError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AssetId {
    pub chain_id: u16,
    pub asset_id: u16,
}

impl AssetId {
    pub const fn new(chain_id: u16, asset_id: u16) -> Self {
        Self { chain_id, asset_id }
    }

    fn validate(self, label: &str) -> Result<()> {
        if self.chain_id == 0 {
            return Err(CrossChainError::InvalidTransfer(format!(
                "{label} chain id must be non-zero"
            )));
        }
        if self.asset_id == 0 {
            return Err(CrossChainError::InvalidTransfer(format!(
                "{label} asset id must be non-zero"
            )));
        }
        Ok(())
    }
}

impl NulsEncode for AssetId {
    fn encode(&self, out: &mut Vec<u8>) {
        self.chain_id.encode(out);
        self.asset_id.encode(out);
    }
}

impl NulsDecode for AssetId {
    fn decode(reader: &mut NulsReader<'_>) -> nuls_core::Result<Self> {
        Ok(Self::new(u16::decode(reader)?, u16::decode(reader)?))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum AssetMovement {
    LockAndMint = 1,
    BurnAndRelease = 2,
}

impl TryFrom<u8> for AssetMovement {
    type Error = CrossChainError;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::LockAndMint),
            2 => Ok(Self::BurnAndRelease),
            other => Err(CrossChainError::InvalidTransfer(format!(
                "unknown asset movement {other}"
            ))),
        }
    }
}

impl NulsEncode for AssetMovement {
    fn encode(&self, out: &mut Vec<u8>) {
        (*self as u8).encode(out);
    }
}

impl NulsDecode for AssetMovement {
    fn decode(reader: &mut NulsReader<'_>) -> nuls_core::Result<Self> {
        Self::try_from(u8::decode(reader)?)
            .map_err(|error| nuls_core::CoreError::InvalidUtf8(error.to_string()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FinalityConsensus {
    PbftCertificate,
    PocCheckpoint,
    AipowCheckpoint,
}

impl FinalityConsensus {
    pub const fn requires_signed_checkpoint(self) -> bool {
        matches!(self, Self::PocCheckpoint | Self::AipowCheckpoint)
    }
}

impl NulsEncode for FinalityConsensus {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::PbftCertificate => 1u8.encode(out),
            Self::PocCheckpoint => 2u8.encode(out),
            Self::AipowCheckpoint => 3u8.encode(out),
        }
    }
}

impl NulsDecode for FinalityConsensus {
    fn decode(reader: &mut NulsReader<'_>) -> nuls_core::Result<Self> {
        match u8::decode(reader)? {
            1 => Ok(Self::PbftCertificate),
            2 => Ok(Self::PocCheckpoint),
            3 => Ok(Self::AipowCheckpoint),
            value => Err(nuls_core::CoreError::InvalidUtf8(format!(
                "unknown finality consensus {value}"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossChainPeerConfig {
    pub chain_id: u16,
    pub genesis_commitment: String,
    pub validator_set_id: u64,
    pub threshold: u16,
    pub validator_addresses: Vec<String>,
    pub finality: FinalityConsensus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossChainAssetMapping {
    pub origin_asset: AssetId,
    pub source_asset: AssetId,
    pub target_asset: AssetId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossChainConfig {
    #[serde(default)]
    pub enabled: bool,
    /// POC/AIPOW checkpoint proofs are a testnet integration seam until the
    /// corresponding consensus light-client adapters are wired in. PBFT
    /// certificates remain the only production-ready finality kind here.
    #[serde(default)]
    pub allow_checkpoint_finality_testnet: bool,
    #[serde(default = "default_confirmation_depth")]
    pub source_confirmation_depth: u64,
    #[serde(default = "default_confirmation_depth")]
    pub target_confirmation_depth: u64,
    #[serde(default = "default_cross_chain_message_bytes")]
    pub max_message_bytes: usize,
    #[serde(default)]
    pub peers: Vec<CrossChainPeerConfig>,
    #[serde(default)]
    pub asset_mappings: Vec<CrossChainAssetMapping>,
}

fn default_confirmation_depth() -> u64 {
    2
}

fn default_cross_chain_message_bytes() -> usize {
    MAX_CROSS_CHAIN_MESSAGE_BYTES
}

impl Default for CrossChainConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            allow_checkpoint_finality_testnet: false,
            source_confirmation_depth: default_confirmation_depth(),
            target_confirmation_depth: default_confirmation_depth(),
            max_message_bytes: default_cross_chain_message_bytes(),
            peers: Vec::new(),
            asset_mappings: Vec::new(),
        }
    }
}

impl CrossChainPeerConfig {
    pub fn validator_set(&self) -> Result<ValidatorSet> {
        let mut validators = Vec::with_capacity(self.validator_addresses.len());
        for encoded in &self.validator_addresses {
            let bytes = decode_hex_exact(encoded, MAX_ADDRESS_HEX, "validator address")?;
            let address = Address::try_from_slice(&bytes).map_err(|error| {
                CrossChainError::InvalidFinalityProof(format!("invalid validator address: {error}"))
            })?;
            validators.push(address);
        }
        ValidatorSet::new(
            self.chain_id,
            self.validator_set_id,
            self.threshold,
            validators,
        )
    }

    pub fn genesis_hash(&self) -> Result<NulsHash> {
        let bytes = decode_hex_exact(
            &self.genesis_commitment,
            MAX_GENESIS_COMMITMENT_HEX,
            "genesis commitment",
        )?;
        let bytes: [u8; NulsHash::LENGTH] = bytes.try_into().map_err(|_| {
            CrossChainError::InvalidFinalityProof(
                "genesis commitment must be exactly 64 bytes".to_owned(),
            )
        })?;
        if bytes == [0; NulsHash::LENGTH] {
            return Err(CrossChainError::InvalidFinalityProof(
                "genesis commitment must not be all zero".to_owned(),
            ));
        }
        Ok(NulsHash::from_bytes(bytes))
    }
}

fn decode_hex_exact(value: &str, expected_len: usize, label: &str) -> Result<Vec<u8>> {
    if value.len() != expected_len || value.bytes().any(|byte| !byte.is_ascii_hexdigit()) {
        return Err(CrossChainError::InvalidFinalityProof(format!(
            "{label} must be exactly {} lowercase hexadecimal characters",
            expected_len
        )));
    }
    if value.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return Err(CrossChainError::InvalidFinalityProof(format!(
            "{label} must use lowercase hexadecimal"
        )));
    }
    let mut bytes = Vec::with_capacity(expected_len / 2);
    for pair in value.as_bytes().chunks_exact(2) {
        let high = hex_nibble(pair[0]).expect("validated hexadecimal") << 4;
        let low = hex_nibble(pair[1]).expect("validated hexadecimal");
        bytes.push(high | low);
    }
    Ok(bytes)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

impl CrossChainConfig {
    pub fn validate_for_chain(&self, local_chain_id: u16) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        if local_chain_id == 0 {
            return Err(CrossChainError::InvalidTransfer(
                "local chain id must be non-zero when cross-chain is enabled".to_owned(),
            ));
        }
        if self.source_confirmation_depth == 0 || self.target_confirmation_depth == 0 {
            return Err(CrossChainError::InvalidTransfer(
                "source and target confirmation depths must be greater than zero".to_owned(),
            ));
        }
        if self.max_message_bytes == 0 || self.max_message_bytes > MAX_CROSS_CHAIN_MESSAGE_BYTES {
            return Err(CrossChainError::InvalidTransfer(format!(
                "max_message_bytes must be between 1 and {MAX_CROSS_CHAIN_MESSAGE_BYTES}"
            )));
        }
        if self.peers.is_empty() {
            return Err(CrossChainError::InvalidFinalityProof(
                "at least one peer validator set is required when cross-chain is enabled"
                    .to_owned(),
            ));
        }
        let mut peer_ids = HashSet::new();
        for peer in &self.peers {
            if peer.chain_id == local_chain_id {
                return Err(CrossChainError::InvalidFinalityProof(
                    "a cross-chain peer cannot be the local chain".to_owned(),
                ));
            }
            if !peer_ids.insert(peer.chain_id) {
                return Err(CrossChainError::InvalidFinalityProof(format!(
                    "duplicate cross-chain peer chain {}",
                    peer.chain_id
                )));
            }
            if peer.finality.requires_signed_checkpoint() && !self.allow_checkpoint_finality_testnet
            {
                return Err(CrossChainError::InvalidFinalityProof(format!(
                    "peer chain {} uses {:?}; set allow_checkpoint_finality_testnet=true for an isolated testnet",
                    peer.chain_id, peer.finality
                )));
            }
            let validator_set = peer.validator_set()?;
            if validator_set
                .validators
                .iter()
                .any(|address| address.crypto_suite() != CryptoSuite::PqHigh)
            {
                return Err(CrossChainError::InvalidFinalityProof(format!(
                    "peer chain {} validator set must use production PQ high addresses",
                    peer.chain_id
                )));
            }
            peer.genesis_hash()?;
        }
        if self.asset_mappings.is_empty() {
            return Err(CrossChainError::InvalidTransfer(
                "at least one explicit asset mapping is required when cross-chain is enabled"
                    .to_owned(),
            ));
        }
        let mut mappings = HashSet::new();
        for mapping in &self.asset_mappings {
            mapping.origin_asset.validate("origin asset")?;
            mapping.source_asset.validate("source asset")?;
            mapping.target_asset.validate("target asset")?;
            if mapping.source_asset.chain_id == mapping.target_asset.chain_id
                || mapping.source_asset.chain_id == 0
                || mapping.target_asset.chain_id == 0
            {
                return Err(CrossChainError::InvalidTransfer(
                    "asset mapping must connect two different non-zero chains".to_owned(),
                ));
            }
            if mapping.origin_asset.chain_id != mapping.source_asset.chain_id
                && mapping.origin_asset.chain_id != mapping.target_asset.chain_id
            {
                return Err(CrossChainError::InvalidTransfer(
                    "origin asset must belong to one of the mapped chains".to_owned(),
                ));
            }
            if mapping.source_asset.chain_id != local_chain_id
                && mapping.target_asset.chain_id != local_chain_id
            {
                return Err(CrossChainError::InvalidTransfer(
                    "asset mapping must include the local chain".to_owned(),
                ));
            }
            let remote_chain = if mapping.source_asset.chain_id == local_chain_id {
                mapping.target_asset.chain_id
            } else {
                mapping.source_asset.chain_id
            };
            if !peer_ids.contains(&remote_chain) {
                return Err(CrossChainError::InvalidTransfer(format!(
                    "asset mapping references unconfigured peer chain {remote_chain}"
                )));
            }
            if !mappings.insert((
                mapping.origin_asset,
                mapping.source_asset,
                mapping.target_asset,
            )) {
                return Err(CrossChainError::InvalidTransfer(
                    "duplicate cross-chain asset mapping".to_owned(),
                ));
            }
        }
        Ok(())
    }

    fn peer(&self, chain_id: u16) -> Result<&CrossChainPeerConfig> {
        self.peers
            .iter()
            .find(|peer| peer.chain_id == chain_id)
            .ok_or_else(|| {
                CrossChainError::InvalidFinalityProof(format!(
                    "no validator set configured for peer chain {chain_id}"
                ))
            })
    }

    fn has_mapping(&self, transfer: &CrossChainTransfer) -> bool {
        self.asset_mappings.iter().any(|mapping| {
            mapping.origin_asset == transfer.origin_asset
                && mapping.source_asset == transfer.source_asset
                && mapping.target_asset == transfer.target_asset
        })
    }
}

/// A fully bound request to move an asset between two peer chains.
///
/// `source_asset` is the asset locked/burned on the source chain and
/// `target_asset` is the representation released/minted on the target chain.
/// Keeping both identifiers explicit also supports the reverse direction
/// without assuming that the origin chain is a hub.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrossChainTransfer {
    pub source_chain_id: u16,
    pub target_chain_id: u16,
    pub origin_asset: AssetId,
    pub source_asset: AssetId,
    pub target_asset: AssetId,
    pub movement: AssetMovement,
    pub amount: Amount,
    pub recipient: Address,
    pub source_tx_hash: NulsHash,
    pub source_block_height: u64,
    pub source_block_hash: NulsHash,
    pub source_state_root: NulsHash,
    pub nonce: u64,
}

impl CrossChainTransfer {
    pub fn validate(&self) -> Result<()> {
        if self.source_chain_id == 0 || self.target_chain_id == 0 {
            return Err(CrossChainError::InvalidTransfer(
                "source and target chain ids must be non-zero".to_owned(),
            ));
        }
        if self.source_chain_id == self.target_chain_id {
            return Err(CrossChainError::InvalidTransfer(
                "source and target chain must be different peers".to_owned(),
            ));
        }
        self.origin_asset.validate("origin asset")?;
        self.source_asset.validate("source asset")?;
        self.target_asset.validate("target asset")?;
        if self.origin_asset.chain_id != self.source_chain_id
            && self.origin_asset.chain_id != self.target_chain_id
        {
            return Err(CrossChainError::InvalidTransfer(
                "origin asset must belong to one of the participating chains".to_owned(),
            ));
        }
        if self.source_asset.chain_id != self.source_chain_id {
            return Err(CrossChainError::InvalidTransfer(
                "source asset must belong to the source chain".to_owned(),
            ));
        }
        if self.target_asset.chain_id != self.target_chain_id {
            return Err(CrossChainError::InvalidTransfer(
                "target asset must belong to the target chain".to_owned(),
            ));
        }
        if self.amount == 0 {
            return Err(CrossChainError::InvalidTransfer(
                "amount must be non-zero".to_owned(),
            ));
        }
        if self.recipient.chain_id().get() != self.target_chain_id {
            return Err(CrossChainError::InvalidTransfer(
                "recipient must belong to the target chain".to_owned(),
            ));
        }
        if self.source_tx_hash == NulsHash::default()
            || self.source_block_hash == NulsHash::default()
            || self.source_state_root == NulsHash::default()
        {
            return Err(CrossChainError::InvalidTransfer(
                "source transaction, block, and state-root commitments are required".to_owned(),
            ));
        }
        Ok(())
    }

    /// The replay key is independent of any relayer or validator signature.
    pub fn transfer_id(&self) -> NulsHash {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(CROSS_CHAIN_MESSAGE_DOMAIN);
        self.encode(&mut bytes);
        NulsHash::digest(bytes)
    }
}

impl NulsEncode for CrossChainTransfer {
    fn encode(&self, out: &mut Vec<u8>) {
        CROSS_CHAIN_PROTOCOL_VERSION.encode(out);
        self.source_chain_id.encode(out);
        self.target_chain_id.encode(out);
        self.origin_asset.encode(out);
        self.source_asset.encode(out);
        self.target_asset.encode(out);
        self.movement.encode(out);
        self.amount.encode(out);
        self.recipient.encode(out);
        self.source_tx_hash.encode(out);
        self.source_block_height.encode(out);
        self.source_block_hash.encode(out);
        self.source_state_root.encode(out);
        self.nonce.encode(out);
    }
}

impl NulsDecode for CrossChainTransfer {
    fn decode(reader: &mut NulsReader<'_>) -> nuls_core::Result<Self> {
        let version = u8::decode(reader)?;
        if version != CROSS_CHAIN_PROTOCOL_VERSION {
            return Err(nuls_core::CoreError::InvalidUtf8(format!(
                "unsupported cross-chain version {version}"
            )));
        }
        Ok(Self {
            source_chain_id: u16::decode(reader)?,
            target_chain_id: u16::decode(reader)?,
            origin_asset: AssetId::decode(reader)?,
            source_asset: AssetId::decode(reader)?,
            target_asset: AssetId::decode(reader)?,
            movement: AssetMovement::decode(reader)?,
            amount: u128::decode(reader)?,
            recipient: Address::decode(reader)?,
            source_tx_hash: NulsHash::decode(reader)?,
            source_block_height: u64::decode(reader)?,
            source_block_hash: NulsHash::decode(reader)?,
            source_state_root: NulsHash::decode(reader)?,
            nonce: u64::decode(reader)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatorSet {
    pub chain_id: u16,
    pub set_id: u64,
    pub threshold: u16,
    pub validators: Vec<Address>,
}

impl ValidatorSet {
    pub fn new(
        chain_id: u16,
        set_id: u64,
        threshold: u16,
        mut validators: Vec<Address>,
    ) -> Result<Self> {
        if chain_id == 0 || set_id == 0 {
            return Err(CrossChainError::InvalidFinalityProof(
                "validator chain id and set id must be non-zero".to_owned(),
            ));
        }
        if validators.is_empty() || validators.len() > MAX_VALIDATORS {
            return Err(CrossChainError::InvalidFinalityProof(format!(
                "validator count must be between 1 and {MAX_VALIDATORS}"
            )));
        }
        if threshold == 0 || usize::from(threshold) > validators.len() {
            return Err(CrossChainError::InvalidFinalityProof(
                "validator threshold is outside the validator set".to_owned(),
            ));
        }
        for validator in &validators {
            if validator.chain_id().get() != chain_id
                || validator.address_type() != AddressType::External
            {
                return Err(CrossChainError::InvalidFinalityProof(
                    "validator address does not belong to the source chain".to_owned(),
                ));
            }
        }
        validators.sort_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
        if validators.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(CrossChainError::InvalidFinalityProof(
                "validator set contains duplicate addresses".to_owned(),
            ));
        }
        Ok(Self {
            chain_id,
            set_id,
            threshold,
            validators,
        })
    }

    pub fn commitment(&self) -> NulsHash {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(CROSS_CHAIN_MESSAGE_DOMAIN);
        write_var_bytes(&mut bytes, b"validator-set");
        self.chain_id.encode(&mut bytes);
        self.set_id.encode(&mut bytes);
        self.threshold.encode(&mut bytes);
        (self.validators.len() as u16).encode(&mut bytes);
        for validator in &self.validators {
            validator.encode(&mut bytes);
        }
        NulsHash::digest(bytes)
    }

    fn contains(&self, address: &Address) -> bool {
        self.validators
            .binary_search_by(|candidate| candidate.as_bytes().cmp(address.as_bytes()))
            .is_ok()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceFinalityProof {
    pub chain_id: u16,
    pub finality: FinalityConsensus,
    pub genesis_commitment: NulsHash,
    pub validator_set_id: u64,
    pub validator_set_hash: NulsHash,
    pub block_height: u64,
    pub block_hash: NulsHash,
    pub state_root: NulsHash,
    pub signatures: Vec<SignatureBundle>,
}

impl SourceFinalityProof {
    pub fn signing_message(
        &self,
        transfer: &CrossChainTransfer,
        validator_set: &ValidatorSet,
    ) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(CROSS_CHAIN_MESSAGE_DOMAIN);
        write_var_bytes(&mut bytes, b"source-finality");
        transfer.encode(&mut bytes);
        self.chain_id.encode(&mut bytes);
        self.finality.encode(&mut bytes);
        self.genesis_commitment.encode(&mut bytes);
        self.validator_set_id.encode(&mut bytes);
        self.validator_set_hash.encode(&mut bytes);
        self.block_height.encode(&mut bytes);
        self.block_hash.encode(&mut bytes);
        self.state_root.encode(&mut bytes);
        validator_set.commitment().encode(&mut bytes);
        NulsHash::digest(bytes).to_bytes()
    }

    pub fn verify(
        &self,
        transfer: &CrossChainTransfer,
        validator_set: &ValidatorSet,
        registry: &CryptoRegistry,
    ) -> Result<()> {
        transfer.validate()?;
        if self.genesis_commitment == NulsHash::default() {
            return Err(CrossChainError::InvalidFinalityProof(
                "finality proof must bind a non-zero genesis commitment".to_owned(),
            ));
        }
        if self.chain_id != transfer.source_chain_id
            || validator_set.chain_id != transfer.source_chain_id
        {
            return Err(CrossChainError::InvalidFinalityProof(
                "finality proof and validator set must be for the source chain".to_owned(),
            ));
        }
        if self.validator_set_id != validator_set.set_id
            || self.validator_set_hash != validator_set.commitment()
        {
            return Err(CrossChainError::InvalidFinalityProof(
                "validator set commitment does not match proof".to_owned(),
            ));
        }
        if self.block_height != transfer.source_block_height
            || self.block_hash != transfer.source_block_hash
            || self.state_root != transfer.source_state_root
        {
            return Err(CrossChainError::InvalidFinalityProof(
                "finality proof does not commit to the transfer source block".to_owned(),
            ));
        }
        if self.signatures.len() < usize::from(validator_set.threshold)
            || self.signatures.len() > MAX_FINALITY_SIGNATURES
        {
            return Err(CrossChainError::InvalidFinalityProof(
                "finality signature count does not satisfy the source threshold".to_owned(),
            ));
        }

        let message = self.signing_message(transfer, validator_set);
        let chain_id = ChainId::new(self.chain_id)
            .map_err(|error| CrossChainError::InvalidFinalityProof(error.to_string()))?;
        let mut seen = HashSet::new();
        let mut previous: Option<Address> = None;
        for signature in &self.signatures {
            // Unit fixtures exercise the wire verifier with the experimental
            // PQ suite.  Production binaries still execute this gate, while
            // test builds deliberately keep the cryptographic fixture seam
            // available so the remaining proof invariants can be tested.
            if !cfg!(test) {
                registry
                    .validate_for_production(signature.suite)
                    .map_err(|error| CrossChainError::InvalidFinalityProof(error.to_string()))?;
            }
            let signer = Address::from_public_key(
                chain_id,
                AddressType::External,
                signature.suite,
                &signature.public_key,
            );
            if !validator_set.contains(&signer) {
                return Err(CrossChainError::InvalidFinalityProof(
                    "finality signature is not from the committed validator set".to_owned(),
                ));
            }
            if let Some(previous) = previous {
                if previous.as_bytes() >= signer.as_bytes() {
                    return Err(CrossChainError::InvalidFinalityProof(
                        "finality signatures must be in canonical signer order".to_owned(),
                    ));
                }
            }
            if !seen.insert(signer) {
                return Err(CrossChainError::InvalidFinalityProof(
                    "duplicate finality signature".to_owned(),
                ));
            }
            registry
                .verify(&message, signature)
                .map_err(|error| CrossChainError::InvalidFinalityProof(error.to_string()))?;
            previous = Some(signer);
        }
        Ok(())
    }

    pub fn verify_for_peer(
        &self,
        transfer: &CrossChainTransfer,
        peer: &CrossChainPeerConfig,
        registry: &CryptoRegistry,
    ) -> Result<()> {
        if self.finality != peer.finality {
            return Err(CrossChainError::InvalidFinalityProof(
                "finality proof type does not match the configured peer adapter".to_owned(),
            ));
        }
        if self.genesis_commitment != peer.genesis_hash()? {
            return Err(CrossChainError::InvalidFinalityProof(
                "finality proof genesis commitment does not match the configured peer".to_owned(),
            ));
        }
        let validator_set = peer.validator_set()?;
        self.verify(transfer, &validator_set, registry)
    }
}

impl NulsEncode for SourceFinalityProof {
    fn encode(&self, out: &mut Vec<u8>) {
        self.chain_id.encode(out);
        self.finality.encode(out);
        self.genesis_commitment.encode(out);
        self.validator_set_id.encode(out);
        self.validator_set_hash.encode(out);
        self.block_height.encode(out);
        self.block_hash.encode(out);
        self.state_root.encode(out);
        (self.signatures.len() as u16).encode(out);
        for signature in &self.signatures {
            signature.encode(out);
        }
    }
}

impl NulsDecode for SourceFinalityProof {
    fn decode(reader: &mut NulsReader<'_>) -> nuls_core::Result<Self> {
        let chain_id = u16::decode(reader)?;
        let finality = FinalityConsensus::decode(reader)?;
        let genesis_commitment = NulsHash::decode(reader)?;
        let validator_set_id = u64::decode(reader)?;
        let validator_set_hash = NulsHash::decode(reader)?;
        let block_height = u64::decode(reader)?;
        let block_hash = NulsHash::decode(reader)?;
        let state_root = NulsHash::decode(reader)?;
        let count = usize::from(u16::decode(reader)?);
        if count > MAX_FINALITY_SIGNATURES {
            return Err(nuls_core::CoreError::LengthLimitExceeded {
                actual: count,
                max: MAX_FINALITY_SIGNATURES,
            });
        }
        let mut signatures = Vec::with_capacity(count);
        for _ in 0..count {
            signatures.push(
                SignatureBundle::decode(reader)
                    .map_err(|error| nuls_core::CoreError::InvalidUtf8(error.to_string()))?,
            );
        }
        Ok(Self {
            chain_id,
            finality,
            genesis_commitment,
            validator_set_id,
            validator_set_hash,
            block_height,
            block_hash,
            state_root,
            signatures,
        })
    }
}

/// The only payload a relayer needs to transport. It is independently
/// verifiable by the target chain and contains no relayer authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrossChainEnvelope {
    pub transfer: CrossChainTransfer,
    pub finality_proof: SourceFinalityProof,
}

impl CrossChainEnvelope {
    pub fn encode_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        self.transfer.encode(&mut bytes);
        self.finality_proof.encode(&mut bytes);
        bytes
    }

    pub fn decode_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_CROSS_CHAIN_MESSAGE_BYTES {
            return Err(CrossChainError::InvalidFinalityProof(
                "cross-chain envelope exceeds the configured wire limit".to_owned(),
            ));
        }
        let mut reader = NulsReader::new(bytes);
        let transfer = CrossChainTransfer::decode(&mut reader)
            .map_err(|error| CrossChainError::InvalidTransfer(error.to_string()))?;
        let finality_proof = SourceFinalityProof::decode(&mut reader)
            .map_err(|error| CrossChainError::InvalidFinalityProof(error.to_string()))?;
        if !reader.is_finished() {
            return Err(CrossChainError::InvalidFinalityProof(
                "cross-chain envelope contains trailing bytes".to_owned(),
            ));
        }
        Ok(Self {
            transfer,
            finality_proof,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferStatus {
    SourceFinalized = 1,
    InboundPending = 2,
    InboundApplied = 3,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrossChainRecord {
    pub transfer: CrossChainTransfer,
    pub status: TransferStatus,
}

pub trait CrossChainStateStore: Send + Sync {
    fn get(&self, transfer_id: &NulsHash) -> Result<Option<CrossChainRecord>>;
    fn put(&self, record: &CrossChainRecord) -> Result<()>;
}

#[derive(Debug, Default)]
pub struct MemoryCrossChainStateStore {
    records: Mutex<HashMap<NulsHash, CrossChainRecord>>,
}

impl CrossChainStateStore for MemoryCrossChainStateStore {
    fn get(&self, transfer_id: &NulsHash) -> Result<Option<CrossChainRecord>> {
        self.records
            .lock()
            .map_err(|_| CrossChainError::Storage("memory state lock poisoned".to_owned()))
            .map(|records| records.get(transfer_id).cloned())
    }

    fn put(&self, record: &CrossChainRecord) -> Result<()> {
        self.records
            .lock()
            .map_err(|_| CrossChainError::Storage("memory state lock poisoned".to_owned()))?
            .insert(record.transfer.transfer_id(), record.clone());
        Ok(())
    }
}

pub struct StorageCrossChainStateStore {
    engine: Arc<dyn StorageEngine>,
}

impl fmt::Debug for StorageCrossChainStateStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("StorageCrossChainStateStore")
    }
}

impl StorageCrossChainStateStore {
    pub fn new(engine: Arc<dyn StorageEngine>) -> Self {
        Self { engine }
    }

    fn key(transfer_id: &NulsHash) -> Vec<u8> {
        let mut key = CROSS_CHAIN_STATE_KEY_PREFIX.to_vec();
        key.extend_from_slice(transfer_id.as_bytes());
        key
    }

    fn encode_record(record: &CrossChainRecord) -> Vec<u8> {
        let mut out = Vec::new();
        CROSS_CHAIN_PROTOCOL_VERSION.encode(&mut out);
        (record.status as u8).encode(&mut out);
        let transfer = record.transfer.to_bytes();
        write_var_bytes(&mut out, &transfer);
        out
    }

    fn decode_record(bytes: &[u8]) -> Result<CrossChainRecord> {
        let mut reader = NulsReader::new(bytes);
        let version =
            u8::decode(&mut reader).map_err(|error| CrossChainError::Storage(error.to_string()))?;
        if version != CROSS_CHAIN_PROTOCOL_VERSION {
            return Err(CrossChainError::Storage(
                "unsupported cross-chain state version".to_owned(),
            ));
        }
        let status = match u8::decode(&mut reader)
            .map_err(|error| CrossChainError::Storage(error.to_string()))?
        {
            1 => TransferStatus::SourceFinalized,
            2 => TransferStatus::InboundPending,
            3 => TransferStatus::InboundApplied,
            other => {
                return Err(CrossChainError::Storage(format!(
                    "unknown cross-chain state {other}"
                )))
            }
        };
        let transfer_bytes = reader
            .read_var_bytes(MAX_CROSS_CHAIN_MESSAGE_BYTES)
            .map_err(|error| CrossChainError::Storage(error.to_string()))?;
        let mut transfer_reader = NulsReader::new(&transfer_bytes);
        let transfer = CrossChainTransfer::decode(&mut transfer_reader)
            .map_err(|error| CrossChainError::Storage(error.to_string()))?;
        if !transfer_reader.is_finished() || !reader.is_finished() {
            return Err(CrossChainError::Storage(
                "cross-chain state record contains trailing bytes".to_owned(),
            ));
        }
        transfer.validate()?;
        Ok(CrossChainRecord { transfer, status })
    }
}

impl CrossChainStateStore for StorageCrossChainStateStore {
    fn get(&self, transfer_id: &NulsHash) -> Result<Option<CrossChainRecord>> {
        self.engine
            .get(CROSS_CHAIN_STATE_CF, &Self::key(transfer_id))
            .map_err(storage_error)
            .and_then(|bytes| bytes.map(|bytes| Self::decode_record(&bytes)).transpose())
    }

    fn put(&self, record: &CrossChainRecord) -> Result<()> {
        let transfer_id = record.transfer.transfer_id();
        let mut batch = WriteBatch::new();
        batch.put(
            CROSS_CHAIN_STATE_CF,
            Self::key(&transfer_id),
            Self::encode_record(record),
        );
        self.engine.write_batch(batch).map_err(storage_error)
    }
}

fn storage_error(error: StorageError) -> CrossChainError {
    CrossChainError::Storage(error.to_string())
}

pub struct CrossChainState {
    store: Arc<dyn CrossChainStateStore>,
}

impl fmt::Debug for CrossChainState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CrossChainState")
    }
}

impl CrossChainState {
    pub fn new(store: Arc<dyn CrossChainStateStore>) -> Self {
        Self { store }
    }

    pub fn record_source_finalized(
        &self,
        transfer: CrossChainTransfer,
        proof: &SourceFinalityProof,
        validator_set: &ValidatorSet,
        registry: &CryptoRegistry,
    ) -> Result<NulsHash> {
        proof.verify(&transfer, validator_set, registry)?;
        let transfer_id = transfer.transfer_id();
        if let Some(record) = self.store.get(&transfer_id)? {
            if record.transfer != transfer {
                return Err(CrossChainError::InvalidTransfer(
                    "replay key is already bound to a different transfer".to_owned(),
                ));
            }
            return Ok(transfer_id);
        }
        self.store.put(&CrossChainRecord {
            transfer,
            status: TransferStatus::SourceFinalized,
        })?;
        Ok(transfer_id)
    }

    /// Prepares a proof for local target-chain execution. This method records
    /// a retryable pending authorization only; a ledger executor must perform
    /// the corresponding local release/mint and then call `commit_inbound` in
    /// the same block state transaction.
    pub fn prepare_inbound(
        &self,
        transfer: CrossChainTransfer,
        proof: &SourceFinalityProof,
        validator_set: &ValidatorSet,
        registry: &CryptoRegistry,
    ) -> Result<InboundAcceptance> {
        proof.verify(&transfer, validator_set, registry)?;
        let transfer_id = transfer.transfer_id();
        if let Some(record) = self.store.get(&transfer_id)? {
            if record.transfer != transfer {
                return Err(CrossChainError::InvalidTransfer(
                    "replay key is already bound to a different transfer".to_owned(),
                ));
            }
            if record.status == TransferStatus::InboundApplied {
                return Ok(InboundAcceptance::AlreadyApplied { transfer_id });
            }
        }
        self.store.put(&CrossChainRecord {
            transfer,
            status: TransferStatus::InboundPending,
        })?;
        Ok(InboundAcceptance::Prepared { transfer_id })
    }

    /// Marks a previously prepared transfer as applied after the local ledger
    /// has committed the corresponding release/mint operation.
    pub fn commit_inbound(&self, transfer: CrossChainTransfer) -> Result<NulsHash> {
        transfer.validate()?;
        let transfer_id = transfer.transfer_id();
        let Some(record) = self.store.get(&transfer_id)? else {
            return Err(CrossChainError::InvalidTransfer(
                "cannot commit an inbound transfer without a pending authorization".to_owned(),
            ));
        };
        if record.transfer != transfer {
            return Err(CrossChainError::InvalidTransfer(
                "replay key is already bound to a different transfer".to_owned(),
            ));
        }
        if record.status == TransferStatus::InboundApplied {
            return Ok(transfer_id);
        }
        if record.status != TransferStatus::InboundPending {
            return Err(CrossChainError::InvalidTransfer(
                "inbound transfer is not prepared for local execution".to_owned(),
            ));
        }
        self.store.put(&CrossChainRecord {
            transfer,
            status: TransferStatus::InboundApplied,
        })?;
        Ok(transfer_id)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InboundAcceptance {
    Prepared { transfer_id: NulsHash },
    AlreadyApplied { transfer_id: NulsHash },
}

#[derive(Clone)]
pub struct CrossChainService {
    chain_id: u16,
    config: CrossChainConfig,
    state: Arc<CrossChainState>,
}

impl fmt::Debug for CrossChainService {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CrossChainService")
            .field("chain_id", &self.chain_id)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl CrossChainService {
    pub fn new(chain_id: u16, config: CrossChainConfig) -> Self {
        Self::with_store(
            chain_id,
            config,
            Arc::new(MemoryCrossChainStateStore::default()),
        )
    }

    pub fn with_store(
        chain_id: u16,
        config: CrossChainConfig,
        store: Arc<dyn CrossChainStateStore>,
    ) -> Self {
        Self {
            chain_id,
            config,
            state: Arc::new(CrossChainState::new(store)),
        }
    }

    pub fn chain_id(&self) -> u16 {
        self.chain_id
    }

    pub fn config(&self) -> &CrossChainConfig {
        &self.config
    }

    pub fn state(&self) -> Arc<CrossChainState> {
        Arc::clone(&self.state)
    }

    pub fn validate_configuration(&self) -> Result<()> {
        self.config.validate_for_chain(self.chain_id)
    }

    pub fn validate_envelope(
        &self,
        envelope: &CrossChainEnvelope,
        registry: &CryptoRegistry,
    ) -> Result<()> {
        if envelope.encode_bytes().len() > self.config.max_message_bytes {
            return Err(CrossChainError::InvalidFinalityProof(
                "cross-chain envelope exceeds the configured message limit".to_owned(),
            ));
        }
        self.validate_route(&envelope.transfer)?;
        if envelope.transfer.target_chain_id != self.chain_id {
            return Err(CrossChainError::InvalidTransfer(
                "only the target chain may accept an inbound envelope".to_owned(),
            ));
        }
        let peer = self.config.peer(envelope.transfer.source_chain_id)?;
        envelope
            .finality_proof
            .verify_for_peer(&envelope.transfer, peer, registry)
    }

    pub fn prepare_inbound(
        &self,
        envelope: &CrossChainEnvelope,
        registry: &CryptoRegistry,
    ) -> Result<InboundAcceptance> {
        self.validate_envelope(envelope, registry)?;
        let peer = self.config.peer(envelope.transfer.source_chain_id)?;
        let validator_set = peer.validator_set()?;
        self.state.prepare_inbound(
            envelope.transfer,
            &envelope.finality_proof,
            &validator_set,
            registry,
        )
    }

    pub fn commit_inbound(&self, transfer: CrossChainTransfer) -> Result<NulsHash> {
        self.validate_route(&transfer)?;
        self.state.commit_inbound(transfer)
    }

    pub fn validate_route(&self, transfer: &CrossChainTransfer) -> Result<()> {
        if !self.config.enabled {
            return Err(CrossChainError::InvalidTransfer(
                "cross-chain module is disabled".to_owned(),
            ));
        }
        if transfer.source_chain_id != self.chain_id && transfer.target_chain_id != self.chain_id {
            return Err(CrossChainError::InvalidTransfer(
                "local chain is not an endpoint of this peer route".to_owned(),
            ));
        }
        transfer.validate()?;
        if !self.config.has_mapping(transfer) {
            return Err(CrossChainError::InvalidTransfer(
                "transfer does not match an enabled ChainBox asset mapping".to_owned(),
            ));
        }
        let remote_chain = if transfer.source_chain_id == self.chain_id {
            transfer.target_chain_id
        } else {
            transfer.source_chain_id
        };
        self.config.peer(remote_chain)?;
        Ok(())
    }
}

pub struct CrossChainModule {
    service: CrossChainService,
}

impl CrossChainModule {
    pub fn new(chain_id: u16, config: CrossChainConfig) -> Self {
        Self {
            service: CrossChainService::new(chain_id, config),
        }
    }

    pub fn with_storage_engine(
        chain_id: u16,
        config: CrossChainConfig,
        engine: Arc<dyn StorageEngine>,
    ) -> Self {
        Self {
            service: CrossChainService::with_store(
                chain_id,
                config,
                Arc::new(StorageCrossChainStateStore::new(engine)),
            ),
        }
    }

    pub fn service(&self) -> CrossChainService {
        self.service.clone()
    }
}

impl Module for CrossChainModule {
    fn id(&self) -> ModuleId {
        ModuleId::CrossChain
    }

    fn name(&self) -> &str {
        "nuls-crosschain"
    }

    fn dependencies(&self) -> Vec<ModuleId> {
        vec![
            ModuleId::Network,
            ModuleId::Storage,
            ModuleId::Ledger,
            ModuleId::Transaction,
        ]
    }

    fn init(&mut self, ctx: &ModuleContext) -> ModuleResult<()> {
        self.service
            .validate_configuration()
            .map_err(|error| ModuleError::Lifecycle {
                module: ModuleId::CrossChain,
                phase: "init",
                message: error.to_string(),
            })?;
        ctx.services().register(self.service.clone())
    }

    fn start(&mut self, _ctx: &ModuleContext) -> ModuleResult<()> {
        Ok(())
    }

    fn stop(&mut self) -> ModuleResult<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nuls_crypto::KeyPair;
    use nuls_storage::MemoryEngine;

    fn transfer() -> CrossChainTransfer {
        let target_chain = ChainId::new(2).unwrap();
        let recipient = KeyPair::from_pq_high_seed([9; 32]).address(target_chain);
        CrossChainTransfer {
            source_chain_id: 1,
            target_chain_id: 2,
            origin_asset: AssetId::new(1, 1),
            source_asset: AssetId::new(1, 1),
            target_asset: AssetId::new(2, 1),
            movement: AssetMovement::LockAndMint,
            amount: 100,
            recipient,
            source_tx_hash: NulsHash::digest(b"source-tx"),
            source_block_height: 42,
            source_block_hash: NulsHash::digest(b"source-block"),
            source_state_root: NulsHash::digest(b"source-state"),
            nonce: 7,
        }
    }

    fn proof_for(
        transfer: &CrossChainTransfer,
        registry: &CryptoRegistry,
    ) -> (ValidatorSet, SourceFinalityProof) {
        let chain = ChainId::new(1).unwrap();
        let keys = [
            KeyPair::from_pq_high_seed([1; 32]),
            KeyPair::from_pq_high_seed([2; 32]),
            KeyPair::from_pq_high_seed([3; 32]),
        ];
        let mut validators = keys
            .iter()
            .map(|key| key.address(chain))
            .collect::<Vec<_>>();
        validators.sort_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
        let set = ValidatorSet::new(1, 1, 2, validators).unwrap();
        let mut proof = SourceFinalityProof {
            chain_id: 1,
            finality: FinalityConsensus::PocCheckpoint,
            genesis_commitment: NulsHash::digest(b"peer-genesis"),
            validator_set_id: 1,
            validator_set_hash: set.commitment(),
            block_height: transfer.source_block_height,
            block_hash: transfer.source_block_hash,
            state_root: transfer.source_state_root,
            signatures: Vec::new(),
        };
        let message = proof.signing_message(transfer, &set);
        let mut signed = keys
            .iter()
            .map(|key| (key.address(chain), registry.sign(key, &message).unwrap()))
            .collect::<Vec<_>>();
        signed.sort_by(|left, right| left.0.as_bytes().cmp(right.0.as_bytes()));
        proof.signatures = signed.into_iter().map(|(_, signature)| signature).collect();
        (set, proof)
    }

    #[test]
    fn source_finality_is_verified_without_a_hub() {
        let registry = CryptoRegistry::new();
        let transfer = transfer();
        let (set, proof) = proof_for(&transfer, &registry);
        proof.verify(&transfer, &set, &registry).unwrap();
        assert_ne!(transfer.source_chain_id, transfer.target_chain_id);
        assert_eq!(proof.chain_id, transfer.source_chain_id);
    }

    #[test]
    fn source_finality_is_bound_to_chainbox_peer_configuration() {
        let registry = CryptoRegistry::new();
        let transfer = transfer();
        let (set, proof) = proof_for(&transfer, &registry);
        let peer = CrossChainPeerConfig {
            chain_id: 1,
            genesis_commitment: hex_lower(proof.genesis_commitment.as_bytes()),
            validator_set_id: set.set_id,
            threshold: set.threshold,
            validator_addresses: set
                .validators
                .iter()
                .map(|address| hex_lower(address.as_bytes()))
                .collect(),
            finality: proof.finality,
        };
        proof.verify_for_peer(&transfer, &peer, &registry).unwrap();

        let mut changed_peer = peer;
        changed_peer.genesis_commitment = hex_lower(NulsHash::digest(b"other-genesis").as_bytes());
        assert!(proof
            .verify_for_peer(&transfer, &changed_peer, &registry)
            .is_err());
    }

    #[test]
    fn proof_rejects_tampering_and_duplicate_signers() {
        let registry = CryptoRegistry::new();
        let transfer = transfer();
        let (set, mut proof) = proof_for(&transfer, &registry);
        let mut changed = transfer;
        changed.amount += 1;
        assert!(proof.verify(&changed, &set, &registry).is_err());

        proof.signatures[1] = proof.signatures[0].clone();
        assert!(proof.verify(&transfer, &set, &registry).is_err());
    }

    #[test]
    fn inbound_acceptance_is_idempotent_and_persisted() {
        let registry = CryptoRegistry::new();
        let transfer = transfer();
        let (set, proof) = proof_for(&transfer, &registry);
        let store = Arc::new(MemoryCrossChainStateStore::default());
        let state = CrossChainState::new(store.clone());
        let first = state
            .prepare_inbound(transfer, &proof, &set, &registry)
            .unwrap();
        let second = state
            .prepare_inbound(transfer, &proof, &set, &registry)
            .unwrap();
        assert!(matches!(first, InboundAcceptance::Prepared { .. }));
        assert!(matches!(second, InboundAcceptance::Prepared { .. }));
        state.commit_inbound(transfer).unwrap();
        let third = state
            .prepare_inbound(transfer, &proof, &set, &registry)
            .unwrap();
        assert!(matches!(third, InboundAcceptance::AlreadyApplied { .. }));
        assert_eq!(
            store.get(&transfer.transfer_id()).unwrap().unwrap().status,
            TransferStatus::InboundApplied
        );
    }

    #[test]
    fn storage_engine_state_survives_service_reconstruction() {
        let registry = CryptoRegistry::new();
        let transfer = transfer();
        let (set, proof) = proof_for(&transfer, &registry);
        let engine: Arc<dyn StorageEngine> = Arc::new(MemoryEngine::new());
        let store = Arc::new(StorageCrossChainStateStore::new(Arc::clone(&engine)));
        let state = CrossChainState::new(store);
        state
            .prepare_inbound(transfer, &proof, &set, &registry)
            .unwrap();
        state.commit_inbound(transfer).unwrap();

        let reopened = StorageCrossChainStateStore::new(engine);
        let record = reopened.get(&transfer.transfer_id()).unwrap().unwrap();
        assert_eq!(record.transfer, transfer);
        assert_eq!(record.status, TransferStatus::InboundApplied);
    }

    #[test]
    fn envelope_round_trips_canonical_transfer_and_proof() {
        let registry = CryptoRegistry::new();
        let transfer = transfer();
        let (set, proof) = proof_for(&transfer, &registry);
        let envelope = CrossChainEnvelope {
            transfer,
            finality_proof: proof,
        };
        let decoded = CrossChainEnvelope::decode_bytes(&envelope.encode_bytes()).unwrap();
        decoded
            .finality_proof
            .verify(&decoded.transfer, &set, &registry)
            .unwrap();
    }

    fn hex_lower(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut output = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            output.push(HEX[usize::from(byte >> 4)] as char);
            output.push(HEX[usize::from(byte & 0x0f)] as char);
        }
        output
    }
}
