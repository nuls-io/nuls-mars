//! Concrete PBFT consensus engine core.
//!
//! This crate implements the validator-set and commit-certificate rules used by
//! fork-choice/finality without network side effects. View-change networking and
//! signature persistence build on top of these deterministic checks.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use nuls_block::{Block, BlockHeader};
use nuls_consensus::{
    pbft_commit_quorum_size, ConsensusBlockData, ConsensusConfig, ConsensusEngine,
    ConsensusEngineBox, ConsensusEngineRegistry, ConsensusError, ConsensusForkChoiceWeight,
    ConsensusSafetyMode, ConsensusState, ConsensusStatus, ConsensusType, PackerInfo, PackingInfo,
    PbftConsensusConfig, PbftEconomicMode, PenaltyReason, RoundInfo, PBFT_CONSENSUS_TX_TYPES,
};
use nuls_core::{
    serialize::{write_var_bytes, write_var_u64, NulsReader},
    Address, NulsDecode, NulsEncode, NulsHash,
};
use nuls_crypto::{CryptoRegistry, KeyPair, SignatureBundle};
use nuls_module::{Module, ModuleContext, ModuleError, ModuleId};
use nuls_transaction::Transaction;
use thiserror::Error;

pub type PbftResult<T> = std::result::Result<T, PbftError>;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PbftError {
    #[error("PBFT engine requires consensus_type=pbft, got {0}")]
    InvalidConsensusType(ConsensusType),
    #[error("PBFT validator set must contain at least one validator")]
    EmptyValidatorSet,
    #[error("signed PBFT validator set must contain at least four validators, got {0}")]
    TooFewValidators(usize),
    #[error("PBFT validator set is too large: {0}")]
    TooManyValidators(usize),
    #[error("duplicate PBFT validator public key: {0}")]
    DuplicateValidator(String),
    #[error("unknown PBFT validator index: {0}")]
    UnknownValidator(u16),
    #[error("duplicate PBFT commit vote from validator index: {0}")]
    DuplicateCommitVote(u16),
    #[error("PBFT commit certificate targets a different block")]
    CertificateBlockMismatch,
    #[error("PBFT commit certificate quorum not met: votes={votes} quorum={quorum}")]
    QuorumNotMet { votes: u16, quorum: u16 },
    #[error("invalid PBFT protocol message: {0}")]
    InvalidProtocolMessage(String),
    #[error("PBFT protocol message is signed by a non-validator")]
    UnauthorizedProtocolSigner,
    #[error("PBFT protocol message references an unknown phase {0}")]
    UnknownProtocolPhase(u8),
    #[error("PBFT protocol message is missing the required pre-prepare")]
    MissingPrePrepare,
    #[error("PBFT protocol message is missing prepare quorum")]
    MissingPrepareQuorum,
    #[error("PBFT protocol message has an invalid leader")]
    InvalidProtocolLeader,
    #[error("PBFT ViewChange/NewView proof is invalid: {0}")]
    InvalidViewChangeProof(String),
    #[error("PBFT NewView selected a value that is not safe: {0}")]
    UnsafeNewViewValue(String),
    #[error("PBFT protocol message or certificate is missing the required genesis binding")]
    MissingGenesisBinding,
    #[error("PBFT protocol message or certificate targets a different genesis")]
    GenesisMismatch,
    #[error("{0}")]
    ProtocolEquivocation(Box<PbftEquivocationEvidence>),
    #[error("consensus error: {0}")]
    Consensus(#[from] ConsensusError),
}

impl From<PbftError> for ConsensusError {
    fn from(error: PbftError) -> Self {
        match error {
            PbftError::Consensus(err) => err,
            PbftError::InvalidConsensusType(_)
            | PbftError::EmptyValidatorSet
            | PbftError::TooFewValidators(_) => ConsensusError::InvalidConfig(error.to_string()),
            other => ConsensusError::BlockHeaderVerification(other.to_string()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PbftValidator {
    pub index: u16,
    pub public_key: String,
    pub name: String,
    pub organization: String,
    pub voting_power: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PbftValidatorSet {
    id: u64,
    validators: Vec<PbftValidator>,
}

impl PbftValidatorSet {
    pub fn new(id: u64, mut validators: Vec<PbftValidator>) -> PbftResult<Self> {
        if validators.is_empty() {
            return Err(PbftError::EmptyValidatorSet);
        }
        if validators.len() < 4 {
            return Err(PbftError::TooFewValidators(validators.len()));
        }
        if validators.len() > u16::MAX as usize {
            return Err(PbftError::TooManyValidators(validators.len()));
        }

        let mut public_keys = HashSet::new();
        for validator in &mut validators {
            let public_key = decode_validator_public_key(&validator.public_key)?;
            let canonical_public_key = encode_validator_public_key(&public_key);
            if !public_keys.insert(public_key) {
                return Err(PbftError::DuplicateValidator(canonical_public_key));
            }
            validator.public_key = canonical_public_key;
        }

        Ok(Self { id, validators })
    }

    pub fn bootstrap(count: u16) -> Self {
        let count = count.max(1);
        let validators = (0..count)
            .map(|index| PbftValidator {
                index,
                public_key: format!("bootstrap-pbft-validator-{index}"),
                name: format!("bootstrap-{index}"),
                organization: "bootstrap".to_owned(),
                voting_power: 1,
            })
            .collect();
        // Bootstrap identities deliberately are not signing keys. This legacy
        // development-only set can therefore remain smaller than the minimum
        // signed PBFT committee while still using the safe n-f quorum rule.
        Self { id: 0, validators }
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn validator_count(&self) -> u16 {
        self.validators.len() as u16
    }

    pub fn quorum_size(&self) -> u16 {
        pbft_commit_quorum_size(self.validator_count())
    }

    pub fn validators(&self) -> &[PbftValidator] {
        &self.validators
    }

    pub fn contains_index(&self, index: u16) -> bool {
        self.validators
            .get(usize::from(index))
            .is_some_and(|validator| validator.index == index)
    }

    pub fn quorum_validator_indexes(&self) -> Vec<u16> {
        self.validators
            .iter()
            .take(usize::from(self.quorum_size()))
            .map(|validator| validator.index)
            .collect()
    }

    pub fn verify_commit_certificate(&self, certificate: &PbftCommitCertificate) -> PbftResult<()> {
        if certificate.validator_set_id != self.id {
            return Err(PbftError::CertificateBlockMismatch);
        }
        let mut seen = HashSet::new();
        for vote in &certificate.votes {
            if vote.block_hash != certificate.block_hash {
                return Err(PbftError::CertificateBlockMismatch);
            }
            if !self.contains_index(vote.validator_index) {
                return Err(PbftError::UnknownValidator(vote.validator_index));
            }
            if !seen.insert(vote.validator_index) {
                return Err(PbftError::DuplicateCommitVote(vote.validator_index));
            }
        }
        let vote_count = seen.len() as u16;
        let quorum = self.quorum_size();
        if vote_count < quorum {
            return Err(PbftError::QuorumNotMet {
                votes: vote_count,
                quorum,
            });
        }
        Ok(())
    }

    pub fn verify_protocol_message(
        &self,
        message: &PbftProtocolMessage,
        registry: &CryptoRegistry,
    ) -> PbftResult<()> {
        if message.validator_set_id != self.id {
            return Err(PbftError::CertificateBlockMismatch);
        }
        let validator = self
            .validators
            .get(message.sender_index as usize)
            .filter(|validator| validator.index == message.sender_index)
            .ok_or(PbftError::UnknownValidator(message.sender_index))?;
        let expected_public_key = decode_validator_public_key(&validator.public_key)?;
        if message.signature.public_key != expected_public_key {
            return Err(PbftError::UnauthorizedProtocolSigner);
        }
        registry
            .verify(&message.signing_preimage(), &message.signature)
            .map_err(|err| PbftError::InvalidProtocolMessage(format!("verify signature: {err}")))
    }

    /// Production verification for PBFT-v3. Historical PBFT-v1/v2 signatures
    /// remain decodable but cannot satisfy this genesis-bound policy.
    pub fn verify_protocol_message_for_genesis(
        &self,
        expected_genesis_commitment: NulsHash,
        message: &PbftProtocolMessage,
        registry: &CryptoRegistry,
    ) -> PbftResult<()> {
        if message.protocol_version() != PBFT_PROTOCOL_VERSION_V3
            || message.genesis_commitment().is_none()
        {
            return Err(PbftError::MissingGenesisBinding);
        }
        if message.genesis_commitment() != Some(expected_genesis_commitment) {
            return Err(PbftError::GenesisMismatch);
        }
        registry
            .validate_for_production(message.signature.suite)
            .map_err(|err| {
                PbftError::InvalidProtocolMessage(format!(
                    "PBFT-v3 signature suite is not approved for production: {err}"
                ))
            })?;
        self.verify_protocol_message(message, registry)
    }
}

fn decode_validator_public_key(value: &str) -> PbftResult<Vec<u8>> {
    if value.is_empty() || !value.len().is_multiple_of(2) {
        return Err(PbftError::InvalidProtocolMessage(
            "validator public key must be even-length lowercase or uppercase hex".to_owned(),
        ));
    }
    let mut bytes = Vec::with_capacity(value.len() / 2);
    for pair in value.as_bytes().chunks_exact(2) {
        let high = decode_hex_nibble(pair[0]).ok_or_else(|| {
            PbftError::InvalidProtocolMessage("validator public key is not hex".to_owned())
        })?;
        let low = decode_hex_nibble(pair[1]).ok_or_else(|| {
            PbftError::InvalidProtocolMessage("validator public key is not hex".to_owned())
        })?;
        bytes.push((high << 4) | low);
    }
    Ok(bytes)
}

fn decode_hex_nibble(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

fn encode_validator_public_key(value: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(value.len().saturating_mul(2));
    for byte in value {
        encoded.push(HEX[usize::from(byte >> 4)] as char);
        encoded.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    encoded
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PbftCommitVote {
    pub validator_index: u16,
    pub block_hash: NulsHash,
}

impl NulsEncode for PbftCommitVote {
    fn encode(&self, out: &mut Vec<u8>) {
        self.validator_index.encode(out);
        self.block_hash.encode(out);
    }
}

impl NulsDecode for PbftCommitVote {
    fn decode(reader: &mut NulsReader<'_>) -> nuls_core::Result<Self> {
        Ok(Self {
            validator_index: u16::decode(reader)?,
            block_hash: NulsHash::decode(reader)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PbftCommitCertificate {
    pub validator_set_id: u64,
    pub block_height: u64,
    pub block_hash: NulsHash,
    pub votes: Vec<PbftCommitVote>,
}

impl PbftCommitCertificate {
    pub fn new(
        validator_set_id: u64,
        block_height: u64,
        block_hash: NulsHash,
        validator_indexes: impl IntoIterator<Item = u16>,
    ) -> Self {
        Self {
            validator_set_id,
            block_height,
            block_hash,
            votes: validator_indexes
                .into_iter()
                .map(|validator_index| PbftCommitVote {
                    validator_index,
                    block_hash,
                })
                .collect(),
        }
    }

    pub fn vote_count(&self) -> u16 {
        self.votes.len().min(u16::MAX as usize) as u16
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.validator_set_id.encode(&mut out);
        self.block_height.encode(&mut out);
        self.block_hash.encode(&mut out);
        write_var_u64(&mut out, self.votes.len() as u64);
        for vote in &self.votes {
            vote.encode(&mut out);
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> nuls_core::Result<Self> {
        let mut reader = NulsReader::new(bytes);
        let validator_set_id = u64::decode(&mut reader)?;
        let block_height = u64::decode(&mut reader)?;
        let block_hash = NulsHash::decode(&mut reader)?;
        let vote_count = reader.read_var_u64()? as usize;
        let mut votes = Vec::with_capacity(vote_count);
        for _ in 0..vote_count {
            votes.push(PbftCommitVote::decode(&mut reader)?);
        }
        Ok(Self {
            validator_set_id,
            block_height,
            block_hash,
            votes,
        })
    }
}

const PBFT_PROTOCOL_VERSION_V1: u8 = 1;
const PBFT_PROTOCOL_VERSION_V2: u8 = 2;
/// PBFT-v3 binds view-change locks and NewView quorum evidence into the
/// validator signature.  Genesis-bound traffic must use this version; v1/v2
/// remain decodable only for historical replay.
const PBFT_PROTOCOL_VERSION_V3: u8 = 3;
const PBFT_PROTOCOL_DOMAIN_V1: &[u8] = b"NULS-MARS-PBFT-PROTOCOL-V1";
const PBFT_PROTOCOL_DOMAIN_V2: &[u8] = b"NULS-MARS-PBFT-PROTOCOL-V2";
const PBFT_PROTOCOL_DOMAIN_V3: &[u8] = b"NULS-MARS-PBFT-PROTOCOL-V3";
const PBFT_WIRE_MAGIC_V1: [u8; 4] = *b"PBW1";
const PBFT_WIRE_MAGIC_V2: [u8; 4] = *b"PBW2";
const PBFT_WIRE_MAGIC_V3: [u8; 4] = *b"PBW3";
const PBFT_WIRE_PROTOCOL_MESSAGE: u8 = 1;
const PBFT_WIRE_FINALITY_CERTIFICATE: u8 = 2;
const MAX_PBFT_PROTOCOL_MESSAGES: usize = 1_024;
const MAX_PBFT_WIRE_PAYLOAD: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PbftPhase {
    PrePrepare,
    Prepare,
    Commit,
    ViewChange,
    NewView,
}

impl PbftPhase {
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::PrePrepare => 1,
            Self::Prepare => 2,
            Self::Commit => 3,
            Self::ViewChange => 4,
            Self::NewView => 5,
        }
    }

    pub fn from_u8(value: u8) -> PbftResult<Self> {
        match value {
            1 => Ok(Self::PrePrepare),
            2 => Ok(Self::Prepare),
            3 => Ok(Self::Commit),
            4 => Ok(Self::ViewChange),
            5 => Ok(Self::NewView),
            other => Err(PbftError::UnknownProtocolPhase(other)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PbftProtocolMessage {
    protocol_version: u8,
    genesis_commitment: Option<NulsHash>,
    pub chain_id: u16,
    pub validator_set_id: u64,
    pub height: u64,
    pub view: u64,
    pub phase: PbftPhase,
    pub block_hash: NulsHash,
    pub sender_index: u16,
    /// A signed statement of the sender's highest prepared lock, if it has
    /// one.  The `Box` deliberately breaks the message/proof recursion while
    /// keeping the proof part of the signed canonical preimage.
    view_change_proof: Option<Box<PbftPreparedCertificate>>,
    /// A NewView carries the full signed ViewChange quorum rather than relying
    /// on whichever local gossip messages happened to arrive first.
    new_view_proof: Vec<PbftProtocolMessage>,
    pub signature: SignatureBundle,
}

/// Evidence that a value became prepared in an earlier PBFT view.  A valid
/// proof contains the leader's PrePrepare and a unique quorum of Prepare
/// signatures for one `(height, view, block_hash)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PbftPreparedCertificate {
    pub prepared_view: u64,
    pub block_hash: NulsHash,
    pub pre_prepare: Box<PbftProtocolMessage>,
    pub prepares: Vec<PbftProtocolMessage>,
}

/// Control-plane evidence supplied to an external PBFT signer.  The signer
/// signs the canonical PBFT-v3 preimage reconstructed from this typed proof;
/// it never receives an opaque preimage whose consensus fields it cannot
/// inspect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PbftControlProof {
    None,
    ViewChange(Option<PbftPreparedCertificate>),
    NewView(Vec<PbftProtocolMessage>),
}

/// Two independently valid signed messages from one validator that target
/// different block hashes for the same height, view, and protocol phase.
/// Keeping both signatures makes the rejection usable as durable evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PbftEquivocationEvidence {
    pub first: PbftProtocolMessage,
    pub conflicting: PbftProtocolMessage,
}

impl fmt::Display for PbftEquivocationEvidence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "PBFT protocol equivocation by validator {} at height {} view {} phase {:?}: {:?} conflicts with {:?}",
            self.first.sender_index,
            self.first.height,
            self.first.view,
            self.first.phase,
            self.first.block_hash,
            self.conflicting.block_hash
        )
    }
}

impl PbftProtocolMessage {
    /// Constructs the historical PBW1/PBFT-v1 message. This constructor is
    /// retained only for deterministic legacy replay and compatibility tests;
    /// production callers must use [`Self::new_signed_for_genesis`].
    #[allow(clippy::too_many_arguments)]
    pub fn new_signed(
        chain_id: u16,
        validator_set_id: u64,
        height: u64,
        view: u64,
        phase: PbftPhase,
        block_hash: NulsHash,
        sender_index: u16,
        signer: &KeyPair,
        registry: &CryptoRegistry,
    ) -> PbftResult<Self> {
        Self::new_signed_inner(
            PBFT_PROTOCOL_VERSION_V1,
            None,
            chain_id,
            validator_set_id,
            height,
            view,
            phase,
            block_hash,
            sender_index,
            None,
            Vec::new(),
            signer,
            registry,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_signed_for_genesis(
        chain_id: u16,
        genesis_commitment: NulsHash,
        validator_set_id: u64,
        height: u64,
        view: u64,
        phase: PbftPhase,
        block_hash: NulsHash,
        sender_index: u16,
        signer: &KeyPair,
        registry: &CryptoRegistry,
    ) -> PbftResult<Self> {
        if genesis_commitment == NulsHash::default() {
            return Err(PbftError::MissingGenesisBinding);
        }
        if matches!(phase, PbftPhase::ViewChange | PbftPhase::NewView) {
            return Err(PbftError::InvalidProtocolMessage(
                "PBFT-v3 ViewChange/NewView must use a proof-bearing constructor".to_owned(),
            ));
        }
        Self::new_signed_inner(
            PBFT_PROTOCOL_VERSION_V3,
            Some(genesis_commitment),
            chain_id,
            validator_set_id,
            height,
            view,
            phase,
            block_hash,
            sender_index,
            None,
            Vec::new(),
            signer,
            registry,
        )
    }

    /// Signs a PBFT-v3 ViewChange.  The optional prepared certificate is a
    /// signed declaration of the sender's lock; absence is itself bound into
    /// the signature and is valid only for a sender with no prepared value.
    #[allow(clippy::too_many_arguments)]
    pub fn new_view_change_signed_for_genesis(
        chain_id: u16,
        genesis_commitment: NulsHash,
        validator_set_id: u64,
        height: u64,
        target_view: u64,
        sender_index: u16,
        prepared_certificate: Option<PbftPreparedCertificate>,
        signer: &KeyPair,
        registry: &CryptoRegistry,
    ) -> PbftResult<Self> {
        if genesis_commitment == NulsHash::default() || target_view == 0 {
            return Err(PbftError::InvalidProtocolMessage(
                "view-change requires a nonzero genesis binding and target view".to_owned(),
            ));
        }
        let block_hash = prepared_certificate
            .as_ref()
            .map_or_else(NulsHash::default, |certificate| certificate.block_hash);
        Self::new_signed_inner(
            PBFT_PROTOCOL_VERSION_V3,
            Some(genesis_commitment),
            chain_id,
            validator_set_id,
            height,
            target_view,
            PbftPhase::ViewChange,
            block_hash,
            sender_index,
            prepared_certificate,
            Vec::new(),
            signer,
            registry,
        )
    }

    /// Signs a PBFT-v3 NewView.  `view_changes` must be the exact signed
    /// quorum that justifies the chosen proposal; recipients independently
    /// verify both the quorum and highest prepared lock before activation.
    #[allow(clippy::too_many_arguments)]
    pub fn new_new_view_signed_for_genesis(
        chain_id: u16,
        genesis_commitment: NulsHash,
        validator_set_id: u64,
        height: u64,
        view: u64,
        block_hash: NulsHash,
        sender_index: u16,
        view_changes: Vec<PbftProtocolMessage>,
        signer: &KeyPair,
        registry: &CryptoRegistry,
    ) -> PbftResult<Self> {
        if genesis_commitment == NulsHash::default() || view == 0 {
            return Err(PbftError::InvalidProtocolMessage(
                "new-view requires a nonzero genesis binding and view".to_owned(),
            ));
        }
        Self::new_signed_inner(
            PBFT_PROTOCOL_VERSION_V3,
            Some(genesis_commitment),
            chain_id,
            validator_set_id,
            height,
            view,
            PbftPhase::NewView,
            block_hash,
            sender_index,
            None,
            view_changes,
            signer,
            registry,
        )
    }

    /// Builds a v3 PBFT non-view-change message from a signature produced by an external
    /// custody service. The canonical preimage is reconstructed locally and
    /// verified before the message is accepted, so a signer cannot alter the
    /// chain, height, phase, or value that the node requested.
    #[allow(clippy::too_many_arguments)]
    pub fn new_external_signed_for_genesis(
        chain_id: u16,
        genesis_commitment: NulsHash,
        validator_set_id: u64,
        height: u64,
        view: u64,
        phase: PbftPhase,
        block_hash: NulsHash,
        sender_index: u16,
        signature: SignatureBundle,
        registry: &CryptoRegistry,
    ) -> PbftResult<Self> {
        Self::new_external_signed_for_genesis_with_control_proof(
            chain_id,
            genesis_commitment,
            validator_set_id,
            height,
            view,
            phase,
            block_hash,
            sender_index,
            PbftControlProof::None,
            signature,
            registry,
        )
    }

    /// Reconstructs and verifies a PBFT-v3 message signed by the owner-only
    /// external signer.  View-control evidence is typed and included in the
    /// canonical preimage; a response cannot be replayed for another proof.
    #[allow(clippy::too_many_arguments)]
    pub fn new_external_signed_for_genesis_with_control_proof(
        chain_id: u16,
        genesis_commitment: NulsHash,
        validator_set_id: u64,
        height: u64,
        view: u64,
        phase: PbftPhase,
        block_hash: NulsHash,
        sender_index: u16,
        control_proof: PbftControlProof,
        signature: SignatureBundle,
        registry: &CryptoRegistry,
    ) -> PbftResult<Self> {
        if signature.public_key.is_empty() || signature.signature.is_empty() {
            return Err(PbftError::InvalidProtocolMessage(
                "external PBFT signer returned an empty signature bundle".to_owned(),
            ));
        }
        let message = Self::unsigned_v3_for_genesis(
            chain_id,
            genesis_commitment,
            validator_set_id,
            height,
            view,
            phase,
            block_hash,
            sender_index,
            control_proof,
            signature,
        )?;
        registry
            .verify(&message.signing_preimage(), &message.signature)
            .map_err(|error| {
                PbftError::InvalidProtocolMessage(format!(
                    "external PBFT signature verification failed: {error}"
                ))
            })?;
        Ok(message)
    }

    /// Builds the exact bytes an external signer is allowed to sign.  The
    /// caller retains the typed fields and independently verifies the returned
    /// signature with `new_external_signed_for_genesis_with_control_proof`.
    #[allow(clippy::too_many_arguments)]
    pub fn external_signing_preimage_for_genesis(
        chain_id: u16,
        genesis_commitment: NulsHash,
        validator_set_id: u64,
        height: u64,
        view: u64,
        phase: PbftPhase,
        block_hash: NulsHash,
        sender_index: u16,
        control_proof: PbftControlProof,
    ) -> PbftResult<Vec<u8>> {
        let message = Self::unsigned_v3_for_genesis(
            chain_id,
            genesis_commitment,
            validator_set_id,
            height,
            view,
            phase,
            block_hash,
            sender_index,
            control_proof,
            SignatureBundle {
                suite: nuls_core::CryptoSuite::PqHigh,
                public_key: Vec::new(),
                signature: Vec::new(),
            },
        )?;
        Ok(message.signing_preimage())
    }

    #[allow(clippy::too_many_arguments)]
    fn new_signed_inner(
        protocol_version: u8,
        genesis_commitment: Option<NulsHash>,
        chain_id: u16,
        validator_set_id: u64,
        height: u64,
        view: u64,
        phase: PbftPhase,
        block_hash: NulsHash,
        sender_index: u16,
        view_change_proof: Option<PbftPreparedCertificate>,
        new_view_proof: Vec<PbftProtocolMessage>,
        signer: &KeyPair,
        registry: &CryptoRegistry,
    ) -> PbftResult<Self> {
        let mut message = Self {
            protocol_version,
            genesis_commitment,
            chain_id,
            validator_set_id,
            height,
            view,
            phase,
            block_hash,
            sender_index,
            view_change_proof: view_change_proof.map(Box::new),
            new_view_proof,
            signature: SignatureBundle {
                suite: signer.suite(),
                public_key: signer.public_key(),
                signature: Vec::new(),
            },
        };
        message.signature = registry
            .sign(signer, &message.signing_preimage())
            .map_err(|err| PbftError::InvalidProtocolMessage(format!("sign message: {err}")))?;
        Ok(message)
    }

    #[allow(clippy::too_many_arguments)]
    fn unsigned_v3_for_genesis(
        chain_id: u16,
        genesis_commitment: NulsHash,
        validator_set_id: u64,
        height: u64,
        view: u64,
        phase: PbftPhase,
        block_hash: NulsHash,
        sender_index: u16,
        control_proof: PbftControlProof,
        signature: SignatureBundle,
    ) -> PbftResult<Self> {
        if genesis_commitment == NulsHash::default() {
            return Err(PbftError::MissingGenesisBinding);
        }
        let (view_change_proof, new_view_proof) = match (phase, control_proof) {
            (PbftPhase::ViewChange, PbftControlProof::ViewChange(proof)) => {
                (proof.map(Box::new), Vec::new())
            }
            (PbftPhase::NewView, PbftControlProof::NewView(proof)) => (None, proof),
            (
                PbftPhase::PrePrepare | PbftPhase::Prepare | PbftPhase::Commit,
                PbftControlProof::None,
            ) => (None, Vec::new()),
            _ => {
                return Err(PbftError::InvalidProtocolMessage(
                    "PBFT control proof does not match message phase".to_owned(),
                ));
            }
        };
        Ok(Self {
            protocol_version: PBFT_PROTOCOL_VERSION_V3,
            genesis_commitment: Some(genesis_commitment),
            chain_id,
            validator_set_id,
            height,
            view,
            phase,
            block_hash,
            sender_index,
            view_change_proof,
            new_view_proof,
            signature,
        })
    }

    pub const fn protocol_version(&self) -> u8 {
        self.protocol_version
    }

    pub const fn genesis_commitment(&self) -> Option<NulsHash> {
        self.genesis_commitment
    }

    pub fn signing_preimage(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self.protocol_version {
            PBFT_PROTOCOL_VERSION_V1 => {
                out.extend_from_slice(PBFT_PROTOCOL_DOMAIN_V1);
                PBFT_PROTOCOL_VERSION_V1.encode(&mut out);
            }
            PBFT_PROTOCOL_VERSION_V2 => {
                out.extend_from_slice(PBFT_PROTOCOL_DOMAIN_V2);
                PBFT_PROTOCOL_VERSION_V2.encode(&mut out);
            }
            PBFT_PROTOCOL_VERSION_V3 => {
                out.extend_from_slice(PBFT_PROTOCOL_DOMAIN_V3);
                PBFT_PROTOCOL_VERSION_V3.encode(&mut out);
            }
            _ => unreachable!("protocol messages are constructed or decoded with known versions"),
        }
        self.chain_id.encode(&mut out);
        if let Some(genesis_commitment) = self.genesis_commitment {
            genesis_commitment.encode(&mut out);
        }
        self.validator_set_id.encode(&mut out);
        self.height.encode(&mut out);
        self.view.encode(&mut out);
        self.phase.as_u8().encode(&mut out);
        self.block_hash.encode(&mut out);
        self.sender_index.encode(&mut out);
        if self.protocol_version == PBFT_PROTOCOL_VERSION_V3 {
            self.encode_control_proof(&mut out);
        }
        out
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.protocol_version.encode(&mut out);
        self.chain_id.encode(&mut out);
        if let Some(genesis_commitment) = self.genesis_commitment {
            genesis_commitment.encode(&mut out);
        }
        self.validator_set_id.encode(&mut out);
        self.height.encode(&mut out);
        self.view.encode(&mut out);
        self.phase.as_u8().encode(&mut out);
        self.block_hash.encode(&mut out);
        self.sender_index.encode(&mut out);
        if self.protocol_version == PBFT_PROTOCOL_VERSION_V3 {
            self.encode_control_proof(&mut out);
        }
        self.signature.encode(&mut out);
        out
    }

    pub fn decode(bytes: &[u8]) -> PbftResult<Self> {
        let mut reader = NulsReader::new(bytes);
        let version = u8::decode(&mut reader)
            .map_err(|err| PbftError::InvalidProtocolMessage(format!("decode version: {err}")))?;
        if version != PBFT_PROTOCOL_VERSION_V1
            && version != PBFT_PROTOCOL_VERSION_V2
            && version != PBFT_PROTOCOL_VERSION_V3
        {
            return Err(PbftError::InvalidProtocolMessage(format!(
                "unsupported protocol message version {version}"
            )));
        }
        let chain_id = u16::decode(&mut reader)
            .map_err(|err| PbftError::InvalidProtocolMessage(format!("decode chain id: {err}")))?;
        let genesis_commitment =
            if version == PBFT_PROTOCOL_VERSION_V2 || version == PBFT_PROTOCOL_VERSION_V3 {
                let commitment = NulsHash::decode(&mut reader).map_err(|err| {
                    PbftError::InvalidProtocolMessage(format!("decode genesis commitment: {err}"))
                })?;
                if commitment == NulsHash::default() {
                    return Err(PbftError::MissingGenesisBinding);
                }
                Some(commitment)
            } else {
                None
            };
        let validator_set_id = u64::decode(&mut reader).map_err(|err| {
            PbftError::InvalidProtocolMessage(format!("decode validator set id: {err}"))
        })?;
        let height = u64::decode(&mut reader)
            .map_err(|err| PbftError::InvalidProtocolMessage(format!("decode height: {err}")))?;
        let view = u64::decode(&mut reader)
            .map_err(|err| PbftError::InvalidProtocolMessage(format!("decode view: {err}")))?;
        let phase =
            PbftPhase::from_u8(u8::decode(&mut reader).map_err(|err| {
                PbftError::InvalidProtocolMessage(format!("decode phase: {err}"))
            })?)?;
        let block_hash = NulsHash::decode(&mut reader).map_err(|err| {
            PbftError::InvalidProtocolMessage(format!("decode block hash: {err}"))
        })?;
        let sender_index = u16::decode(&mut reader).map_err(|err| {
            PbftError::InvalidProtocolMessage(format!("decode sender index: {err}"))
        })?;
        let (view_change_proof, new_view_proof) = if version == PBFT_PROTOCOL_VERSION_V3 {
            Self::decode_control_proof(&mut reader, phase)?
        } else {
            (None, Vec::new())
        };
        let message = Self {
            protocol_version: version,
            genesis_commitment,
            chain_id,
            validator_set_id,
            height,
            view,
            phase,
            block_hash,
            sender_index,
            view_change_proof,
            new_view_proof,
            signature: SignatureBundle::decode(&mut reader).map_err(|err| {
                PbftError::InvalidProtocolMessage(format!("decode signature: {err}"))
            })?,
        };
        if !reader.is_finished() {
            return Err(PbftError::InvalidProtocolMessage(
                "trailing bytes in protocol message".to_owned(),
            ));
        }
        Ok(message)
    }

    pub fn prepared_certificate(&self) -> Option<&PbftPreparedCertificate> {
        self.view_change_proof.as_deref()
    }

    pub fn new_view_change_proof(&self) -> &[PbftProtocolMessage] {
        &self.new_view_proof
    }

    pub fn control_proof(&self) -> PbftControlProof {
        match self.phase {
            PbftPhase::ViewChange => {
                PbftControlProof::ViewChange(self.prepared_certificate().cloned())
            }
            PbftPhase::NewView => PbftControlProof::NewView(self.new_view_proof.clone()),
            _ => PbftControlProof::None,
        }
    }

    /// Encodes only the PBFT-v3 control proof for the owner-only external
    /// signer transport.  The phase remains outside this byte string and is
    /// verified by `control_proof_from_bytes` before a signer reconstructs a
    /// preimage.
    pub fn control_proof_bytes(&self) -> PbftResult<Vec<u8>> {
        if self.protocol_version != PBFT_PROTOCOL_VERSION_V3 {
            return Err(PbftError::InvalidProtocolMessage(
                "only PBFT-v3 messages have portable control proofs".to_owned(),
            ));
        }
        let mut out = Vec::new();
        self.encode_control_proof(&mut out);
        Ok(out)
    }

    pub fn control_proof_from_bytes(
        phase: PbftPhase,
        bytes: &[u8],
    ) -> PbftResult<PbftControlProof> {
        let mut reader = NulsReader::new(bytes);
        let (prepared, new_view) = Self::decode_control_proof(&mut reader, phase)?;
        if !reader.is_finished() {
            return Err(PbftError::InvalidProtocolMessage(
                "trailing bytes in PBFT control proof".to_owned(),
            ));
        }
        match phase {
            PbftPhase::ViewChange => Ok(PbftControlProof::ViewChange(prepared.map(|proof| *proof))),
            PbftPhase::NewView => Ok(PbftControlProof::NewView(new_view)),
            _ if prepared.is_none() && new_view.is_empty() => Ok(PbftControlProof::None),
            _ => Err(PbftError::InvalidProtocolMessage(
                "control proof does not match PBFT message phase".to_owned(),
            )),
        }
    }

    pub fn control_proof_bytes_for_phase(
        phase: PbftPhase,
        control_proof: &PbftControlProof,
    ) -> PbftResult<Vec<u8>> {
        let mut out = Vec::new();
        match (phase, control_proof) {
            (PbftPhase::ViewChange, PbftControlProof::ViewChange(None)) => 0u8.encode(&mut out),
            (PbftPhase::ViewChange, PbftControlProof::ViewChange(Some(certificate))) => {
                1u8.encode(&mut out);
                write_var_bytes(&mut out, &certificate.to_bytes());
            }
            (PbftPhase::NewView, PbftControlProof::NewView(view_changes)) => {
                2u8.encode(&mut out);
                write_var_u64(&mut out, view_changes.len() as u64);
                for view_change in view_changes {
                    write_var_bytes(&mut out, &view_change.to_bytes());
                }
            }
            (
                PbftPhase::PrePrepare | PbftPhase::Prepare | PbftPhase::Commit,
                PbftControlProof::None,
            ) => 0u8.encode(&mut out),
            _ => {
                return Err(PbftError::InvalidProtocolMessage(
                    "PBFT control proof does not match message phase".to_owned(),
                ));
            }
        }
        Ok(out)
    }

    fn has_no_control_proof(&self) -> bool {
        self.view_change_proof.is_none() && self.new_view_proof.is_empty()
    }

    fn encode_control_proof(&self, out: &mut Vec<u8>) {
        match self.phase {
            PbftPhase::ViewChange => {
                if let Some(certificate) = &self.view_change_proof {
                    1u8.encode(out);
                    write_var_bytes(out, &certificate.to_bytes());
                } else {
                    0u8.encode(out);
                }
            }
            PbftPhase::NewView => {
                2u8.encode(out);
                write_var_u64(out, self.new_view_proof.len() as u64);
                for view_change in &self.new_view_proof {
                    write_var_bytes(out, &view_change.to_bytes());
                }
            }
            _ => 0u8.encode(out),
        }
    }

    fn decode_control_proof(
        reader: &mut NulsReader<'_>,
        phase: PbftPhase,
    ) -> PbftResult<(
        Option<Box<PbftPreparedCertificate>>,
        Vec<PbftProtocolMessage>,
    )> {
        let tag = u8::decode(reader).map_err(|error| {
            PbftError::InvalidProtocolMessage(format!("decode PBFT control-proof tag: {error}"))
        })?;
        match phase {
            PbftPhase::ViewChange => match tag {
                0 => Ok((None, Vec::new())),
                1 => {
                    let bytes = reader
                        .read_var_bytes(MAX_PBFT_WIRE_PAYLOAD)
                        .map_err(|error| {
                            PbftError::InvalidProtocolMessage(format!(
                                "decode ViewChange prepared certificate: {error}"
                            ))
                        })?;
                    Ok((
                        Some(Box::new(PbftPreparedCertificate::decode(&bytes)?)),
                        Vec::new(),
                    ))
                }
                _ => Err(PbftError::InvalidProtocolMessage(
                    "invalid ViewChange control-proof tag".to_owned(),
                )),
            },
            PbftPhase::NewView => {
                if tag != 2 {
                    return Err(PbftError::InvalidProtocolMessage(
                        "NewView must carry a ViewChange quorum proof".to_owned(),
                    ));
                }
                let count = reader.read_var_u64().map_err(|error| {
                    PbftError::InvalidProtocolMessage(format!(
                        "decode NewView ViewChange count: {error}"
                    ))
                })? as usize;
                if count > MAX_PBFT_PROTOCOL_MESSAGES {
                    return Err(PbftError::InvalidProtocolMessage(format!(
                        "NewView has {count} ViewChange messages, max {MAX_PBFT_PROTOCOL_MESSAGES}"
                    )));
                }
                let mut view_changes = Vec::with_capacity(count);
                for _ in 0..count {
                    let bytes = reader
                        .read_var_bytes(MAX_PBFT_WIRE_PAYLOAD)
                        .map_err(|error| {
                            PbftError::InvalidProtocolMessage(format!(
                                "decode NewView ViewChange message: {error}"
                            ))
                        })?;
                    view_changes.push(Self::decode(&bytes)?);
                }
                Ok((None, view_changes))
            }
            _ if tag == 0 => Ok((None, Vec::new())),
            _ => Err(PbftError::InvalidProtocolMessage(
                "non-view PBFT message carries a control proof".to_owned(),
            )),
        }
    }
}

impl PbftPreparedCertificate {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.prepared_view.encode(&mut out);
        self.block_hash.encode(&mut out);
        write_var_bytes(&mut out, &self.pre_prepare.to_bytes());
        write_var_u64(&mut out, self.prepares.len() as u64);
        for prepare in &self.prepares {
            write_var_bytes(&mut out, &prepare.to_bytes());
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> PbftResult<Self> {
        let mut reader = NulsReader::new(bytes);
        let prepared_view = u64::decode(&mut reader).map_err(|error| {
            PbftError::InvalidProtocolMessage(format!("decode prepared view: {error}"))
        })?;
        let block_hash = NulsHash::decode(&mut reader).map_err(|error| {
            PbftError::InvalidProtocolMessage(format!("decode prepared block hash: {error}"))
        })?;
        let pre_prepare = reader
            .read_var_bytes(MAX_PBFT_WIRE_PAYLOAD)
            .map_err(|error| {
                PbftError::InvalidProtocolMessage(format!("decode prepared PrePrepare: {error}"))
            })?;
        let prepare_count = reader.read_var_u64().map_err(|error| {
            PbftError::InvalidProtocolMessage(format!("decode prepared vote count: {error}"))
        })? as usize;
        if prepare_count > MAX_PBFT_PROTOCOL_MESSAGES {
            return Err(PbftError::InvalidProtocolMessage(format!(
                "prepared certificate has {prepare_count} Prepare messages, max {MAX_PBFT_PROTOCOL_MESSAGES}"
            )));
        }
        let mut prepares = Vec::with_capacity(prepare_count);
        for _ in 0..prepare_count {
            let prepare = reader
                .read_var_bytes(MAX_PBFT_WIRE_PAYLOAD)
                .map_err(|error| {
                    PbftError::InvalidProtocolMessage(format!("decode prepared vote: {error}"))
                })?;
            prepares.push(PbftProtocolMessage::decode(&prepare)?);
        }
        if !reader.is_finished() {
            return Err(PbftError::InvalidProtocolMessage(
                "trailing bytes in prepared certificate".to_owned(),
            ));
        }
        Ok(Self {
            prepared_view,
            block_hash,
            pre_prepare: Box::new(PbftProtocolMessage::decode(&pre_prepare)?),
            prepares,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PbftFinalityCertificate {
    protocol_version: u8,
    genesis_commitment: Option<NulsHash>,
    pub chain_id: u16,
    pub validator_set_id: u64,
    pub height: u64,
    pub view: u64,
    pub block_hash: NulsHash,
    pub commits: Vec<PbftProtocolMessage>,
}

impl PbftFinalityCertificate {
    pub fn new(
        chain_id: u16,
        validator_set_id: u64,
        height: u64,
        view: u64,
        block_hash: NulsHash,
        mut commits: Vec<PbftProtocolMessage>,
    ) -> Self {
        commits.sort_by_key(|message| message.sender_index);
        let protocol_version = commits.first().map_or(
            PBFT_PROTOCOL_VERSION_V1,
            PbftProtocolMessage::protocol_version,
        );
        let genesis_commitment = commits
            .first()
            .and_then(PbftProtocolMessage::genesis_commitment);
        Self {
            protocol_version,
            genesis_commitment,
            chain_id,
            validator_set_id,
            height,
            view,
            block_hash,
            commits,
        }
    }

    pub const fn protocol_version(&self) -> u8 {
        self.protocol_version
    }

    pub const fn genesis_commitment(&self) -> Option<NulsHash> {
        self.genesis_commitment
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.protocol_version.encode(&mut out);
        self.chain_id.encode(&mut out);
        if let Some(genesis_commitment) = self.genesis_commitment {
            genesis_commitment.encode(&mut out);
        }
        self.validator_set_id.encode(&mut out);
        self.height.encode(&mut out);
        self.view.encode(&mut out);
        self.block_hash.encode(&mut out);
        write_var_u64(&mut out, self.commits.len() as u64);
        for commit in &self.commits {
            write_var_bytes(&mut out, &commit.to_bytes());
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> PbftResult<Self> {
        let mut reader = NulsReader::new(bytes);
        let version = u8::decode(&mut reader)
            .map_err(|err| PbftError::InvalidProtocolMessage(format!("decode version: {err}")))?;
        if version != PBFT_PROTOCOL_VERSION_V1
            && version != PBFT_PROTOCOL_VERSION_V2
            && version != PBFT_PROTOCOL_VERSION_V3
        {
            return Err(PbftError::InvalidProtocolMessage(format!(
                "unsupported finality certificate version {version}"
            )));
        }
        let chain_id = u16::decode(&mut reader).map_err(|err| {
            PbftError::InvalidProtocolMessage(format!("decode certificate chain id: {err}"))
        })?;
        let genesis_commitment =
            if version == PBFT_PROTOCOL_VERSION_V2 || version == PBFT_PROTOCOL_VERSION_V3 {
                let commitment = NulsHash::decode(&mut reader).map_err(|err| {
                    PbftError::InvalidProtocolMessage(format!(
                        "decode certificate genesis commitment: {err}"
                    ))
                })?;
                if commitment == NulsHash::default() {
                    return Err(PbftError::MissingGenesisBinding);
                }
                Some(commitment)
            } else {
                None
            };
        let validator_set_id = u64::decode(&mut reader).map_err(|err| {
            PbftError::InvalidProtocolMessage(format!("decode certificate validator set: {err}"))
        })?;
        let height = u64::decode(&mut reader).map_err(|err| {
            PbftError::InvalidProtocolMessage(format!("decode certificate height: {err}"))
        })?;
        let view = u64::decode(&mut reader).map_err(|err| {
            PbftError::InvalidProtocolMessage(format!("decode certificate view: {err}"))
        })?;
        let block_hash = NulsHash::decode(&mut reader).map_err(|err| {
            PbftError::InvalidProtocolMessage(format!("decode certificate block hash: {err}"))
        })?;
        let commit_count = reader.read_var_u64().map_err(|err| {
            PbftError::InvalidProtocolMessage(format!("decode certificate commit count: {err}"))
        })? as usize;
        if commit_count > MAX_PBFT_PROTOCOL_MESSAGES {
            return Err(PbftError::InvalidProtocolMessage(format!(
                "certificate has {commit_count} commits, max {MAX_PBFT_PROTOCOL_MESSAGES}"
            )));
        }
        let mut commits = Vec::with_capacity(commit_count);
        for _ in 0..commit_count {
            let encoded = reader.read_var_bytes(usize::MAX).map_err(|err| {
                PbftError::InvalidProtocolMessage(format!("decode certificate commit: {err}"))
            })?;
            commits.push(PbftProtocolMessage::decode(&encoded)?);
        }
        if !reader.is_finished() {
            return Err(PbftError::InvalidProtocolMessage(
                "trailing bytes in finality certificate".to_owned(),
            ));
        }
        commits.sort_by_key(|message| message.sender_index);
        Ok(Self {
            protocol_version: version,
            genesis_commitment,
            chain_id,
            validator_set_id,
            height,
            view,
            block_hash,
            commits,
        })
    }

    pub fn verify(
        &self,
        validator_set: &PbftValidatorSet,
        registry: &CryptoRegistry,
    ) -> PbftResult<()> {
        self.verify_inner(None, validator_set, registry)
    }

    pub fn verify_for_genesis(
        &self,
        expected_genesis_commitment: NulsHash,
        validator_set: &PbftValidatorSet,
        registry: &CryptoRegistry,
    ) -> PbftResult<()> {
        if self.protocol_version != PBFT_PROTOCOL_VERSION_V3 || self.genesis_commitment.is_none() {
            return Err(PbftError::MissingGenesisBinding);
        }
        if self.genesis_commitment != Some(expected_genesis_commitment) {
            return Err(PbftError::GenesisMismatch);
        }
        self.verify_inner(Some(expected_genesis_commitment), validator_set, registry)
    }

    fn verify_inner(
        &self,
        expected_genesis_commitment: Option<NulsHash>,
        validator_set: &PbftValidatorSet,
        registry: &CryptoRegistry,
    ) -> PbftResult<()> {
        if self.validator_set_id != validator_set.id() {
            return Err(PbftError::CertificateBlockMismatch);
        }
        let mut senders = HashSet::new();
        for commit in &self.commits {
            if commit.protocol_version() != self.protocol_version
                || commit.genesis_commitment() != self.genesis_commitment
                || commit.chain_id != self.chain_id
                || commit.validator_set_id != self.validator_set_id
                || commit.height != self.height
                || commit.view != self.view
                || commit.block_hash != self.block_hash
                || commit.phase != PbftPhase::Commit
            {
                return Err(PbftError::CertificateBlockMismatch);
            }
            if let Some(genesis_commitment) = expected_genesis_commitment {
                validator_set.verify_protocol_message_for_genesis(
                    genesis_commitment,
                    commit,
                    registry,
                )?;
            } else {
                validator_set.verify_protocol_message(commit, registry)?;
            }
            if !senders.insert(commit.sender_index) {
                return Err(PbftError::DuplicateCommitVote(commit.sender_index));
            }
        }
        let votes = senders.len().min(u16::MAX as usize) as u16;
        let quorum = validator_set.quorum_size();
        if votes < quorum {
            return Err(PbftError::QuorumNotMet { votes, quorum });
        }
        Ok(())
    }
}

/// Versioned PBFT network payload. The P2P layer transports this byte sequence
/// opaquely; consensus code owns its semantic decoding and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PbftWireMessage {
    Protocol(PbftProtocolMessage),
    FinalityCertificate(PbftFinalityCertificate),
}

impl PbftWireMessage {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let protocol_version = match self {
            Self::Protocol(message) => message.protocol_version(),
            Self::FinalityCertificate(certificate) => certificate.protocol_version(),
        };
        match protocol_version {
            PBFT_PROTOCOL_VERSION_V1 => out.extend_from_slice(&PBFT_WIRE_MAGIC_V1),
            PBFT_PROTOCOL_VERSION_V2 => out.extend_from_slice(&PBFT_WIRE_MAGIC_V2),
            PBFT_PROTOCOL_VERSION_V3 => out.extend_from_slice(&PBFT_WIRE_MAGIC_V3),
            _ => unreachable!("PBFT payloads only retain decoded protocol versions"),
        }
        protocol_version.encode(&mut out);
        match self {
            Self::Protocol(message) => {
                PBFT_WIRE_PROTOCOL_MESSAGE.encode(&mut out);
                write_var_bytes(&mut out, &message.to_bytes());
            }
            Self::FinalityCertificate(certificate) => {
                PBFT_WIRE_FINALITY_CERTIFICATE.encode(&mut out);
                write_var_bytes(&mut out, &certificate.to_bytes());
            }
        }
        out
    }

    /// Accept the historical pre-envelope protocol-message encoding for
    /// deterministic replay. New genesis-bound messages emit PBW2 and never
    /// silently reuse the PBW1 algorithm/domain identity.
    pub fn decode(bytes: &[u8]) -> PbftResult<Self> {
        if !bytes.starts_with(&PBFT_WIRE_MAGIC_V1)
            && !bytes.starts_with(&PBFT_WIRE_MAGIC_V2)
            && !bytes.starts_with(&PBFT_WIRE_MAGIC_V3)
        {
            return PbftProtocolMessage::decode(bytes).map(Self::Protocol);
        }

        let mut reader = NulsReader::new(bytes);
        let magic: [u8; 4] = reader.read_array().map_err(|err| {
            PbftError::InvalidProtocolMessage(format!("decode wire magic: {err}"))
        })?;
        let expected_version = match magic {
            PBFT_WIRE_MAGIC_V1 => PBFT_PROTOCOL_VERSION_V1,
            PBFT_WIRE_MAGIC_V2 => PBFT_PROTOCOL_VERSION_V2,
            PBFT_WIRE_MAGIC_V3 => PBFT_PROTOCOL_VERSION_V3,
            _ => {
                return Err(PbftError::InvalidProtocolMessage(
                    "PBFT wire magic mismatch".to_owned(),
                ));
            }
        };
        let version = u8::decode(&mut reader).map_err(|err| {
            PbftError::InvalidProtocolMessage(format!("decode wire version: {err}"))
        })?;
        if version != expected_version {
            return Err(PbftError::InvalidProtocolMessage(format!(
                "PBFT wire magic/version mismatch: magic requires {expected_version}, got {version}"
            )));
        }
        let kind = u8::decode(&mut reader)
            .map_err(|err| PbftError::InvalidProtocolMessage(format!("decode wire kind: {err}")))?;
        let payload = reader
            .read_var_bytes(MAX_PBFT_WIRE_PAYLOAD)
            .map_err(|err| {
                PbftError::InvalidProtocolMessage(format!("decode wire payload: {err}"))
            })?;
        if !reader.is_finished() {
            return Err(PbftError::InvalidProtocolMessage(
                "trailing bytes in PBFT wire message".to_owned(),
            ));
        }
        let decoded = match kind {
            PBFT_WIRE_PROTOCOL_MESSAGE => PbftProtocolMessage::decode(&payload).map(Self::Protocol),
            PBFT_WIRE_FINALITY_CERTIFICATE => {
                PbftFinalityCertificate::decode(&payload).map(Self::FinalityCertificate)
            }
            other => Err(PbftError::InvalidProtocolMessage(format!(
                "unknown PBFT wire message kind {other}"
            ))),
        }?;
        let payload_version = match &decoded {
            Self::Protocol(message) => message.protocol_version(),
            Self::FinalityCertificate(certificate) => certificate.protocol_version(),
        };
        if payload_version != expected_version {
            return Err(PbftError::InvalidProtocolMessage(format!(
                "PBFT wire envelope version {expected_version} does not match payload version {payload_version}"
            )));
        }
        Ok(decoded)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PbftRoundKey {
    height: u64,
    view: u64,
    block_hash: NulsHash,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct PbftSenderPhaseKey {
    height: u64,
    view: u64,
    phase: PbftPhase,
    sender_index: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PbftProtocolEvent {
    Ignored,
    PrepareRequired {
        height: u64,
        view: u64,
        block_hash: NulsHash,
    },
    CommitRequired {
        height: u64,
        view: u64,
        block_hash: NulsHash,
    },
    FinalityCertificate(PbftFinalityCertificate),
    NewViewRequired {
        height: u64,
        view: u64,
        leader_index: u16,
    },
    NewViewActivated {
        height: u64,
        view: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PbftProtocolRoundStats {
    pub has_pre_prepare: bool,
    pub prepare_count: u16,
    pub commit_count: u16,
}

#[derive(Debug, Clone)]
pub struct PbftProtocolLog {
    validator_set: PbftValidatorSet,
    expected_genesis_commitment: Option<NulsHash>,
    sender_phase_messages: HashMap<PbftSenderPhaseKey, PbftProtocolMessage>,
    pre_prepares: HashMap<PbftRoundKey, PbftProtocolMessage>,
    prepares: HashMap<PbftRoundKey, HashMap<u16, PbftProtocolMessage>>,
    commits: HashMap<PbftRoundKey, HashMap<u16, PbftProtocolMessage>>,
    view_changes: HashMap<(u64, u64), HashMap<u16, PbftProtocolMessage>>,
    /// The proposal value certified by each activated NewView.  A later
    /// PrePrepare for that view must match exactly.
    new_view_safe_values: HashMap<(u64, u64), NulsHash>,
    commit_requested: HashSet<PbftRoundKey>,
    finality_emitted: HashSet<PbftRoundKey>,
    new_view_emitted: HashSet<(u64, u64)>,
    new_view_activated: HashSet<(u64, u64)>,
}

impl PbftProtocolLog {
    fn advance_view(&mut self, height: u64, view: u64) {
        self.sender_phase_messages
            .retain(|key, _| key.height != height || key.view >= view);
        self.pre_prepares
            .retain(|key, _| key.height != height || key.view >= view);
        self.prepares
            .retain(|key, _| key.height != height || key.view >= view);
        self.commits
            .retain(|key, _| key.height != height || key.view >= view);
        // The activated NewView's signed ViewChanges carry the highest lock
        // in full, so retaining all old delivery-order votes is unnecessary.
        self.view_changes
            .retain(|(h, v), _| *h != height || *v >= view);
        self.new_view_safe_values
            .retain(|(h, v), _| *h != height || *v >= view);
        self.commit_requested
            .retain(|key| key.height != height || key.view >= view);
        self.finality_emitted
            .retain(|key| key.height != height || key.view >= view);
        self.new_view_emitted
            .retain(|(h, v)| *h != height || *v >= view);
        self.new_view_activated
            .retain(|(h, v)| *h != height || *v >= view);
    }

    fn finalize_through(&mut self, height: u64) {
        self.sender_phase_messages
            .retain(|key, _| key.height > height);
        self.pre_prepares.retain(|key, _| key.height > height);
        self.prepares.retain(|key, _| key.height > height);
        self.commits.retain(|key, _| key.height > height);
        self.view_changes.retain(|(h, _), _| *h > height);
        self.new_view_safe_values.retain(|(h, _), _| *h > height);
        self.commit_requested.retain(|key| key.height > height);
        self.finality_emitted.retain(|key| key.height > height);
        self.new_view_emitted.retain(|(h, _)| *h > height);
        self.new_view_activated.retain(|(h, _)| *h > height);
    }

    pub fn new(validator_set: PbftValidatorSet) -> Self {
        Self {
            validator_set,
            expected_genesis_commitment: None,
            sender_phase_messages: HashMap::new(),
            pre_prepares: HashMap::new(),
            prepares: HashMap::new(),
            commits: HashMap::new(),
            view_changes: HashMap::new(),
            new_view_safe_values: HashMap::new(),
            commit_requested: HashSet::new(),
            finality_emitted: HashSet::new(),
            new_view_emitted: HashSet::new(),
            new_view_activated: HashSet::new(),
        }
    }

    pub fn new_for_genesis(
        validator_set: PbftValidatorSet,
        genesis_commitment: NulsHash,
    ) -> PbftResult<Self> {
        if genesis_commitment == NulsHash::default() {
            return Err(PbftError::MissingGenesisBinding);
        }
        let mut log = Self::new(validator_set);
        log.expected_genesis_commitment = Some(genesis_commitment);
        Ok(log)
    }

    pub fn observe(
        &mut self,
        message: PbftProtocolMessage,
        registry: &CryptoRegistry,
    ) -> PbftResult<PbftProtocolEvent> {
        self.verify_authenticated_protocol_message(&message, registry)?;
        self.verify_control_proof(&message, registry)?;
        match message.phase {
            PbftPhase::PrePrepare
                if message.sender_index != self.leader_index(message.height, message.view) =>
            {
                return Err(PbftError::InvalidProtocolLeader);
            }
            PbftPhase::ViewChange if message.view == 0 => {
                return Err(PbftError::InvalidProtocolMessage(
                    "view-change must target a non-zero view".to_owned(),
                ));
            }
            PbftPhase::NewView
                if message.view == 0
                    || message.sender_index != self.leader_index(message.height, message.view) =>
            {
                return Err(PbftError::InvalidProtocolLeader);
            }
            PbftPhase::PrePrepare if message.view > 0 => {
                let safe_value = self
                    .new_view_safe_values
                    .get(&(message.height, message.view))
                    .ok_or_else(|| {
                        PbftError::UnsafeNewViewValue(
                            "PrePrepare arrived before an authenticated NewView".to_owned(),
                        )
                    })?;
                if message.block_hash == NulsHash::default()
                    || (*safe_value != NulsHash::default() && *safe_value != message.block_hash)
                {
                    return Err(PbftError::UnsafeNewViewValue(
                        "PrePrepare does not match the NewView safe value".to_owned(),
                    ));
                }
            }
            _ => {}
        }
        if !self.record_sender_phase_message(&message)? {
            return Ok(PbftProtocolEvent::Ignored);
        }
        let key = PbftRoundKey {
            height: message.height,
            view: message.view,
            block_hash: message.block_hash,
        };
        let quorum = self.validator_set.quorum_size() as usize;
        match message.phase {
            PbftPhase::PrePrepare => {
                let height = message.height;
                let view = message.view;
                let block_hash = message.block_hash;
                if self.pre_prepares.insert(key, message).is_none() {
                    self.event_after_pre_prepare(height, view, block_hash, registry)
                } else {
                    Ok(PbftProtocolEvent::Ignored)
                }
            }
            PbftPhase::Prepare => {
                let votes = self.prepares.entry(key.clone()).or_default();
                if votes.insert(message.sender_index, message).is_some() {
                    return Ok(PbftProtocolEvent::Ignored);
                }
                if !self.pre_prepares.contains_key(&key) || votes.len() < quorum {
                    // Network delivery can reorder PrePrepare and Prepare. The
                    // signature has already been bound to this round key, so
                    // retain the vote and advance deterministically once the
                    // matching leader proposal arrives.
                    return Ok(PbftProtocolEvent::Ignored);
                }
                self.event_after_prepare(key, registry)
            }
            PbftPhase::Commit => {
                let votes = self.commits.entry(key.clone()).or_default();
                if votes.insert(message.sender_index, message).is_some() {
                    return Ok(PbftProtocolEvent::Ignored);
                }
                if !self.pre_prepares.contains_key(&key)
                    || self.prepares.get(&key).map_or(0, HashMap::len) < quorum
                    || votes.len() < quorum
                {
                    return Ok(PbftProtocolEvent::Ignored);
                }
                self.finality_event(key, registry)
            }
            PbftPhase::ViewChange => {
                let view_key = (message.height, message.view);
                let votes = self.view_changes.entry(view_key).or_default();
                if votes.insert(message.sender_index, message).is_some() || votes.len() < quorum {
                    return Ok(PbftProtocolEvent::Ignored);
                }
                if self.new_view_activated.contains(&view_key) {
                    return Ok(PbftProtocolEvent::Ignored);
                }
                if !self.new_view_emitted.insert(view_key) {
                    return Ok(PbftProtocolEvent::Ignored);
                }
                Ok(PbftProtocolEvent::NewViewRequired {
                    height: view_key.0,
                    view: view_key.1,
                    leader_index: self.leader_index(view_key.0, view_key.1),
                })
            }
            PbftPhase::NewView => {
                let view_key = (message.height, message.view);
                if self.new_view_activated.contains(&view_key) {
                    return Ok(PbftProtocolEvent::Ignored);
                }
                // The proof was validated independently above.  Insert its
                // signed ViewChanges for observability/equivocation tracking,
                // but do not use local arrival order as a safety predicate.
                for view_change in message.new_view_change_proof() {
                    self.record_sender_phase_message(view_change)?;
                    self.view_changes
                        .entry(view_key)
                        .or_default()
                        .insert(view_change.sender_index, view_change.clone());
                }
                debug_assert!(
                    self.view_changes.get(&view_key).map_or(0, HashMap::len) >= quorum,
                    "validated NewView proof must include a quorum"
                );
                self.new_view_safe_values
                    .insert(view_key, message.block_hash);
                self.new_view_activated.insert(view_key);
                Ok(PbftProtocolEvent::NewViewActivated {
                    height: view_key.0,
                    view: view_key.1,
                })
            }
        }
    }

    fn record_sender_phase_message(&mut self, message: &PbftProtocolMessage) -> PbftResult<bool> {
        let key = PbftSenderPhaseKey {
            height: message.height,
            view: message.view,
            phase: message.phase,
            sender_index: message.sender_index,
        };
        if let Some(first) = self.sender_phase_messages.get(&key) {
            if first.signing_preimage() == message.signing_preimage() {
                return Ok(false);
            }
            return Err(PbftError::ProtocolEquivocation(Box::new(
                PbftEquivocationEvidence {
                    first: first.clone(),
                    conflicting: message.clone(),
                },
            )));
        }
        self.sender_phase_messages.insert(key, message.clone());
        Ok(true)
    }

    fn verify_authenticated_protocol_message(
        &self,
        message: &PbftProtocolMessage,
        registry: &CryptoRegistry,
    ) -> PbftResult<()> {
        if let Some(genesis_commitment) = self.expected_genesis_commitment {
            self.validator_set.verify_protocol_message_for_genesis(
                genesis_commitment,
                message,
                registry,
            )
        } else {
            self.validator_set
                .verify_protocol_message(message, registry)
        }
    }

    fn verify_control_proof(
        &self,
        message: &PbftProtocolMessage,
        registry: &CryptoRegistry,
    ) -> PbftResult<()> {
        match message.phase {
            PbftPhase::ViewChange => self.verify_view_change(message, registry),
            PbftPhase::NewView => self.verify_new_view(message, registry),
            _ if message.protocol_version() == PBFT_PROTOCOL_VERSION_V3
                && !message.has_no_control_proof() =>
            {
                Err(PbftError::InvalidProtocolMessage(
                    "non-view PBFT message carries control-proof data".to_owned(),
                ))
            }
            _ => Ok(()),
        }
    }

    fn verify_view_change(
        &self,
        message: &PbftProtocolMessage,
        registry: &CryptoRegistry,
    ) -> PbftResult<()> {
        if message.protocol_version() != PBFT_PROTOCOL_VERSION_V3 || message.view == 0 {
            return Err(PbftError::InvalidViewChangeProof(
                "ViewChange must use PBFT-v3 and target a nonzero view".to_owned(),
            ));
        }
        if !message.new_view_proof.is_empty() {
            return Err(PbftError::InvalidViewChangeProof(
                "ViewChange cannot carry a NewView proof".to_owned(),
            ));
        }
        let known_lock = self.known_prepared_lock_for_sender(
            message.height,
            message.view,
            message.sender_index,
        )?;
        match message.prepared_certificate() {
            Some(certificate) => {
                if message.block_hash != certificate.block_hash {
                    return Err(PbftError::InvalidViewChangeProof(
                        "ViewChange block hash does not bind its prepared certificate".to_owned(),
                    ));
                }
                self.verify_prepared_certificate(message, certificate, registry)?;
                if let Some((known_view, known_hash)) = known_lock {
                    if certificate.prepared_view < known_view
                        || (certificate.prepared_view == known_view
                            && certificate.block_hash != known_hash)
                    {
                        return Err(PbftError::UnsafeNewViewValue(
                            "ViewChange omits or conflicts with a locally observed prepared lock"
                                .to_owned(),
                        ));
                    }
                }
                Ok(())
            }
            None if message.block_hash == NulsHash::default() && known_lock.is_none() => Ok(()),
            None if message.block_hash == NulsHash::default() => {
                Err(PbftError::UnsafeNewViewValue(
                    "ViewChange omits a locally observed prepared lock".to_owned(),
                ))
            }
            None => Err(PbftError::InvalidViewChangeProof(
                "an unlocked ViewChange must bind the default no-lock value".to_owned(),
            )),
        }
    }

    fn known_prepared_lock_for_sender(
        &self,
        height: u64,
        target_view: u64,
        sender_index: u16,
    ) -> PbftResult<Option<(u64, NulsHash)>> {
        let quorum = self.validator_set.quorum_size() as usize;
        let mut selected = None;
        for (key, votes) in &self.prepares {
            if key.height != height
                || key.view >= target_view
                || votes.len() < quorum
                || !votes.contains_key(&sender_index)
                || !self.pre_prepares.contains_key(key)
            {
                continue;
            }
            match selected {
                None => selected = Some((key.view, key.block_hash)),
                Some((known_view, _)) if key.view > known_view => {
                    selected = Some((key.view, key.block_hash));
                }
                Some((known_view, known_hash))
                    if key.view == known_view && key.block_hash != known_hash =>
                {
                    return Err(PbftError::UnsafeNewViewValue(
                        "locally observed sender has conflicting prepared locks".to_owned(),
                    ));
                }
                _ => {}
            }
        }
        Ok(selected)
    }

    fn verify_prepared_certificate(
        &self,
        view_change: &PbftProtocolMessage,
        certificate: &PbftPreparedCertificate,
        registry: &CryptoRegistry,
    ) -> PbftResult<()> {
        if certificate.prepared_view >= view_change.view
            || certificate.block_hash == NulsHash::default()
        {
            return Err(PbftError::InvalidViewChangeProof(
                "prepared certificate must target a nondefault value in an earlier view".to_owned(),
            ));
        }
        self.verify_embedded_round_message(
            view_change,
            &certificate.pre_prepare,
            PbftPhase::PrePrepare,
            certificate.prepared_view,
            certificate.block_hash,
            registry,
        )?;
        if certificate.pre_prepare.sender_index
            != self.leader_index(view_change.height, certificate.prepared_view)
        {
            return Err(PbftError::InvalidProtocolLeader);
        }

        let quorum = self.validator_set.quorum_size() as usize;
        if certificate.prepares.len() < quorum {
            return Err(PbftError::QuorumNotMet {
                votes: certificate.prepares.len().min(u16::MAX as usize) as u16,
                quorum: self.validator_set.quorum_size(),
            });
        }
        let mut senders = HashSet::new();
        for prepare in &certificate.prepares {
            self.verify_embedded_round_message(
                view_change,
                prepare,
                PbftPhase::Prepare,
                certificate.prepared_view,
                certificate.block_hash,
                registry,
            )?;
            if !senders.insert(prepare.sender_index) {
                return Err(PbftError::InvalidViewChangeProof(
                    "prepared certificate contains duplicate Prepare sender".to_owned(),
                ));
            }
        }
        Ok(())
    }

    fn verify_embedded_round_message(
        &self,
        outer: &PbftProtocolMessage,
        embedded: &PbftProtocolMessage,
        expected_phase: PbftPhase,
        expected_view: u64,
        expected_hash: NulsHash,
        registry: &CryptoRegistry,
    ) -> PbftResult<()> {
        self.verify_authenticated_protocol_message(embedded, registry)?;
        if embedded.protocol_version() != PBFT_PROTOCOL_VERSION_V3
            || embedded.phase != expected_phase
            || embedded.chain_id != outer.chain_id
            || embedded.genesis_commitment() != outer.genesis_commitment()
            || embedded.validator_set_id != outer.validator_set_id
            || embedded.height != outer.height
            || embedded.view != expected_view
            || embedded.block_hash != expected_hash
            || !embedded.has_no_control_proof()
        {
            return Err(PbftError::InvalidViewChangeProof(
                "embedded prepared-round message does not match the ViewChange context".to_owned(),
            ));
        }
        Ok(())
    }

    fn verify_new_view(
        &self,
        message: &PbftProtocolMessage,
        registry: &CryptoRegistry,
    ) -> PbftResult<()> {
        if message.protocol_version() != PBFT_PROTOCOL_VERSION_V3
            || message.view == 0
            || message.view_change_proof.is_some()
        {
            return Err(PbftError::InvalidViewChangeProof(
                "NewView must use PBFT-v3 and have no direct lock".to_owned(),
            ));
        }
        let quorum = self.validator_set.quorum_size() as usize;
        if message.new_view_proof.len() < quorum {
            return Err(PbftError::QuorumNotMet {
                votes: message.new_view_proof.len().min(u16::MAX as usize) as u16,
                quorum: self.validator_set.quorum_size(),
            });
        }
        let mut senders = HashSet::new();
        let mut selected_lock: Option<(u64, NulsHash)> = None;
        for view_change in message.new_view_change_proof() {
            self.verify_authenticated_protocol_message(view_change, registry)?;
            if view_change.phase != PbftPhase::ViewChange
                || view_change.protocol_version() != PBFT_PROTOCOL_VERSION_V3
                || view_change.chain_id != message.chain_id
                || view_change.genesis_commitment() != message.genesis_commitment()
                || view_change.validator_set_id != message.validator_set_id
                || view_change.height != message.height
                || view_change.view != message.view
            {
                return Err(PbftError::InvalidViewChangeProof(
                    "NewView contains a ViewChange from a different PBFT context".to_owned(),
                ));
            }
            self.verify_view_change(view_change, registry)?;
            if !senders.insert(view_change.sender_index) {
                return Err(PbftError::InvalidViewChangeProof(
                    "NewView contains duplicate ViewChange sender".to_owned(),
                ));
            }
            if let Some(certificate) = view_change.prepared_certificate() {
                match selected_lock {
                    None => {
                        selected_lock = Some((certificate.prepared_view, certificate.block_hash))
                    }
                    Some((view, _)) if certificate.prepared_view > view => {
                        selected_lock = Some((certificate.prepared_view, certificate.block_hash));
                    }
                    Some((view, hash))
                        if certificate.prepared_view == view && certificate.block_hash != hash =>
                    {
                        return Err(PbftError::UnsafeNewViewValue(
                            "same prepared view contains conflicting locked values".to_owned(),
                        ));
                    }
                    _ => {}
                }
            }
        }
        if let Some((_, locked_hash)) = selected_lock {
            if message.block_hash != locked_hash {
                return Err(PbftError::UnsafeNewViewValue(
                    "NewView proposal does not select the highest prepared lock".to_owned(),
                ));
            }
        } else if message.block_hash != NulsHash::default() {
            return Err(PbftError::UnsafeNewViewValue(
                "an unlocked NewView must use the default no-lock value".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn round_stats(
        &self,
        height: u64,
        view: u64,
        block_hash: NulsHash,
    ) -> PbftProtocolRoundStats {
        let key = PbftRoundKey {
            height,
            view,
            block_hash,
        };
        PbftProtocolRoundStats {
            has_pre_prepare: self.pre_prepares.contains_key(&key),
            prepare_count: self
                .prepares
                .get(&key)
                .map_or(0, HashMap::len)
                .min(u16::MAX as usize) as u16,
            commit_count: self
                .commits
                .get(&key)
                .map_or(0, HashMap::len)
                .min(u16::MAX as usize) as u16,
        }
    }

    pub fn view_change_vote_count(&self, height: u64, view: u64) -> u16 {
        self.view_changes
            .get(&(height, view))
            .map_or(0, HashMap::len)
            .min(u16::MAX as usize) as u16
    }

    /// Returns the authenticated ViewChange messages a leader must embed in a
    /// PBFT-v3 NewView.  The vector is canonicalized by sender index so all
    /// signers bind the same evidence bytes.
    pub fn view_change_messages(&self, height: u64, view: u64) -> Vec<PbftProtocolMessage> {
        let mut messages = self
            .view_changes
            .get(&(height, view))
            .map(|votes| votes.values().cloned().collect::<Vec<_>>())
            .unwrap_or_default();
        messages.sort_by_key(|message| message.sender_index);
        messages
    }

    pub fn new_view_safe_value(&self, height: u64, view: u64) -> Option<NulsHash> {
        self.new_view_safe_values.get(&(height, view)).copied()
    }

    /// Returns the highest prepared lock known locally for a ViewChange target.
    /// The returned evidence includes the signed PrePrepare and Prepare quorum,
    /// so another validator can verify it without trusting this node's memory.
    pub fn prepared_certificate_for_view_change(
        &self,
        height: u64,
        target_view: u64,
    ) -> PbftResult<Option<PbftPreparedCertificate>> {
        let quorum = self.validator_set.quorum_size() as usize;
        let mut selected: Option<PbftPreparedCertificate> = None;
        // Recovery may begin with a durable self-contained NewView rather
        // than the original delivery order of every Prepare frame.
        for ((stored_height, _), messages) in &self.view_changes {
            if *stored_height != height {
                continue;
            }
            for message in messages.values() {
                if let Some(proof) = message.prepared_certificate() {
                    if proof.prepared_view < target_view
                        && selected
                            .as_ref()
                            .is_none_or(|existing| proof.prepared_view > existing.prepared_view)
                    {
                        selected = Some(proof.clone());
                    }
                }
            }
        }
        for (key, pre_prepare) in &self.pre_prepares {
            if key.height != height || key.view >= target_view {
                continue;
            }
            let Some(votes) = self.prepares.get(key) else {
                continue;
            };
            if votes.len() < quorum {
                continue;
            }
            let mut prepares = votes.values().cloned().collect::<Vec<_>>();
            prepares.sort_by_key(|message| message.sender_index);
            let candidate = PbftPreparedCertificate {
                prepared_view: key.view,
                block_hash: key.block_hash,
                pre_prepare: Box::new(pre_prepare.clone()),
                prepares,
            };
            match &selected {
                None => selected = Some(candidate),
                Some(existing) if candidate.prepared_view > existing.prepared_view => {
                    selected = Some(candidate)
                }
                Some(existing)
                    if candidate.prepared_view == existing.prepared_view
                        && candidate.block_hash != existing.block_hash =>
                {
                    return Err(PbftError::UnsafeNewViewValue(
                        "local log contains conflicting prepared values in one view".to_owned(),
                    ));
                }
                _ => {}
            }
        }
        Ok(selected)
    }

    fn event_after_pre_prepare(
        &mut self,
        height: u64,
        view: u64,
        block_hash: NulsHash,
        registry: &CryptoRegistry,
    ) -> PbftResult<PbftProtocolEvent> {
        let key = PbftRoundKey {
            height,
            view,
            block_hash,
        };
        let quorum = self.validator_set.quorum_size() as usize;
        if self.prepares.get(&key).map_or(0, HashMap::len) < quorum {
            return Ok(PbftProtocolEvent::PrepareRequired {
                height,
                view,
                block_hash,
            });
        }
        self.event_after_prepare(key, registry)
    }

    fn event_after_prepare(
        &mut self,
        key: PbftRoundKey,
        registry: &CryptoRegistry,
    ) -> PbftResult<PbftProtocolEvent> {
        let quorum = self.validator_set.quorum_size() as usize;
        if self.prepares.get(&key).map_or(0, HashMap::len) < quorum {
            return Ok(PbftProtocolEvent::Ignored);
        }
        if self.commits.get(&key).map_or(0, HashMap::len) >= quorum {
            return self.finality_event(key, registry);
        }
        if !self.commit_requested.insert(key.clone()) {
            return Ok(PbftProtocolEvent::Ignored);
        }
        Ok(PbftProtocolEvent::CommitRequired {
            height: key.height,
            view: key.view,
            block_hash: key.block_hash,
        })
    }

    fn finality_event(
        &mut self,
        key: PbftRoundKey,
        registry: &CryptoRegistry,
    ) -> PbftResult<PbftProtocolEvent> {
        if !self.finality_emitted.insert(key.clone()) {
            return Ok(PbftProtocolEvent::Ignored);
        }
        let votes = self
            .commits
            .get(&key)
            .expect("finality requires commit votes");
        let certificate = PbftFinalityCertificate::new(
            votes.values().next().expect("quorum is non-empty").chain_id,
            self.validator_set.id(),
            key.height,
            key.view,
            key.block_hash,
            votes.values().cloned().collect(),
        );
        self.verify_finality_certificate(&certificate, registry)?;
        Ok(PbftProtocolEvent::FinalityCertificate(certificate))
    }

    fn verify_finality_certificate(
        &self,
        certificate: &PbftFinalityCertificate,
        registry: &CryptoRegistry,
    ) -> PbftResult<()> {
        if let Some(genesis_commitment) = self.expected_genesis_commitment {
            certificate.verify_for_genesis(genesis_commitment, &self.validator_set, registry)
        } else {
            certificate.verify(&self.validator_set, registry)
        }
    }

    fn leader_index(&self, height: u64, view: u64) -> u16 {
        let validators = u64::from(self.validator_set.validator_count().max(1));
        (height.saturating_add(view) % validators) as u16
    }
}

#[derive(Debug, Clone)]
pub struct PbftEngine {
    config: ConsensusConfig,
    pbft_config: PbftConsensusConfig,
    validator_set: PbftValidatorSet,
    commit_certificates: HashMap<NulsHash, PbftCommitCertificate>,
    finality_certificates: HashMap<NulsHash, PbftFinalityCertificate>,
    protocol_log: PbftProtocolLog,
    active_view: u64,
    state: ConsensusState,
    last_confirmed_height: u64,
    last_confirmed_hash: NulsHash,
    last_confirmed_time_ms: u64,
}

impl PbftEngine {
    pub fn new(mut config: ConsensusConfig) -> nuls_consensus::Result<Self> {
        if config.consensus_type != ConsensusType::Pbft {
            return Err(PbftError::InvalidConsensusType(config.consensus_type).into());
        }
        config.validate()?;
        let pbft_config = config.pbft_config();
        let validator_set = validator_set_from_config(&config, &pbft_config)?;
        config.initial_member_count = validator_set.validator_count();
        Ok(Self {
            config,
            pbft_config,
            protocol_log: PbftProtocolLog::new(validator_set.clone()),
            validator_set,
            commit_certificates: HashMap::new(),
            finality_certificates: HashMap::new(),
            active_view: 0,
            state: ConsensusState::Initializing,
            last_confirmed_height: 0,
            last_confirmed_hash: NulsHash::default(),
            last_confirmed_time_ms: pacemaker_millis(),
        })
    }

    pub fn register_with_registry(registry: &mut ConsensusEngineRegistry) {
        registry.replace(ConsensusType::Pbft, |config| {
            Ok(Box::new(PbftEngine::new(config.clone())?) as ConsensusEngineBox)
        });
    }

    pub fn validator_set(&self) -> &PbftValidatorSet {
        &self.validator_set
    }

    pub fn requires_signed_finality(&self) -> bool {
        !self.validator_set.validators().is_empty()
            && self
                .validator_set
                .validators()
                .iter()
                .all(|validator| decode_validator_public_key(&validator.public_key).is_ok())
    }

    pub fn commit_certificate(&self, block_hash: &NulsHash) -> Option<&PbftCommitCertificate> {
        self.commit_certificates.get(block_hash)
    }

    pub fn commit_certificate_bytes(&self, block_hash: &NulsHash) -> Option<Vec<u8>> {
        self.commit_certificate(block_hash)
            .map(PbftCommitCertificate::to_bytes)
    }

    pub fn finality_certificate(&self, block_hash: &NulsHash) -> Option<&PbftFinalityCertificate> {
        self.finality_certificates.get(block_hash)
    }

    pub fn current_view(&self) -> u64 {
        self.active_view
    }

    /// Returns the next view that should be proposed by the local pacemaker
    /// after the configured timeout has elapsed since the last confirmed
    /// block.  The calculation is monotonic with respect to `active_view` so
    /// repeated worker polls cannot move a node backwards or skip the
    /// persisted active view.
    pub fn view_change_target_view(&self, now_ms: u64) -> Option<u64> {
        let elapsed = now_ms.saturating_sub(self.last_confirmed_time_ms);
        let advance = elapsed / self.view_change_timeout_ms();
        (advance > 0)
            .then(|| self.active_view.checked_add(advance))
            .flatten()
    }

    pub fn pacemaker_target_view(&self) -> Option<u64> {
        self.view_change_target_view(pacemaker_millis())
    }

    pub fn protocol_round_stats(
        &self,
        height: u64,
        view: u64,
        block_hash: NulsHash,
    ) -> PbftProtocolRoundStats {
        self.protocol_log.round_stats(height, view, block_hash)
    }

    pub fn view_change_vote_count(&self, height: u64, view: u64) -> u16 {
        self.protocol_log.view_change_vote_count(height, view)
    }

    /// Snapshots the locally verified prepared lock for a ViewChange.  The
    /// caller must include this exact certificate when it signs the message.
    pub fn prepared_certificate_for_view_change(
        &self,
        height: u64,
        target_view: u64,
    ) -> PbftResult<Option<PbftPreparedCertificate>> {
        self.protocol_log
            .prepared_certificate_for_view_change(height, target_view)
    }

    /// Returns a canonical quorum of authenticated ViewChange messages for a
    /// leader to embed in a PBFT-v3 NewView, plus the highest locked value if
    /// one exists.  No lock is represented by the default hash.
    pub fn new_view_proof(
        &self,
        height: u64,
        view: u64,
    ) -> PbftResult<(Vec<PbftProtocolMessage>, NulsHash)> {
        let view_changes = self.protocol_log.view_change_messages(height, view);
        let quorum = self.validator_set.quorum_size() as usize;
        if view_changes.len() < quorum {
            return Err(PbftError::QuorumNotMet {
                votes: view_changes.len().min(u16::MAX as usize) as u16,
                quorum: self.validator_set.quorum_size(),
            });
        }
        let mut selected: Option<(u64, NulsHash)> = None;
        for view_change in &view_changes {
            if let Some(certificate) = view_change.prepared_certificate() {
                match selected {
                    None => selected = Some((certificate.prepared_view, certificate.block_hash)),
                    Some((locked_view, _)) if certificate.prepared_view > locked_view => {
                        selected = Some((certificate.prepared_view, certificate.block_hash));
                    }
                    Some((locked_view, locked_hash))
                        if certificate.prepared_view == locked_view
                            && certificate.block_hash != locked_hash =>
                    {
                        return Err(PbftError::UnsafeNewViewValue(
                            "ViewChange quorum has conflicting highest prepared locks".to_owned(),
                        ));
                    }
                    _ => {}
                }
            }
        }
        Ok((
            view_changes,
            selected.map_or_else(NulsHash::default, |(_, hash)| hash),
        ))
    }

    pub fn validator_set_id(&self) -> u64 {
        self.validator_set.id()
    }

    pub fn leader_index(&self, height: u64, view: u64) -> u16 {
        let validators = u64::from(self.validator_set.validator_count().max(1));
        (height.saturating_add(view) % validators) as u16
    }

    pub fn restore_active_view(&mut self, view: u64) {
        self.active_view = view;
        self.last_confirmed_time_ms = pacemaker_millis();
    }

    /// Locks this engine to PBFT-v3 messages and certificates for one genesis.
    /// This must be called before observing protocol traffic or importing a
    /// certificate; changing the binding after state exists is rejected.
    pub fn require_genesis_bound_protocol(
        &mut self,
        genesis_commitment: NulsHash,
    ) -> PbftResult<()> {
        if genesis_commitment == NulsHash::default() {
            return Err(PbftError::MissingGenesisBinding);
        }
        if !self.protocol_log.sender_phase_messages.is_empty()
            || !self.finality_certificates.is_empty()
        {
            return Err(PbftError::InvalidProtocolMessage(
                "cannot change PBFT genesis binding after protocol state exists".to_owned(),
            ));
        }
        self.protocol_log.expected_genesis_commitment = Some(genesis_commitment);
        Ok(())
    }

    pub fn observe_protocol_message(
        &mut self,
        message: PbftProtocolMessage,
        registry: &CryptoRegistry,
    ) -> PbftResult<PbftProtocolEvent> {
        let pending_sender = (message.height, message.sender_index, message.view);
        let future_change =
            message.phase == PbftPhase::ViewChange && message.view > self.active_view;
        if future_change
            && self
                .protocol_log
                .view_changes
                .iter()
                .any(|((height, view), votes)| {
                    *height == message.height
                        && *view > message.view
                        && votes.contains_key(&message.sender_index)
                })
        {
            self.protocol_log
                .verify_authenticated_protocol_message(&message, registry)?;
            self.protocol_log.verify_control_proof(&message, registry)?;
            return Ok(PbftProtocolEvent::Ignored);
        }
        let event = self.protocol_log.observe(message, registry)?;
        if future_change {
            let (height, sender, latest) = pending_sender;
            self.protocol_log.sender_phase_messages.retain(|key, _| {
                key.height != height
                    || key.sender_index != sender
                    || key.phase != PbftPhase::ViewChange
                    || key.view <= self.active_view
                    || key.view == latest
            });
            for ((h, view), votes) in &mut self.protocol_log.view_changes {
                if *h == height && *view > self.active_view && *view != latest {
                    votes.remove(&sender);
                }
            }
            self.protocol_log
                .view_changes
                .retain(|_, votes| !votes.is_empty());
            self.protocol_log
                .new_view_emitted
                .retain(|key| self.protocol_log.view_changes.contains_key(key));
        }
        if let PbftProtocolEvent::FinalityCertificate(certificate) = &event {
            self.protocol_log
                .verify_finality_certificate(certificate, registry)?;
            self.finality_certificates
                .insert(certificate.block_hash, certificate.clone());
        }
        if let PbftProtocolEvent::NewViewActivated { height, view } = &event {
            if *view > self.active_view {
                self.active_view = *view;
                self.last_confirmed_time_ms = pacemaker_millis();
                self.protocol_log.advance_view(*height, *view);
            }
        }
        Ok(event)
    }

    pub fn import_finality_certificate(
        &mut self,
        certificate: PbftFinalityCertificate,
        registry: &CryptoRegistry,
    ) -> PbftResult<()> {
        self.protocol_log
            .verify_finality_certificate(&certificate, registry)?;
        self.finality_certificates
            .insert(certificate.block_hash, certificate);
        Ok(())
    }

    pub fn restore_confirmed_tip(
        &mut self,
        height: u64,
        hash: NulsHash,
    ) -> nuls_consensus::Result<()> {
        if height == 0 && hash != NulsHash::default() {
            return Err(ConsensusError::BlockHeaderVerification(
                "genesis confirmed tip must use the default hash".to_owned(),
            ));
        }
        let changed = self.last_confirmed_height != height || self.last_confirmed_hash != hash;
        self.last_confirmed_height = height;
        self.last_confirmed_hash = hash;
        if changed {
            self.last_confirmed_time_ms = pacemaker_millis();
            self.active_view = 0;
            self.protocol_log.finalize_through(height);
        }
        Ok(())
    }

    pub fn safety_mode(&self) -> ConsensusSafetyMode {
        if self.validator_set.validator_count() < 4 {
            ConsensusSafetyMode::Degraded
        } else {
            ConsensusSafetyMode::Normal
        }
    }

    fn state_for_safety_mode(&self) -> ConsensusState {
        match self.safety_mode() {
            ConsensusSafetyMode::Normal => ConsensusState::Running,
            ConsensusSafetyMode::Degraded => ConsensusState::Degraded,
            ConsensusSafetyMode::SafeHalt => ConsensusState::SafeHalted,
        }
    }

    fn round_index_for_height(&self, height: u64) -> u64 {
        height / u64::from(self.validator_set.validator_count().max(1))
    }

    fn round_for(&self, height: u64, timestamp: u64) -> RoundInfo {
        self.round_for_view(height, timestamp, self.active_view)
    }

    /// Builds the header round from an explicit consensus view.  The active
    /// view changes only after a verified NewView; wall-clock timeout state is
    /// intentionally not part of a block-header validity rule.
    fn round_for_view(&self, height: u64, timestamp: u64, view: u64) -> RoundInfo {
        let packing_interval = self.config.packing_interval_secs as u64;
        let round_start = timestamp.saturating_sub(timestamp % packing_interval);
        let members = self.validator_set.validator_count();
        let packing_index = if members == 0 {
            0
        } else {
            (height.saturating_add(view) % u64::from(members)) as u16
        };
        RoundInfo {
            index: self.round_index_for_height(height).saturating_add(view),
            start_time: round_start,
            end_time: round_start + packing_interval,
            member_count: members,
            packing_index,
            consensus_type: ConsensusType::Pbft,
        }
    }

    fn view_change_timeout_ms(&self) -> u64 {
        self.pbft_config.view_change_timeout_ms.max(1)
    }

    fn header_commit_certificate(&self, block: &Block) -> PbftCommitCertificate {
        let vote_count = block.header.extension.pbft_commit_vote_count;
        let indexes = self
            .validator_set
            .validators()
            .iter()
            .take(usize::from(vote_count))
            .map(|validator| validator.index);
        PbftCommitCertificate::new(
            block.header.extension.pbft_validator_set_id,
            block.header.height,
            block.hash(),
            indexes,
        )
    }

    fn verify_pbft_header_fields(&self, header: &BlockHeader) -> nuls_consensus::Result<()> {
        let actual = &header.extension;
        let vote_count = actual.pbft_commit_vote_count;
        let quorum = self.validator_set.quorum_size();
        let validator_count = self.validator_set.validator_count();
        let packing_interval = self.config.packing_interval_secs as u64;
        let round_end = actual.round_start_time.saturating_add(packing_interval);
        // These are context-free header invariants.  The view-specific round
        // and slot are verified below against the signed finality certificate
        // (which signs the complete block hash), never against receiver-local
        // pacemaker state or wall-clock time.
        if actual.consensus_member_count != validator_count
            || actual.round_start_time > header.time
            || header.time >= round_end
            || actual.slot_index_in_round >= validator_count
            || actual.aipow_compute_score != 0
            || actual.aipow_service_multiplier_ppm != 0
            || actual.pbft_commit_quorum != quorum
            || actual.pbft_validator_set_id != self.validator_set.id()
            || vote_count < quorum
            || vote_count > validator_count
        {
            return Err(ConsensusError::BlockHeaderVerification(format!(
                "invalid PBFT header: members={} round_start<=time<{} slot<{} votes={}..={} quorum={} set={}, got round={} members={} start={} time={} slot={} aipow_score={} aipow_multiplier={} votes={} quorum={} set={}",
                validator_count,
                round_end,
                validator_count,
                quorum,
                validator_count,
                quorum,
                self.validator_set.id(),
                actual.round_index,
                actual.consensus_member_count,
                actual.round_start_time,
                header.time,
                actual.slot_index_in_round,
                actual.aipow_compute_score,
                actual.aipow_service_multiplier_ppm,
                actual.pbft_commit_vote_count,
                actual.pbft_commit_quorum,
                actual.pbft_validator_set_id
            )));
        }
        Ok(())
    }

    fn verify_header_certificate_binding(
        &self,
        block: &Block,
        certificate: &PbftFinalityCertificate,
    ) -> nuls_consensus::Result<()> {
        let proposal_view = self.verify_proposal_header(&block.header, certificate.view)?;
        let round = self.round_for_view(block.header.height, block.header.time, proposal_view);
        let actual = &block.header.extension;
        if certificate.height != block.header.height
            || certificate.block_hash != block.hash()
            || actual.round_index != u32::try_from(round.index).unwrap_or(u32::MAX)
            || actual.round_start_time != round.start_time
            || actual.slot_index_in_round != round.packing_index
            || certificate.commits.len() != usize::from(actual.pbft_commit_vote_count)
        {
            return Err(ConsensusError::BlockHeaderVerification(
                "PBFT header round fields are not bound to the signed finality certificate"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    /// A locked block retains its original round/slot even when a later view
    /// certifies it. Both fields remain authenticated by the immutable hash.
    pub fn verify_proposal_header(
        &self,
        header: &BlockHeader,
        voting_view: u64,
    ) -> nuls_consensus::Result<u64> {
        self.verify_pbft_header_fields(header)?;
        let origin_view = u64::from(header.extension.round_index)
            .checked_sub(self.round_index_for_height(header.height))
            .ok_or_else(|| {
                ConsensusError::BlockHeaderVerification(
                    "PBFT proposal round precedes its height".to_owned(),
                )
            })?;
        let round = self.round_for_view(header.height, header.time, origin_view);
        if origin_view > voting_view
            || header.extension.round_start_time != round.start_time
            || header.extension.slot_index_in_round != round.packing_index
        {
            return Err(ConsensusError::BlockHeaderVerification(
                "PBFT immutable proposal origin does not match round/slot/commit view".to_owned(),
            ));
        }
        Ok(origin_view)
    }

    pub fn new_view_safe_value(&self, height: u64, view: u64) -> Option<NulsHash> {
        self.protocol_log.new_view_safe_value(height, view)
    }

    fn signed_finality_for_block(
        &self,
        block: &Block,
    ) -> nuls_consensus::Result<Option<&PbftFinalityCertificate>> {
        if !self.requires_signed_finality() {
            return Ok(None);
        }
        let certificate = self
            .finality_certificates
            .get(&block.hash())
            .ok_or_else(|| {
                ConsensusError::BlockHeaderVerification(
                    "PBFT block is missing a signed finality certificate".to_owned(),
                )
            })?;
        self.protocol_log
            .verify_finality_certificate(certificate, &CryptoRegistry::new())
            .map_err(ConsensusError::from)?;
        self.verify_header_certificate_binding(block, certificate)?;
        Ok(Some(certificate))
    }
}

fn pacemaker_millis() -> u64 {
    static EPOCH: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    EPOCH
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

impl Module for PbftEngine {
    fn id(&self) -> ModuleId {
        ModuleId::Consensus
    }

    fn name(&self) -> &str {
        "consensus-pbft"
    }

    fn dependencies(&self) -> Vec<ModuleId> {
        vec![
            ModuleId::Storage,
            ModuleId::Ledger,
            ModuleId::Transaction,
            ModuleId::Block,
            ModuleId::Network,
        ]
    }

    fn init(&mut self, _ctx: &ModuleContext) -> nuls_module::Result<()> {
        self.config
            .validate()
            .map_err(|err| ModuleError::Lifecycle {
                module: ModuleId::Consensus,
                phase: "init",
                message: err.to_string(),
            })?;
        self.state = ConsensusState::Syncing;
        Ok(())
    }

    fn start(&mut self, _ctx: &ModuleContext) -> nuls_module::Result<()> {
        self.state = self.state_for_safety_mode();
        Ok(())
    }

    fn stop(&mut self) -> nuls_module::Result<()> {
        self.state = ConsensusState::Stopped;
        Ok(())
    }
}

impl ConsensusEngine for PbftEngine {
    fn consensus_type(&self) -> ConsensusType {
        ConsensusType::Pbft
    }

    fn coinbase_required(&self) -> bool {
        !matches!(self.pbft_config.economic_mode, PbftEconomicMode::NoCoin)
    }

    fn token_economics_enabled(&self) -> bool {
        !matches!(self.pbft_config.economic_mode, PbftEconomicMode::NoCoin)
    }

    fn should_pack(
        &self,
        _chain_id: u16,
        height: u64,
        timestamp: u64,
    ) -> nuls_consensus::Result<Option<PackingInfo>> {
        if matches!(
            self.state,
            ConsensusState::Stopped | ConsensusState::SafeHalted
        ) {
            return Ok(None);
        }
        let Some(packing_address) = self.config.local_packing_address else {
            return Ok(None);
        };
        let round = self.round_for(height, timestamp);
        Ok(Some(PackingInfo {
            packing_address,
            pack_start_time: round.start_time,
            pack_end_time: round.end_time,
            round,
        }))
    }

    fn build_block_extension(
        &self,
        _chain_id: u16,
        height: u64,
        timestamp: u64,
    ) -> nuls_consensus::Result<ConsensusBlockData> {
        let round = self.round_for(height, timestamp);
        let quorum = self.validator_set.quorum_size();
        Ok(ConsensusBlockData {
            round_index: round.index as u32,
            consensus_member_count: self.validator_set.validator_count(),
            round_start_time: round.start_time,
            slot_index_in_round: round.packing_index,
            aipow_compute_score: 0,
            aipow_service_multiplier_ppm: 0,
            pbft_commit_vote_count: quorum,
            pbft_commit_quorum: quorum,
            pbft_validator_set_id: self.validator_set.id(),
            poc_round_commitment: None,
        })
    }

    fn build_coinbase(
        &self,
        _chain_id: u16,
        _height: u64,
        _round: &RoundInfo,
        _tx_fees: nuls_core::Amount,
    ) -> nuls_consensus::Result<Option<Transaction>> {
        Ok(None)
    }

    fn get_system_tx_types(&self, _height: u64) -> Vec<u16> {
        PBFT_CONSENSUS_TX_TYPES.to_vec()
    }

    fn verify_block_header(
        &self,
        _chain_id: u16,
        header: &BlockHeader,
    ) -> nuls_consensus::Result<()> {
        self.verify_pbft_header_fields(header)
    }

    fn fork_choice_weight(
        &self,
        _chain_id: u16,
        block: &Block,
    ) -> nuls_consensus::Result<ConsensusForkChoiceWeight> {
        self.verify_pbft_header_fields(&block.header)?;
        self.signed_finality_for_block(block)?;
        Ok(ConsensusForkChoiceWeight::pbft_commit_certificate(
            self.validator_set.validator_count(),
            block.header.extension.pbft_commit_vote_count,
            self.validator_set.quorum_size(),
        ))
    }

    fn receive_block(&mut self, chain_id: u16, block: &Block) -> nuls_consensus::Result<()> {
        if block.header.height > 0
            && block.transactions.iter().any(|transaction| {
                transaction.tx_type == nuls_transaction::TxType::CoinBase
                    || transaction.is_aipow_consensus()
                    || transaction.is_poc_consensus()
            })
        {
            return Err(ConsensusError::BlockHeaderVerification(
                "PBFT blocks cannot issue CoinBase or execute foreign AIPOW/PoC consensus transactions"
                    .to_owned(),
            ));
        }
        self.verify_block_header(chain_id, &block.header)?;
        self.signed_finality_for_block(block)?;
        let certificate = self.header_commit_certificate(block);
        self.validator_set
            .verify_commit_certificate(&certificate)
            .map_err(ConsensusError::from)?;
        self.commit_certificates.insert(block.hash(), certificate);
        self.last_confirmed_height = block.header.height;
        self.last_confirmed_hash = block.hash();
        self.last_confirmed_time_ms = pacemaker_millis();
        self.active_view = 0;
        self.protocol_log.finalize_through(block.header.height);
        self.finality_certificates
            .retain(|_, proof| proof.height >= block.header.height);
        self.commit_certificates
            .retain(|_, proof| proof.block_height >= block.header.height);
        Ok(())
    }

    fn rollback_block(&mut self, _chain_id: u16, block: &Block) -> nuls_consensus::Result<()> {
        self.commit_certificates.remove(&block.hash());
        if self.last_confirmed_height == block.header.height {
            self.last_confirmed_height = block.header.height.saturating_sub(1);
            self.last_confirmed_hash = block.header.parent_hash;
        }
        self.last_confirmed_time_ms = pacemaker_millis();
        Ok(())
    }

    fn get_current_round(&self) -> nuls_consensus::Result<RoundInfo> {
        Ok(self.round_for(self.last_confirmed_height, now_millis() / 1000))
    }

    fn get_packer_info(&self) -> nuls_consensus::Result<Option<PackerInfo>> {
        let Some(packing_address) = self.config.local_packing_address else {
            return Ok(None);
        };
        let round = self.get_current_round()?;
        Ok(Some(PackerInfo {
            packing_address,
            pack_start_time: round.start_time,
            pack_end_time: round.end_time,
        }))
    }

    fn get_consensus_status(&self) -> nuls_consensus::Result<ConsensusStatus> {
        Ok(ConsensusStatus {
            consensus_type: ConsensusType::Pbft,
            state: self.state,
            current_round: self.get_current_round()?,
            active_member_count: self.validator_set.validator_count(),
            safety_mode: self.safety_mode(),
            last_confirmed_height: self.last_confirmed_height,
            last_confirmed_hash: self.last_confirmed_hash,
        })
    }

    fn report_yellow_card(
        &mut self,
        _chain_id: u16,
        _address: &Address,
        _height: u64,
        _reason: PenaltyReason,
    ) -> nuls_consensus::Result<Option<Transaction>> {
        Ok(None)
    }

    fn report_red_card(
        &mut self,
        _chain_id: u16,
        _address: &Address,
        _height: u64,
        _reason: PenaltyReason,
    ) -> nuls_consensus::Result<Option<Transaction>> {
        Ok(None)
    }

    fn consensus_specific_tx_types(&self) -> Vec<u16> {
        PBFT_CONSENSUS_TX_TYPES.to_vec()
    }
}

fn validator_set_from_config(
    config: &ConsensusConfig,
    pbft_config: &PbftConsensusConfig,
) -> PbftResult<PbftValidatorSet> {
    if !pbft_config.genesis_nodes.is_empty() {
        let validators = pbft_config
            .genesis_nodes
            .iter()
            .enumerate()
            .map(|(index, node)| PbftValidator {
                index: index as u16,
                public_key: node.public_key.clone(),
                name: node.name.clone(),
                organization: node.organization.clone(),
                voting_power: 1,
            })
            .collect();
        let validator_set = PbftValidatorSet::new(0, validators)?;
        for validator in validator_set.validators() {
            decode_validator_public_key(&validator.public_key)?;
        }
        return Ok(validator_set);
    }
    Ok(PbftValidatorSet::bootstrap(
        config.initial_member_count.max(1),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nuls_consensus::{PbftGenesisNode, PBFT_CONSENSUS_TX_TYPES};
    use nuls_core::{AddressType, ChainId, CryptoSuite};

    fn address(seed: u8) -> Address {
        Address::from_public_key(
            ChainId::new(1).unwrap(),
            AddressType::External,
            CryptoSuite::PqStandard,
            [seed; 32],
        )
    }

    fn pbft_config(member_count: u16) -> ConsensusConfig {
        let mut config = ConsensusConfig::for_type(ConsensusType::Pbft);
        config.initial_member_count = member_count;
        config.local_packing_address = Some(address(7));
        config
    }

    fn hex_encode(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn protocol_validator_set(keys: &[KeyPair]) -> PbftValidatorSet {
        PbftValidatorSet::new(
            77,
            keys.iter()
                .enumerate()
                .map(|(index, key)| PbftValidator {
                    index: index as u16,
                    public_key: hex_encode(&key.public_key()),
                    name: format!("validator-{index}"),
                    organization: "test".to_owned(),
                    voting_power: 1,
                })
                .collect(),
        )
        .unwrap()
    }

    fn signed_protocol_message(
        keys: &[KeyPair],
        registry: &CryptoRegistry,
        phase: PbftPhase,
        sender_index: u16,
        height: u64,
        view: u64,
        block_hash: NulsHash,
    ) -> PbftProtocolMessage {
        PbftProtocolMessage::new_signed(
            9,
            77,
            height,
            view,
            phase,
            block_hash,
            sender_index,
            &keys[sender_index as usize],
            registry,
        )
        .unwrap()
    }

    fn signed_genesis_protocol_message(
        keys: &[KeyPair],
        registry: &CryptoRegistry,
        genesis: NulsHash,
        phase: PbftPhase,
        sender_index: u16,
        height: u64,
        view: u64,
        block_hash: NulsHash,
    ) -> PbftProtocolMessage {
        PbftProtocolMessage::new_signed_for_genesis(
            9,
            genesis,
            77,
            height,
            view,
            phase,
            block_hash,
            sender_index,
            &keys[sender_index as usize],
            registry,
        )
        .unwrap()
    }

    fn prepared_certificate(
        keys: &[KeyPair],
        registry: &CryptoRegistry,
        genesis: NulsHash,
        height: u64,
        prepared_view: u64,
        block_hash: NulsHash,
    ) -> PbftPreparedCertificate {
        let leader = ((height + prepared_view) % keys.len() as u64) as u16;
        PbftPreparedCertificate {
            prepared_view,
            block_hash,
            pre_prepare: Box::new(signed_genesis_protocol_message(
                keys,
                registry,
                genesis,
                PbftPhase::PrePrepare,
                leader,
                height,
                prepared_view,
                block_hash,
            )),
            prepares: (0..3)
                .map(|sender_index| {
                    signed_genesis_protocol_message(
                        keys,
                        registry,
                        genesis,
                        PbftPhase::Prepare,
                        sender_index,
                        height,
                        prepared_view,
                        block_hash,
                    )
                })
                .collect(),
        }
    }

    fn view_change_message(
        keys: &[KeyPair],
        registry: &CryptoRegistry,
        genesis: NulsHash,
        sender_index: u16,
        height: u64,
        target_view: u64,
        prepared: Option<PbftPreparedCertificate>,
    ) -> PbftProtocolMessage {
        PbftProtocolMessage::new_view_change_signed_for_genesis(
            9,
            genesis,
            77,
            height,
            target_view,
            sender_index,
            prepared,
            &keys[sender_index as usize],
            registry,
        )
        .unwrap()
    }

    fn new_view_message(
        keys: &[KeyPair],
        registry: &CryptoRegistry,
        genesis: NulsHash,
        sender_index: u16,
        height: u64,
        view: u64,
        block_hash: NulsHash,
        view_changes: Vec<PbftProtocolMessage>,
    ) -> PbftProtocolMessage {
        PbftProtocolMessage::new_new_view_signed_for_genesis(
            9,
            genesis,
            77,
            height,
            view,
            block_hash,
            sender_index,
            view_changes,
            &keys[sender_index as usize],
            registry,
        )
        .unwrap()
    }

    #[test]
    fn validator_set_checks_commit_certificate_quorum_and_uniqueness() {
        let set = PbftValidatorSet::bootstrap(4);
        let block_hash = NulsHash::digest(b"block");
        let certificate =
            PbftCommitCertificate::new(set.id(), 8, block_hash, set.quorum_validator_indexes());
        set.verify_commit_certificate(&certificate).unwrap();
        assert_eq!(certificate.vote_count(), 3);

        let duplicate = PbftCommitCertificate::new(set.id(), 8, block_hash, [0, 1, 1]);
        assert_eq!(
            set.verify_commit_certificate(&duplicate).unwrap_err(),
            PbftError::DuplicateCommitVote(1)
        );

        let low_vote = PbftCommitCertificate::new(set.id(), 8, block_hash, [0, 1]);
        assert_eq!(
            set.verify_commit_certificate(&low_vote).unwrap_err(),
            PbftError::QuorumNotMet {
                votes: 2,
                quorum: 3
            }
        );

        let five_validator_set = PbftValidatorSet::bootstrap(5);
        assert_eq!(five_validator_set.quorum_size(), 4);
        let unsafe_three_vote_certificate =
            PbftCommitCertificate::new(five_validator_set.id(), 8, block_hash, [0, 1, 2]);
        assert_eq!(
            five_validator_set
                .verify_commit_certificate(&unsafe_three_vote_certificate)
                .unwrap_err(),
            PbftError::QuorumNotMet {
                votes: 3,
                quorum: 4
            }
        );
    }

    #[test]
    fn signed_validator_set_requires_four_distinct_canonical_public_keys() {
        let keys = (0..4)
            .map(|seed| KeyPair::from_ed25519_seed([seed + 81; 32]))
            .collect::<Vec<_>>();
        let validators = keys
            .iter()
            .take(3)
            .enumerate()
            .map(|(index, key)| PbftValidator {
                index: index as u16,
                public_key: hex_encode(&key.public_key()),
                name: format!("validator-{index}"),
                organization: "test".to_owned(),
                voting_power: 1,
            })
            .collect();
        assert_eq!(
            PbftValidatorSet::new(77, validators).unwrap_err(),
            PbftError::TooFewValidators(3)
        );

        let mut normalized_validators = keys
            .iter()
            .enumerate()
            .map(|(index, key)| PbftValidator {
                index: index as u16,
                public_key: hex_encode(&key.public_key()),
                name: format!("validator-{index}"),
                organization: "test".to_owned(),
                voting_power: 1,
            })
            .collect::<Vec<_>>();
        normalized_validators[0].public_key =
            normalized_validators[0].public_key.to_ascii_uppercase();
        let normalized = PbftValidatorSet::new(77, normalized_validators).unwrap();
        assert_eq!(
            normalized.validators()[0].public_key,
            hex_encode(&keys[0].public_key())
        );

        let duplicate_bytes = keys[0].public_key();
        let mut validators = keys
            .iter()
            .enumerate()
            .map(|(index, key)| PbftValidator {
                index: index as u16,
                public_key: hex_encode(&key.public_key()),
                name: format!("validator-{index}"),
                organization: "test".to_owned(),
                voting_power: 1,
            })
            .collect::<Vec<_>>();
        validators[1].public_key = hex_encode(&duplicate_bytes).to_ascii_uppercase();
        assert!(matches!(
            PbftValidatorSet::new(77, validators),
            Err(PbftError::DuplicateValidator(_))
        ));
    }

    #[test]
    fn protocol_log_rejects_equivocating_leader_pre_prepare() {
        let registry = CryptoRegistry::new();
        let keys = (0..4)
            .map(|seed| KeyPair::from_ed25519_seed([seed + 91; 32]))
            .collect::<Vec<_>>();
        let mut log = PbftProtocolLog::new(protocol_validator_set(&keys));
        let first_hash = NulsHash::digest(b"first leader proposal");
        let conflicting_hash = NulsHash::digest(b"conflicting leader proposal");

        log.observe(
            signed_protocol_message(&keys, &registry, PbftPhase::PrePrepare, 0, 4, 0, first_hash),
            &registry,
        )
        .unwrap();
        let error = log
            .observe(
                signed_protocol_message(
                    &keys,
                    &registry,
                    PbftPhase::PrePrepare,
                    0,
                    4,
                    0,
                    conflicting_hash,
                ),
                &registry,
            )
            .unwrap_err();
        let PbftError::ProtocolEquivocation(evidence) = error else {
            panic!("expected typed PBFT equivocation evidence, got {error:?}");
        };
        assert_eq!(evidence.first.block_hash, first_hash);
        assert_eq!(evidence.conflicting.block_hash, conflicting_hash);
        assert_eq!(evidence.first.phase, PbftPhase::PrePrepare);
        assert_eq!(evidence.first.sender_index, 0);
        assert!(!log.round_stats(4, 0, conflicting_hash).has_pre_prepare);
    }

    #[test]
    fn protocol_log_rejects_cross_hash_sender_votes_before_counting_them() {
        let registry = CryptoRegistry::new();
        let keys = (0..4)
            .map(|seed| KeyPair::from_ed25519_seed([seed + 101; 32]))
            .collect::<Vec<_>>();
        let first_hash = NulsHash::digest(b"first sender vote");
        let conflicting_hash = NulsHash::digest(b"conflicting sender vote");

        for phase in [PbftPhase::Prepare, PbftPhase::Commit] {
            let mut log = PbftProtocolLog::new(protocol_validator_set(&keys));
            log.observe(
                signed_protocol_message(&keys, &registry, phase, 1, 4, 0, first_hash),
                &registry,
            )
            .unwrap();
            let error = log
                .observe(
                    signed_protocol_message(&keys, &registry, phase, 1, 4, 0, conflicting_hash),
                    &registry,
                )
                .unwrap_err();
            let PbftError::ProtocolEquivocation(evidence) = error else {
                panic!("expected typed PBFT equivocation evidence, got {error:?}");
            };
            assert_eq!(evidence.first.phase, phase);
            assert_eq!(evidence.first.sender_index, 1);
            assert_eq!(evidence.first.block_hash, first_hash);
            assert_eq!(evidence.conflicting.block_hash, conflicting_hash);
            let conflicting_stats = log.round_stats(4, 0, conflicting_hash);
            match phase {
                PbftPhase::Prepare => assert_eq!(conflicting_stats.prepare_count, 0),
                PbftPhase::Commit => assert_eq!(conflicting_stats.commit_count, 0),
                _ => unreachable!(),
            }
        }
    }

    #[test]
    fn engine_builds_pbft_commit_extension_and_weights_by_certificate_votes() {
        let mut engine = PbftEngine::new(pbft_config(4)).unwrap();
        let context = ModuleContext::new(nuls_module::ServiceRegistry::new());
        engine.init(&context).unwrap();
        engine.start(&context).unwrap();

        let data = engine.build_block_extension(1, 5, 100).unwrap();
        assert_eq!(data.consensus_member_count, 4);
        assert_eq!(data.pbft_commit_quorum, 3);
        assert_eq!(data.pbft_commit_vote_count, 3);
        assert_eq!(data.pbft_validator_set_id, 0);

        let block = Block::new(
            NulsHash::default(),
            5,
            100,
            Vec::new(),
            NulsHash::default(),
            data.to_block_extension(),
        );
        assert_eq!(
            engine.fork_choice_weight(1, &block).unwrap(),
            ConsensusForkChoiceWeight::pbft_commit_certificate(4, 3, 3)
        );
        engine.receive_block(1, &block).unwrap();
        assert!(engine.commit_certificate(&block.hash()).is_some());
        assert_eq!(
            engine.get_consensus_status().unwrap().last_confirmed_height,
            5
        );

        let mut invalid = block.clone();
        invalid.header.extension.pbft_commit_vote_count = 2;
        assert!(matches!(
            engine.fork_choice_weight(1, &invalid).unwrap_err(),
            ConsensusError::BlockHeaderVerification(_)
        ));
    }

    #[test]
    fn header_validation_does_not_depend_on_receiver_local_view_or_clock() {
        let mut proposer = PbftEngine::new(pbft_config(4)).unwrap();
        let mut receiver = PbftEngine::new(pbft_config(4)).unwrap();
        let context = ModuleContext::new(nuls_module::ServiceRegistry::new());
        proposer.init(&context).unwrap();
        receiver.init(&context).unwrap();
        proposer.start(&context).unwrap();
        receiver.start(&context).unwrap();

        let extension = proposer.build_block_extension(1, 5, 100).unwrap();
        let block = Block::new(
            NulsHash::default(),
            5,
            100,
            Vec::new(),
            NulsHash::default(),
            extension.to_block_extension(),
        );
        receiver.restore_active_view(9);
        receiver.last_confirmed_time_ms = u64::MAX;

        receiver.verify_block_header(1, &block.header).unwrap();
        receiver.receive_block(1, &block).unwrap();
    }

    #[test]
    fn pbft_commit_certificate_roundtrips_and_view_changes_after_timeout() {
        let mut config = pbft_config(4);
        config.pbft.as_mut().unwrap().view_change_timeout_ms = 5_000;

        let mut engine = PbftEngine::new(config).unwrap();
        let context = ModuleContext::new(nuls_module::ServiceRegistry::new());
        engine.init(&context).unwrap();
        engine.start(&context).unwrap();

        let block_hash = NulsHash::digest(b"pbft-commit-certificate");
        let certificate = PbftCommitCertificate::new(7, 42, block_hash, [0, 1, 2]);
        let decoded = PbftCommitCertificate::decode(&certificate.to_bytes()).unwrap();
        assert_eq!(certificate, decoded);

        engine.last_confirmed_time_ms = 1_000_000;

        let stable = engine.build_block_extension(1, 5, 1_001).unwrap();
        let independently_validated = engine.build_block_extension(1, 5, 1_007).unwrap();

        assert_eq!(stable.round_index, 1);
        assert_eq!(stable.slot_index_in_round, 1);
        assert_eq!(independently_validated.round_index, stable.round_index);
        assert_eq!(
            independently_validated.slot_index_in_round,
            stable.slot_index_in_round
        );
        assert_eq!(engine.view_change_target_view(1_007_000), Some(1));
        engine.restore_active_view(1);
        let rotated = engine.build_block_extension(1, 5, 1_007).unwrap();
        assert_eq!(rotated.round_index, 2);
        assert_eq!(rotated.slot_index_in_round, 2);
    }

    #[test]
    fn locked_block_keeps_its_origin_header_when_a_later_view_certifies_it() {
        let registry = CryptoRegistry::new();
        let keys = (0..4)
            .map(|index| KeyPair::from_pq_high_seed([211 + index; 32]))
            .collect::<Vec<_>>();
        let mut config = pbft_config(4);
        config.pbft.as_mut().unwrap().genesis_nodes = keys
            .iter()
            .enumerate()
            .map(|(index, key)| PbftGenesisNode {
                public_key: hex_encode(&key.public_key()),
                name: format!("v{index}"),
                organization: "test".to_owned(),
            })
            .collect();
        let mut engine = PbftEngine::new(config).unwrap();
        let genesis = NulsHash::digest(b"validated-origin-genesis");
        engine.require_genesis_bound_protocol(genesis).unwrap();
        let origin = engine
            .build_block_extension(9, 1, 100)
            .unwrap()
            .to_block_extension();
        let block = Block::new(
            NulsHash::default(),
            1,
            100,
            Vec::new(),
            NulsHash::default(),
            origin,
        );
        let hash = block.hash();
        let commits = (0..3)
            .map(|sender| {
                PbftProtocolMessage::new_signed_for_genesis(
                    9,
                    genesis,
                    0,
                    1,
                    1,
                    PbftPhase::Commit,
                    hash,
                    sender,
                    &keys[sender as usize],
                    &registry,
                )
                .unwrap()
            })
            .collect();
        engine
            .import_finality_certificate(
                PbftFinalityCertificate::new(9, 0, 1, 1, hash, commits),
                &registry,
            )
            .unwrap();
        assert_eq!(engine.verify_proposal_header(&block.header, 1).unwrap(), 0);
        engine.receive_block(9, &block).unwrap();
        assert_eq!(block.hash(), hash);
        assert_eq!(engine.current_view(), 0);
        let mut wrong_slot = block.header.clone();
        wrong_slot.extension.slot_index_in_round = 2;
        assert!(engine.verify_proposal_header(&wrong_slot, 1).is_err());
    }

    #[test]
    fn timeout_at_a_high_view_is_one_interval_and_commit_resets_the_next_height() {
        let mut engine = PbftEngine::new(pbft_config(4)).unwrap();
        engine.restore_active_view(100);
        engine.last_confirmed_time_ms = 1000;
        let deadline = 1000 + engine.view_change_timeout_ms();
        assert_eq!(engine.view_change_target_view(deadline - 1), None);
        assert_eq!(engine.view_change_target_view(deadline), Some(101));
        assert_eq!(
            engine.view_change_target_view(deadline + engine.view_change_timeout_ms()),
            Some(102),
            "a silent NewView leader must not pin the pacemaker to one emitted view"
        );
        let extension = engine
            .build_block_extension(9, 1, 100)
            .unwrap()
            .to_block_extension();
        let block = Block::new(
            NulsHash::default(),
            1,
            100,
            Vec::new(),
            NulsHash::default(),
            extension,
        );
        engine.receive_block(9, &block).unwrap();
        assert_eq!(engine.current_view(), 0);
        assert_eq!(
            engine.view_change_target_view(
                engine.last_confirmed_time_ms + engine.view_change_timeout_ms()
            ),
            Some(1)
        );
        assert!(engine.protocol_log.sender_phase_messages.is_empty());
    }

    #[test]
    fn restored_progress_refreshes_timer_once_but_same_tip_cannot_postpone_timeout() {
        let mut engine = PbftEngine::new(pbft_config(4)).unwrap();
        engine.last_confirmed_time_ms = u64::MAX;
        let hash = NulsHash::digest(b"restored-parent");
        engine.restore_confirmed_tip(1, hash).unwrap();
        assert_ne!(engine.last_confirmed_time_ms, u64::MAX);
        engine.last_confirmed_time_ms = 0;
        engine.restore_confirmed_tip(1, hash).unwrap();
        assert_eq!(engine.last_confirmed_time_ms, 0);
    }

    #[test]
    fn committing_finality_drops_obsolete_protocol_log_entries() {
        let registry = CryptoRegistry::new();
        let keys = (0..4)
            .map(|index| KeyPair::from_ed25519_seed([221 + index; 32]))
            .collect::<Vec<_>>();
        let mut log = PbftProtocolLog::new(protocol_validator_set(&keys));
        log.observe(
            signed_protocol_message(
                &keys,
                &registry,
                PbftPhase::Prepare,
                0,
                1,
                0,
                NulsHash::digest(b"old"),
            ),
            &registry,
        )
        .unwrap();
        log.observe(
            signed_protocol_message(
                &keys,
                &registry,
                PbftPhase::Prepare,
                0,
                2,
                0,
                NulsHash::digest(b"next"),
            ),
            &registry,
        )
        .unwrap();
        log.finalize_through(1);
        assert_eq!(log.sender_phase_messages.len(), 1);
        assert!(log.sender_phase_messages.keys().all(|key| key.height == 2));
    }

    #[test]
    fn signed_protocol_log_forms_finality_certificate_and_advances_view() {
        let registry = CryptoRegistry::new();
        let keys = (0..4)
            .map(|seed| KeyPair::from_ed25519_seed([seed + 1; 32]))
            .collect::<Vec<_>>();
        let validator_set = protocol_validator_set(&keys);
        let block_hash = NulsHash::digest(b"pbft-signed-protocol-block");
        let mut log = PbftProtocolLog::new(validator_set.clone());

        assert!(matches!(
            log.observe(
                signed_protocol_message(
                    &keys,
                    &registry,
                    PbftPhase::PrePrepare,
                    0,
                    4,
                    0,
                    block_hash,
                ),
                &registry,
            )
            .unwrap(),
            PbftProtocolEvent::PrepareRequired { .. }
        ));

        for validator_index in 0..3 {
            let event = log
                .observe(
                    signed_protocol_message(
                        &keys,
                        &registry,
                        PbftPhase::Prepare,
                        validator_index,
                        4,
                        0,
                        block_hash,
                    ),
                    &registry,
                )
                .unwrap();
            if validator_index == 2 {
                assert!(matches!(event, PbftProtocolEvent::CommitRequired { .. }));
            } else {
                assert_eq!(event, PbftProtocolEvent::Ignored);
            }
        }

        let mut certificate = None;
        for validator_index in 0..3 {
            let event = log
                .observe(
                    signed_protocol_message(
                        &keys,
                        &registry,
                        PbftPhase::Commit,
                        validator_index,
                        4,
                        0,
                        block_hash,
                    ),
                    &registry,
                )
                .unwrap();
            if let PbftProtocolEvent::FinalityCertificate(value) = event {
                certificate = Some(value);
            }
        }
        let certificate = certificate.expect("commit quorum must form a certificate");
        certificate.verify(&validator_set, &registry).unwrap();
        assert_eq!(
            PbftFinalityCertificate::decode(&certificate.to_bytes()).unwrap(),
            certificate
        );

        let mut tampered = certificate.clone();
        tampered.commits[0].height = 5;
        assert!(tampered.verify(&validator_set, &registry).is_err());

        let genesis = NulsHash::digest(b"pbft-v3-view-change-genesis");
        let mut view_log = PbftProtocolLog::new(validator_set);
        let view_changes = (0..3)
            .map(|validator_index| {
                view_change_message(&keys, &registry, genesis, validator_index, 4, 1, None)
            })
            .collect::<Vec<_>>();
        for validator_index in 0..3 {
            let event = view_log
                .observe(view_changes[validator_index as usize].clone(), &registry)
                .unwrap();
            if validator_index == 2 {
                assert_eq!(
                    event,
                    PbftProtocolEvent::NewViewRequired {
                        height: 4,
                        view: 1,
                        leader_index: 1,
                    }
                );
            }
        }
        assert_eq!(
            view_log
                .observe(
                    new_view_message(
                        &keys,
                        &registry,
                        genesis,
                        1,
                        4,
                        1,
                        NulsHash::default(),
                        view_changes,
                    ),
                    &registry,
                )
                .unwrap(),
            PbftProtocolEvent::NewViewActivated { height: 4, view: 1 }
        );
    }

    #[test]
    fn new_view_received_before_view_change_quorum_activates_when_quorum_arrives() {
        let registry = CryptoRegistry::new();
        let keys = (0..4)
            .map(|seed| KeyPair::from_pq_high_seed([seed + 61; 32]))
            .collect::<Vec<_>>();
        let validator_set = protocol_validator_set(&keys);
        let mut log = PbftProtocolLog::new(validator_set);
        let genesis = NulsHash::digest(b"pbft-v3-reordered-new-view");
        let view_changes = (0..3)
            .map(|validator_index| {
                view_change_message(&keys, &registry, genesis, validator_index, 4, 1, None)
            })
            .collect::<Vec<_>>();

        for validator_index in 0..2 {
            assert_eq!(
                log.observe(view_changes[validator_index as usize].clone(), &registry,)
                    .unwrap(),
                PbftProtocolEvent::Ignored
            );
        }

        // NewView carries its own signed ViewChange quorum, so local gossip
        // delivery order cannot change the safety decision.
        assert_eq!(
            log.observe(
                new_view_message(
                    &keys,
                    &registry,
                    genesis,
                    1,
                    4,
                    1,
                    NulsHash::default(),
                    view_changes.clone(),
                ),
                &registry,
            )
            .unwrap(),
            PbftProtocolEvent::NewViewActivated { height: 4, view: 1 }
        );
        assert_eq!(
            log.observe(view_changes[2].clone(), &registry,).unwrap(),
            PbftProtocolEvent::Ignored
        );
    }

    #[test]
    fn v3_view_change_preserves_prepared_lock_and_rejects_unsafe_new_view_value() {
        let registry = CryptoRegistry::new();
        let keys = (0..4)
            .map(|seed| KeyPair::from_ed25519_seed([seed + 111; 32]))
            .collect::<Vec<_>>();
        let validator_set = protocol_validator_set(&keys);
        let genesis = NulsHash::digest(b"pbft-v3-cross-view-lock");
        let height = 4;
        let locked_hash = NulsHash::digest(b"locked-value");
        let conflicting_hash = NulsHash::digest(b"conflicting-value");
        // Cross-view proof selection is a protocol-semantic test.  It uses
        // historical Ed25519 fixtures and intentionally exercises the
        // non-production verifier; genesis-bound production admission below
        // remains strict about approved crypto suites.
        let mut log = PbftProtocolLog::new(validator_set);

        log.observe(
            signed_genesis_protocol_message(
                &keys,
                &registry,
                genesis,
                PbftPhase::PrePrepare,
                0,
                height,
                0,
                locked_hash,
            ),
            &registry,
        )
        .unwrap();
        for sender_index in 0..3 {
            log.observe(
                signed_genesis_protocol_message(
                    &keys,
                    &registry,
                    genesis,
                    PbftPhase::Prepare,
                    sender_index,
                    height,
                    0,
                    locked_hash,
                ),
                &registry,
            )
            .unwrap();
        }

        let omitted_lock = view_change_message(&keys, &registry, genesis, 0, height, 1, None);
        assert!(matches!(
            log.observe(omitted_lock, &registry),
            Err(PbftError::UnsafeNewViewValue(_))
        ));

        let prepared = prepared_certificate(&keys, &registry, genesis, height, 0, locked_hash);
        let view_changes = (0..3)
            .map(|sender_index| {
                view_change_message(
                    &keys,
                    &registry,
                    genesis,
                    sender_index,
                    height,
                    1,
                    Some(prepared.clone()),
                )
            })
            .collect::<Vec<_>>();
        for view_change in &view_changes {
            log.observe(view_change.clone(), &registry).unwrap();
        }

        let wrong_new_view = new_view_message(
            &keys,
            &registry,
            genesis,
            1,
            height,
            1,
            conflicting_hash,
            view_changes.clone(),
        );
        assert!(matches!(
            log.observe(wrong_new_view, &registry),
            Err(PbftError::UnsafeNewViewValue(_))
        ));

        assert_eq!(
            log.observe(
                new_view_message(
                    &keys,
                    &registry,
                    genesis,
                    1,
                    height,
                    1,
                    locked_hash,
                    view_changes,
                ),
                &registry,
            )
            .unwrap(),
            PbftProtocolEvent::NewViewActivated { height, view: 1 }
        );
        assert!(matches!(
            log.observe(
                signed_genesis_protocol_message(
                    &keys,
                    &registry,
                    genesis,
                    PbftPhase::PrePrepare,
                    1,
                    height,
                    1,
                    conflicting_hash,
                ),
                &registry,
            ),
            Err(PbftError::UnsafeNewViewValue(_))
        ));
        assert!(matches!(
            log.observe(
                signed_genesis_protocol_message(
                    &keys,
                    &registry,
                    genesis,
                    PbftPhase::PrePrepare,
                    1,
                    height,
                    1,
                    locked_hash,
                ),
                &registry,
            )
            .unwrap(),
            PbftProtocolEvent::PrepareRequired { .. }
        ));
    }

    #[test]
    fn pbft_wire_envelope_roundtrips_protocol_and_finality_with_legacy_compatibility() {
        let registry = CryptoRegistry::new();
        let keys = (0..4)
            .map(|seed| KeyPair::from_ed25519_seed([seed + 41; 32]))
            .collect::<Vec<_>>();
        let block_hash = NulsHash::digest(b"pbft-wire-envelope");
        let message =
            signed_protocol_message(&keys, &registry, PbftPhase::PrePrepare, 0, 4, 0, block_hash);
        assert_eq!(
            PbftWireMessage::decode(&PbftWireMessage::Protocol(message.clone()).to_bytes())
                .unwrap(),
            PbftWireMessage::Protocol(message.clone())
        );
        assert_eq!(
            PbftWireMessage::decode(&message.to_bytes()).unwrap(),
            PbftWireMessage::Protocol(message.clone())
        );

        let certificate = PbftFinalityCertificate::new(
            9,
            77,
            4,
            0,
            block_hash,
            (0..3)
                .map(|sender_index| {
                    signed_protocol_message(
                        &keys,
                        &registry,
                        PbftPhase::Commit,
                        sender_index,
                        4,
                        0,
                        block_hash,
                    )
                })
                .collect(),
        );
        assert_eq!(
            PbftWireMessage::decode(
                &PbftWireMessage::FinalityCertificate(certificate.clone()).to_bytes()
            )
            .unwrap(),
            PbftWireMessage::FinalityCertificate(certificate)
        );
    }

    #[test]
    fn pbft_v3_messages_and_certificates_bind_genesis_and_use_distinct_wire_magic() {
        let registry = CryptoRegistry::new();
        let keys = (0..4)
            .map(|seed| KeyPair::from_pq_high_seed([seed + 61; 32]))
            .collect::<Vec<_>>();
        let validator_set = protocol_validator_set(&keys);
        let genesis = NulsHash::digest(b"pbft-v3-genesis-a");
        let other_genesis = NulsHash::digest(b"pbft-v3-genesis-b");
        let block_hash = NulsHash::digest(b"pbft-v3-block");

        let message = PbftProtocolMessage::new_signed_for_genesis(
            9,
            genesis,
            77,
            4,
            0,
            PbftPhase::PrePrepare,
            block_hash,
            0,
            &keys[0],
            &registry,
        )
        .unwrap();
        assert_eq!(message.protocol_version(), 3);
        assert_eq!(message.genesis_commitment(), Some(genesis));
        validator_set
            .verify_protocol_message(&message, &registry)
            .unwrap();
        validator_set
            .verify_protocol_message_for_genesis(genesis, &message, &registry)
            .unwrap();
        assert!(validator_set
            .verify_protocol_message_for_genesis(other_genesis, &message, &registry)
            .is_err());
        let mut tampered_genesis = message.clone();
        tampered_genesis.genesis_commitment = Some(other_genesis);
        assert!(validator_set
            .verify_protocol_message(&tampered_genesis, &registry)
            .is_err());
        let wire = PbftWireMessage::Protocol(message.clone()).to_bytes();
        assert_eq!(&wire[..4], b"PBW3");
        assert_eq!(
            PbftWireMessage::decode(&wire).unwrap(),
            PbftWireMessage::Protocol(message.clone())
        );
        let mut mismatched_envelope = wire.clone();
        mismatched_envelope[..4].copy_from_slice(b"PBW1");
        mismatched_envelope[4] = 1;
        assert!(PbftWireMessage::decode(&mismatched_envelope).is_err());

        let legacy =
            signed_protocol_message(&keys, &registry, PbftPhase::PrePrepare, 0, 4, 0, block_hash);
        assert_eq!(legacy.protocol_version(), 1);
        assert_eq!(legacy.genesis_commitment(), None);
        assert_eq!(
            validator_set
                .verify_protocol_message_for_genesis(genesis, &legacy, &registry)
                .unwrap_err(),
            PbftError::MissingGenesisBinding
        );
        let legacy_wire = PbftWireMessage::Protocol(legacy.clone()).to_bytes();
        assert_eq!(&legacy_wire[..4], b"PBW1");
        let mut strict_log =
            PbftProtocolLog::new_for_genesis(validator_set.clone(), genesis).unwrap();
        assert_eq!(
            strict_log.observe(legacy, &registry).unwrap_err(),
            PbftError::MissingGenesisBinding
        );
        assert!(matches!(
            strict_log.observe(message, &registry),
            Ok(PbftProtocolEvent::PrepareRequired { .. })
        ));

        let certificate = PbftFinalityCertificate::new(
            9,
            77,
            4,
            0,
            block_hash,
            (0..3)
                .map(|sender_index| {
                    PbftProtocolMessage::new_signed_for_genesis(
                        9,
                        genesis,
                        77,
                        4,
                        0,
                        PbftPhase::Commit,
                        block_hash,
                        sender_index,
                        &keys[sender_index as usize],
                        &registry,
                    )
                    .unwrap()
                })
                .collect(),
        );
        assert_eq!(certificate.protocol_version(), 3);
        assert_eq!(certificate.genesis_commitment(), Some(genesis));
        certificate.verify(&validator_set, &registry).unwrap();
        certificate
            .verify_for_genesis(genesis, &validator_set, &registry)
            .unwrap();
        assert!(certificate
            .verify_for_genesis(other_genesis, &validator_set, &registry)
            .is_err());
        let certificate_wire = PbftWireMessage::FinalityCertificate(certificate.clone()).to_bytes();
        assert_eq!(&certificate_wire[..4], b"PBW3");
        assert_eq!(
            PbftWireMessage::decode(&certificate_wire).unwrap(),
            PbftWireMessage::FinalityCertificate(certificate)
        );
    }

    #[test]
    fn genesis_bound_pbft_accepts_pq_high_and_rejects_historical_suite_markers() {
        let registry = CryptoRegistry::new();
        let keys = (0..4)
            .map(|seed| KeyPair::from_pq_high_seed([seed + 1; 32]))
            .collect::<Vec<_>>();
        let validator_set = protocol_validator_set(&keys);
        let genesis = NulsHash::digest(b"pbft-v3-production-suite-gate");
        let message = PbftProtocolMessage::new_signed_for_genesis(
            9,
            genesis,
            77,
            4,
            0,
            PbftPhase::PrePrepare,
            NulsHash::digest(b"pq-signed-pbft-block"),
            0,
            &keys[0],
            &registry,
        )
        .unwrap();

        validator_set
            .verify_protocol_message_for_genesis(genesis, &message, &registry)
            .unwrap();
        for suite in [CryptoSuite::PqStandard, CryptoSuite::Ed25519] {
            let mut unsupported = message.clone();
            unsupported.signature.suite = suite;
            assert!(validator_set
                .verify_protocol_message_for_genesis(genesis, &unsupported, &registry)
                .is_err());
        }
    }

    #[test]
    fn configured_validators_require_signed_finality_before_block_acceptance() {
        let registry = CryptoRegistry::new();
        let keys = (0..4)
            .map(|seed| KeyPair::from_ed25519_seed([seed + 11; 32]))
            .collect::<Vec<_>>();
        let mut config = pbft_config(4);
        config.pbft.as_mut().unwrap().genesis_nodes = keys
            .iter()
            .enumerate()
            .map(|(index, key)| PbftGenesisNode {
                public_key: hex_encode(&key.public_key()),
                name: format!("validator-{index}"),
                organization: "test".to_owned(),
            })
            .collect();
        let mut engine = PbftEngine::new(config).unwrap();
        let context = ModuleContext::new(nuls_module::ServiceRegistry::new());
        engine.init(&context).unwrap();
        engine.start(&context).unwrap();
        assert!(engine.requires_signed_finality());

        let extension = engine.build_block_extension(9, 4, 100).unwrap();
        let block = Block::new(
            NulsHash::default(),
            4,
            100,
            Vec::new(),
            NulsHash::default(),
            extension.to_block_extension(),
        );
        assert!(engine.receive_block(9, &block).is_err());

        let sign = |phase: PbftPhase, sender_index: u16| {
            PbftProtocolMessage::new_signed(
                9,
                0,
                block.header.height,
                0,
                phase,
                block.hash(),
                sender_index,
                &keys[sender_index as usize],
                &registry,
            )
            .unwrap()
        };
        engine
            .observe_protocol_message(sign(PbftPhase::PrePrepare, 0), &registry)
            .unwrap();
        for sender_index in 0..3 {
            engine
                .observe_protocol_message(sign(PbftPhase::Prepare, sender_index), &registry)
                .unwrap();
        }
        for sender_index in 0..3 {
            engine
                .observe_protocol_message(sign(PbftPhase::Commit, sender_index), &registry)
                .unwrap();
        }
        assert!(engine.finality_certificate(&block.hash()).is_some());
        engine.receive_block(9, &block).unwrap();
    }

    #[test]
    fn registry_can_replace_builtin_pbft_engine() {
        let mut registry = ConsensusEngineRegistry::with_builtin_engines();
        PbftEngine::register_with_registry(&mut registry);
        let engine = registry.create(&pbft_config(4)).unwrap();
        assert_eq!(engine.name(), "consensus-pbft");
        assert_eq!(engine.consensus_type(), ConsensusType::Pbft);
        assert_eq!(
            engine.consensus_specific_tx_types(),
            PBFT_CONSENSUS_TX_TYPES.to_vec()
        );
    }

    #[test]
    fn genesis_nodes_become_deterministic_validator_set() {
        let mut config = ConsensusConfig::for_type(ConsensusType::Pbft);
        config.pbft.as_mut().unwrap().genesis_nodes = vec![
            PbftGenesisNode {
                public_key: "01".repeat(32),
                name: "a".to_owned(),
                organization: "org".to_owned(),
            },
            PbftGenesisNode {
                public_key: "02".repeat(32),
                name: "b".to_owned(),
                organization: "org".to_owned(),
            },
            PbftGenesisNode {
                public_key: "03".repeat(32),
                name: "c".to_owned(),
                organization: "org".to_owned(),
            },
            PbftGenesisNode {
                public_key: "04".repeat(32),
                name: "d".to_owned(),
                organization: "org".to_owned(),
            },
        ];
        let engine = PbftEngine::new(config).unwrap();
        assert_eq!(engine.validator_set().validator_count(), 4);
        assert_eq!(engine.validator_set().quorum_size(), 3);
        assert_eq!(
            engine.validator_set().validators()[2].public_key,
            "03".repeat(32)
        );
    }
}
