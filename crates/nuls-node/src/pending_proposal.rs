//! Durable, bounded encoding for the single unsigned proposal awaiting an
//! external proposer signature.

use crate::block_signer::ProposerSignerIdentity;
use nuls_block::{Block, BlockSigningContext, MAX_BLOCK_ENCODED_BYTES};
use nuls_core::serialize::{write_u16, write_u32, write_var_bytes, NulsReader};
use nuls_core::{ChainId, NulsHash};
use thiserror::Error;

pub(crate) const PENDING_PROPOSAL_CF: &str = "node_pending_proposal";
pub(crate) const PENDING_PROPOSAL_KEY: &[u8] = b"active";

const PENDING_PROPOSAL_MAGIC: [u8; 8] = *b"NLSPEND1";
const PENDING_PROPOSAL_VERSION: u16 = 1;
const PENDING_PROPOSAL_CHECKSUM_DOMAIN: &[u8] = b"NULS-MARS-PENDING-PROPOSAL-CHECKSUM-V1";
const CHECKSUM_BYTES: usize = NulsHash::LENGTH;
const MAX_SIGNER_PUBLIC_KEY_BYTES: usize = 4 * 1024;
const MAX_PENDING_PROPOSAL_BYTES: usize = MAX_BLOCK_ENCODED_BYTES + 128;

pub(crate) type Result<T> = std::result::Result<T, PendingProposalError>;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub(crate) enum PendingProposalError {
    #[error("pending proposal is invalid: {0}")]
    Invalid(String),
    #[error("pending proposal signing context does not match this node")]
    ContextMismatch,
    #[error("pending proposal signer identity does not match the connected signer")]
    SignerIdentityMismatch,
    #[error("pending proposal height {actual} does not extend current height {parent_height}")]
    HeightMismatch { parent_height: u64, actual: u64 },
    #[error("pending proposal parent does not match the current tip")]
    ParentMismatch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PendingProposal {
    context: BlockSigningContext,
    signer_identity_commitment: NulsHash,
    unsigned_block_bytes: Vec<u8>,
    block: Block,
}

impl PendingProposal {
    pub(crate) fn new(
        context: BlockSigningContext,
        signer_identity_commitment: NulsHash,
        block: &Block,
    ) -> Result<Self> {
        validate_unsigned_block(block)?;
        let unsigned_block_bytes = block.to_bytes();
        Ok(Self {
            context,
            signer_identity_commitment,
            unsigned_block_bytes,
            block: block.clone(),
        })
    }

    pub(crate) fn block(&self) -> &Block {
        &self.block
    }

    pub(crate) fn unsigned_block_bytes(&self) -> &[u8] {
        &self.unsigned_block_bytes
    }

    pub(crate) fn verify_node_binding(
        &self,
        expected_context: BlockSigningContext,
        expected_signer_identity_commitment: NulsHash,
    ) -> Result<()> {
        if self.context != expected_context {
            return Err(PendingProposalError::ContextMismatch);
        }
        if self.signer_identity_commitment != expected_signer_identity_commitment {
            return Err(PendingProposalError::SignerIdentityMismatch);
        }
        Ok(())
    }

    pub(crate) fn verify_extends(&self, parent_height: u64, parent_hash: NulsHash) -> Result<()> {
        let expected_height = parent_height.checked_add(1).ok_or_else(|| {
            PendingProposalError::Invalid("current chain height cannot be incremented".to_owned())
        })?;
        if self.block.header.height != expected_height {
            return Err(PendingProposalError::HeightMismatch {
                parent_height,
                actual: self.block.header.height,
            });
        }
        if self.block.header.parent_hash != parent_hash {
            return Err(PendingProposalError::ParentMismatch);
        }
        Ok(())
    }

    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let mut payload = Vec::with_capacity(self.unsigned_block_bytes.len() + 96);
        payload.extend_from_slice(&PENDING_PROPOSAL_MAGIC);
        write_u16(&mut payload, PENDING_PROPOSAL_VERSION);
        write_u16(&mut payload, self.context.chain_id.get());
        payload.extend_from_slice(self.context.genesis_commitment.as_bytes());
        payload.extend_from_slice(self.signer_identity_commitment.as_bytes());
        write_var_bytes(&mut payload, &self.unsigned_block_bytes);

        let checksum = pending_proposal_checksum(&payload);
        payload.extend_from_slice(checksum.as_bytes());
        payload
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_PENDING_PROPOSAL_BYTES {
            return Err(PendingProposalError::Invalid(format!(
                "record is {} bytes, maximum {MAX_PENDING_PROPOSAL_BYTES}",
                bytes.len()
            )));
        }
        if bytes.len() < CHECKSUM_BYTES {
            return Err(PendingProposalError::Invalid(
                "record is shorter than its checksum".to_owned(),
            ));
        }
        let (payload, stored_checksum) = bytes.split_at(bytes.len() - CHECKSUM_BYTES);
        let expected_checksum = pending_proposal_checksum(payload);
        if stored_checksum != expected_checksum.as_bytes() {
            return Err(PendingProposalError::Invalid(
                "record checksum does not match".to_owned(),
            ));
        }

        let mut reader = NulsReader::new(payload);
        let magic = reader
            .read_array::<8>()
            .map_err(|error| PendingProposalError::Invalid(error.to_string()))?;
        if magic != PENDING_PROPOSAL_MAGIC {
            return Err(PendingProposalError::Invalid(
                "record magic does not match".to_owned(),
            ));
        }
        let version = reader
            .read_u16()
            .map_err(|error| PendingProposalError::Invalid(error.to_string()))?;
        if version != PENDING_PROPOSAL_VERSION {
            return Err(PendingProposalError::Invalid(format!(
                "unsupported record version {version}"
            )));
        }
        let chain_id = ChainId::new(
            reader
                .read_u16()
                .map_err(|error| PendingProposalError::Invalid(error.to_string()))?,
        )
        .map_err(|error| PendingProposalError::Invalid(error.to_string()))?;
        let genesis_commitment = NulsHash::from_bytes(
            reader
                .read_array::<{ NulsHash::LENGTH }>()
                .map_err(|error| PendingProposalError::Invalid(error.to_string()))?,
        );
        let signer_identity_commitment = NulsHash::from_bytes(
            reader
                .read_array::<{ NulsHash::LENGTH }>()
                .map_err(|error| PendingProposalError::Invalid(error.to_string()))?,
        );
        let unsigned_block_bytes = reader
            .read_var_bytes(MAX_BLOCK_ENCODED_BYTES)
            .map_err(|error| PendingProposalError::Invalid(error.to_string()))?;
        if !reader.is_finished() {
            return Err(PendingProposalError::Invalid(
                "record has trailing payload bytes".to_owned(),
            ));
        }
        let block = Block::from_bytes(&unsigned_block_bytes)
            .map_err(|error| PendingProposalError::Invalid(error.to_string()))?;
        validate_unsigned_block(&block)?;
        if block.to_bytes() != unsigned_block_bytes {
            return Err(PendingProposalError::Invalid(
                "unsigned block encoding is not canonical".to_owned(),
            ));
        }
        Ok(Self {
            context: BlockSigningContext::new(chain_id, genesis_commitment),
            signer_identity_commitment,
            unsigned_block_bytes,
            block,
        })
    }
}

pub(crate) fn signer_identity_commitment(identity: &ProposerSignerIdentity) -> Result<NulsHash> {
    if identity.public_key.len() > MAX_SIGNER_PUBLIC_KEY_BYTES {
        return Err(PendingProposalError::Invalid(format!(
            "signer public key is {} bytes, maximum {MAX_SIGNER_PUBLIC_KEY_BYTES}",
            identity.public_key.len()
        )));
    }
    let mut preimage =
        Vec::with_capacity(PENDING_PROPOSAL_CHECKSUM_DOMAIN.len() + identity.public_key.len() + 48);
    preimage.extend_from_slice(b"NULS-MARS-PENDING-PROPOSAL-SIGNER-V1");
    preimage.push(identity.suite.id());
    write_u32(&mut preimage, identity.public_key.len() as u32);
    preimage.extend_from_slice(&identity.public_key);
    preimage.extend_from_slice(identity.packing_address.as_bytes());
    Ok(NulsHash::digest(preimage))
}

fn pending_proposal_checksum(payload: &[u8]) -> NulsHash {
    let mut preimage = Vec::with_capacity(PENDING_PROPOSAL_CHECKSUM_DOMAIN.len() + payload.len());
    preimage.extend_from_slice(PENDING_PROPOSAL_CHECKSUM_DOMAIN);
    preimage.extend_from_slice(payload);
    NulsHash::digest(preimage)
}

fn validate_unsigned_block(block: &Block) -> Result<()> {
    if block.header.signature.is_some() {
        return Err(PendingProposalError::Invalid(
            "stored proposal must not contain a proposer signature".to_owned(),
        ));
    }
    if block.to_bytes().len() > MAX_BLOCK_ENCODED_BYTES {
        return Err(PendingProposalError::Invalid(format!(
            "unsigned block exceeds {MAX_BLOCK_ENCODED_BYTES} bytes"
        )));
    }
    block
        .validate_merkle_root()
        .map_err(|error| PendingProposalError::Invalid(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nuls_block::BlockExtension;
    use nuls_core::{Address, AddressType, CryptoSuite};

    fn context() -> BlockSigningContext {
        BlockSigningContext::new(ChainId::new(1).unwrap(), NulsHash::digest(b"genesis"))
    }

    fn identity(seed: u8) -> ProposerSignerIdentity {
        ProposerSignerIdentity {
            suite: CryptoSuite::Ed25519,
            public_key: vec![seed; 32],
            packing_address: Address::from_public_key(
                ChainId::new(1).unwrap(),
                AddressType::External,
                CryptoSuite::Ed25519,
                [seed; 32],
            ),
        }
    }

    fn unsigned_block() -> Block {
        Block::new(
            NulsHash::digest(b"parent"),
            8,
            42,
            Vec::new(),
            NulsHash::digest(b"state"),
            BlockExtension::default(),
        )
    }

    #[test]
    fn record_round_trips_exact_unsigned_block_and_bindings() {
        let signer = signer_identity_commitment(&identity(7)).unwrap();
        let record = PendingProposal::new(context(), signer, &unsigned_block()).unwrap();
        let decoded = PendingProposal::from_bytes(&record.to_bytes()).unwrap();

        assert_eq!(decoded, record);
        assert_eq!(decoded.unsigned_block_bytes(), unsigned_block().to_bytes());
        decoded.verify_node_binding(context(), signer).unwrap();
        decoded
            .verify_extends(7, NulsHash::digest(b"parent"))
            .unwrap();
    }

    #[test]
    fn record_rejects_checksum_corruption_even_when_payload_still_decodes() {
        let signer = signer_identity_commitment(&identity(7)).unwrap();
        let record = PendingProposal::new(context(), signer, &unsigned_block()).unwrap();
        let mut bytes = record.to_bytes();
        let checksum_offset = bytes.len() - CHECKSUM_BYTES;
        bytes[checksum_offset] ^= 0x01;

        assert!(matches!(
            PendingProposal::from_bytes(&bytes),
            Err(PendingProposalError::Invalid(message)) if message.contains("checksum")
        ));
    }

    #[test]
    fn record_fails_closed_on_context_identity_and_parent_mismatch() {
        let signer = signer_identity_commitment(&identity(7)).unwrap();
        let record = PendingProposal::new(context(), signer, &unsigned_block()).unwrap();
        let other_context =
            BlockSigningContext::new(ChainId::new(1).unwrap(), NulsHash::digest(b"other-genesis"));

        assert_eq!(
            record.verify_node_binding(other_context, signer),
            Err(PendingProposalError::ContextMismatch)
        );
        assert_eq!(
            record
                .verify_node_binding(context(), signer_identity_commitment(&identity(8)).unwrap()),
            Err(PendingProposalError::SignerIdentityMismatch)
        );
        assert_eq!(
            record.verify_extends(7, NulsHash::digest(b"wrong-parent")),
            Err(PendingProposalError::ParentMismatch)
        );
    }
}
