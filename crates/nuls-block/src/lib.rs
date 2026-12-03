//! Block primitives and validation skeleton.

use nuls_core::serialize::{write_var_bytes, NulsDecode, NulsEncode, NulsReader};
use nuls_core::{Address, AddressType, ChainId, CoreError, NulsHash};
use nuls_crypto::{CryptoEngine, CryptoRegistry, KeyPair, SignatureBundle};
use nuls_transaction::Transaction;
use thiserror::Error;

pub type Result<T> = std::result::Result<T, BlockError>;

/// Domain separator for the production proposer-signature protocol.
pub const BLOCK_PROPOSER_SIGNING_DOMAIN: &[u8] = b"NULS-MARS-BLOCK-PROPOSER";
/// Version of the production proposer-signature protocol.
pub const BLOCK_PROPOSER_SIGNING_VERSION: u8 = 1;
/// Consensus block transaction-count cap. This matches the compact-block
/// protocol cap and is enforced before allocating a transaction vector.
pub const MAX_BLOCK_TRANSACTIONS: usize = 10_000;
/// Canonical maximum encoded block payload accepted from any source.
pub const MAX_BLOCK_ENCODED_BYTES: usize = 4 * 1024 * 1024;
/// Distinguishes the backwards-compatible protocol commitment tail from the
/// following block-signature presence byte (which is always 0 or 1).
pub const BLOCK_EXTENSION_PROTOCOL_COMMITMENT_MARKER: u8 = 0xa5;
/// Maximum canonical byte length of a block header with its proposer
/// signature omitted. Every field is fixed-width; the two optional extension
/// arrays contribute one presence byte plus their full payload at most.
pub const MAX_UNSIGNED_BLOCK_HEADER_BYTES: usize = (NulsHash::LENGTH * 3)
    + 8
    + 8
    + 4
    + 4
    + 2
    + 8
    + 2
    + 8
    + 4
    + 2
    + 2
    + 8
    + 2
    + 2
    + 1
    + 2
    + 8
    + 8
    + 1
    + 32
    + 1
    + 8
    + 1
    + 4
    + NulsHash::LENGTH;

/// Immutable chain identity included in every proposer signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockSigningContext {
    pub chain_id: ChainId,
    pub genesis_commitment: NulsHash,
}

impl BlockSigningContext {
    pub const fn new(chain_id: ChainId, genesis_commitment: NulsHash) -> Self {
        Self {
            chain_id,
            genesis_commitment,
        }
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum BlockError {
    #[error("block tx_count {expected} does not match transaction count {actual}")]
    TxCountMismatch { expected: u32, actual: usize },
    #[error("block declares {actual} transactions, maximum {max}")]
    TxCountLimitExceeded { actual: u64, max: usize },
    #[error("encoded block is {actual} bytes, maximum {max}")]
    EncodedSizeLimitExceeded { actual: usize, max: usize },
    #[error("unsigned block header is {actual} bytes, maximum {max}")]
    UnsignedHeaderSizeLimitExceeded { actual: usize, max: usize },
    #[error("block transaction vector allocation failed")]
    TransactionAllocationFailed,
    #[error("block merkle root mismatch: expected {expected:?}, computed {computed:?}")]
    MerkleRootMismatch {
        expected: NulsHash,
        computed: NulsHash,
    },
    #[error("block state root mismatch: expected {expected:?}, computed {computed:?}")]
    StateRootMismatch {
        expected: NulsHash,
        computed: NulsHash,
    },
    #[error("block execution failed: {0}")]
    Execution(String),
    #[error("block is missing a signature")]
    MissingSignature,
    #[error("block is already signed")]
    AlreadySigned,
    #[error(
        "expected proposer belongs to chain {actual:?}, but signing context uses {expected:?}"
    )]
    InvalidProposerChainId { expected: ChainId, actual: ChainId },
    #[error("expected proposer must be an external address, got {actual:?}")]
    InvalidProposerAddressType { actual: AddressType },
    #[error("wrong block proposer: expected {expected:?}, got {actual:?}")]
    WrongProposer { expected: Address, actual: Address },
    #[error("crypto verification failed: {0}")]
    Crypto(String),
    #[error("decode failed: {0}")]
    Core(#[from] CoreError),
    #[error("trailing bytes after block decode")]
    TrailingBytes,
    #[error("trailing bytes after block header decode")]
    TrailingBytesAfterHeader,
    #[error("trailing bytes after unsigned block header decode")]
    TrailingBytesAfterUnsignedHeader,
    #[error("unsigned block header encoding is not canonical")]
    NonCanonicalUnsignedHeader,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BlockExtension {
    pub round_index: u32,
    pub consensus_member_count: u16,
    pub round_start_time: u64,
    pub slot_index_in_round: u16,
    pub aipow_compute_score: u64,
    /// Reserved fixed AIPOW encoding field. AIPOW blocks must encode
    /// `1_000_000`; it has no effect on mining, rewards, or fork choice.
    pub aipow_service_multiplier_ppm: u32,
    pub pbft_commit_vote_count: u16,
    pub pbft_commit_quorum: u16,
    pub pbft_validator_set_id: u64,
    pub main_version: u16,
    pub block_version: u16,
    /// Number of blocks in one protocol-version vote window. The original
    /// header reserved only threshold and confirmation fields; the interval
    /// is consensus-critical too and therefore must be committed on-chain.
    /// A zero value with no manifest tail denotes a legacy pre-protocol block.
    pub upgrade_interval: u32,
    pub upgrade_threshold_ratio: u8,
    pub upgrade_confirmation_count: u16,
    pub base_fee_per_byte: u64,
    pub gas_used: u64,
    pub seed: Option<[u8; 32]>,
    pub next_seed_hash: Option<[u8; 8]>,
    /// Hash of the canonical protocol profile manifest.  It is encoded in a
    /// tagged optional tail so nodes can still read the existing test-chain
    /// history whose headers ended immediately before the signature flag.
    pub protocol_manifest_hash: Option<NulsHash>,
}

impl NulsEncode for BlockExtension {
    fn encode(&self, out: &mut Vec<u8>) {
        self.round_index.encode(out);
        self.consensus_member_count.encode(out);
        self.round_start_time.encode(out);
        self.slot_index_in_round.encode(out);
        self.aipow_compute_score.encode(out);
        self.aipow_service_multiplier_ppm.encode(out);
        self.pbft_commit_vote_count.encode(out);
        self.pbft_commit_quorum.encode(out);
        self.pbft_validator_set_id.encode(out);
        self.main_version.encode(out);
        self.block_version.encode(out);
        self.upgrade_threshold_ratio.encode(out);
        self.upgrade_confirmation_count.encode(out);
        self.base_fee_per_byte.encode(out);
        self.gas_used.encode(out);
        encode_optional_array(out, self.seed.as_ref());
        encode_optional_array(out, self.next_seed_hash.as_ref());
        if let Some(manifest_hash) = self.protocol_manifest_hash {
            BLOCK_EXTENSION_PROTOCOL_COMMITMENT_MARKER.encode(out);
            self.upgrade_interval.encode(out);
            manifest_hash.encode(out);
        }
    }
}

impl NulsDecode for BlockExtension {
    fn decode(reader: &mut NulsReader<'_>) -> nuls_core::Result<Self> {
        let round_index = u32::decode(reader)?;
        let consensus_member_count = u16::decode(reader)?;
        let round_start_time = u64::decode(reader)?;
        let slot_index_in_round = u16::decode(reader)?;
        let aipow_compute_score = u64::decode(reader)?;
        let aipow_service_multiplier_ppm = u32::decode(reader)?;
        let pbft_commit_vote_count = u16::decode(reader)?;
        let pbft_commit_quorum = u16::decode(reader)?;
        let pbft_validator_set_id = u64::decode(reader)?;
        let main_version = u16::decode(reader)?;
        let block_version = u16::decode(reader)?;
        let upgrade_threshold_ratio = u8::decode(reader)?;
        let upgrade_confirmation_count = u16::decode(reader)?;
        let base_fee_per_byte = u64::decode(reader)?;
        let gas_used = u64::decode(reader)?;
        let seed = decode_optional_array(reader)?;
        let next_seed_hash = decode_optional_array(reader)?;
        let (upgrade_interval, protocol_manifest_hash) =
            if reader.peek_u8() == Some(BLOCK_EXTENSION_PROTOCOL_COMMITMENT_MARKER) {
                let _ = u8::decode(reader)?;
                (u32::decode(reader)?, Some(NulsHash::decode(reader)?))
            } else {
                (0, None)
            };
        Ok(Self {
            round_index,
            consensus_member_count,
            round_start_time,
            slot_index_in_round,
            aipow_compute_score,
            aipow_service_multiplier_ppm,
            pbft_commit_vote_count,
            pbft_commit_quorum,
            pbft_validator_set_id,
            main_version,
            block_version,
            upgrade_interval,
            upgrade_threshold_ratio,
            upgrade_confirmation_count,
            base_fee_per_byte,
            gas_used,
            seed,
            next_seed_hash,
            protocol_manifest_hash,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockHeader {
    pub parent_hash: NulsHash,
    pub merkle_hash: NulsHash,
    pub state_root: NulsHash,
    pub time: u64,
    pub height: u64,
    pub tx_count: u32,
    pub extension: BlockExtension,
    pub signature: Option<SignatureBundle>,
}

impl BlockHeader {
    pub fn serialize_without_signature(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.parent_hash.encode(&mut out);
        self.merkle_hash.encode(&mut out);
        self.state_root.encode(&mut out);
        self.time.encode(&mut out);
        self.height.encode(&mut out);
        self.tx_count.encode(&mut out);
        self.extension.encode(&mut out);
        out
    }

    /// Returns the canonical bounded header encoding covered by the proposer
    /// signature. Signature bytes are deliberately excluded.
    pub fn canonical_unsigned_bytes(&self) -> Vec<u8> {
        self.serialize_without_signature()
    }

    /// Strictly decodes one canonical unsigned header.
    ///
    /// The hard size cap is checked before parsing. Trailing bytes and any
    /// alternative encoding that does not re-serialize byte-for-byte are
    /// rejected. The returned header always has `signature == None`.
    pub fn from_canonical_unsigned_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_UNSIGNED_BLOCK_HEADER_BYTES {
            return Err(BlockError::UnsignedHeaderSizeLimitExceeded {
                actual: bytes.len(),
                max: MAX_UNSIGNED_BLOCK_HEADER_BYTES,
            });
        }
        let mut reader = NulsReader::new(bytes);
        let header = Self::decode_without_signature(&mut reader)?;
        if !reader.is_finished() {
            return Err(BlockError::TrailingBytesAfterUnsignedHeader);
        }
        if header.canonical_unsigned_bytes() != bytes {
            return Err(BlockError::NonCanonicalUnsignedHeader);
        }
        Ok(header)
    }

    pub fn hash(&self) -> NulsHash {
        NulsHash::digest(self.serialize_without_signature())
    }

    /// Returns the canonical, domain-separated message signed by a block proposer.
    pub fn proposer_signing_preimage(&self, context: &BlockSigningContext) -> Vec<u8> {
        let mut preimage = Vec::with_capacity(
            BLOCK_PROPOSER_SIGNING_DOMAIN.len() + 1 + size_of::<u16>() + (NulsHash::LENGTH * 2),
        );
        preimage.extend_from_slice(BLOCK_PROPOSER_SIGNING_DOMAIN);
        BLOCK_PROPOSER_SIGNING_VERSION.encode(&mut preimage);
        context.chain_id.encode(&mut preimage);
        context.genesis_commitment.encode(&mut preimage);
        self.hash().encode(&mut preimage);
        preimage
    }

    /// Signs this header using the production proposer-signature protocol.
    pub fn sign_proposer(
        &mut self,
        context: &BlockSigningContext,
        engine: &impl CryptoEngine,
        keypair: &KeyPair,
    ) -> Result<NulsHash> {
        if self.signature.is_some() {
            return Err(BlockError::AlreadySigned);
        }
        let hash = self.hash();
        let preimage = self.proposer_signing_preimage(context);
        self.signature = Some(
            engine
                .sign(keypair, &preimage)
                .map_err(|err| BlockError::Crypto(err.to_string()))?,
        );
        Ok(hash)
    }

    /// Verifies that the signature belongs to the expected external proposer, then verifies it.
    pub fn verify_proposer_signature(
        &self,
        context: &BlockSigningContext,
        expected_proposer: &Address,
        registry: &CryptoRegistry,
    ) -> Result<()> {
        let signature = self
            .signature
            .as_ref()
            .ok_or(BlockError::MissingSignature)?;
        if expected_proposer.chain_id() != context.chain_id {
            return Err(BlockError::InvalidProposerChainId {
                expected: context.chain_id,
                actual: expected_proposer.chain_id(),
            });
        }
        if expected_proposer.address_type() != AddressType::External {
            return Err(BlockError::InvalidProposerAddressType {
                actual: expected_proposer.address_type(),
            });
        }

        let actual_proposer = Address::from_public_key(
            context.chain_id,
            AddressType::External,
            signature.suite,
            &signature.public_key,
        );
        if actual_proposer != *expected_proposer {
            return Err(BlockError::WrongProposer {
                expected: *expected_proposer,
                actual: actual_proposer,
            });
        }

        registry
            .verify(&self.proposer_signing_preimage(context), signature)
            .map_err(|err| BlockError::Crypto(err.to_string()))
    }

    /// Legacy compatibility API. New consensus code must use [`Self::sign_proposer`].
    ///
    /// This signs only the header hash and does not bind a chain or genesis commitment.
    pub fn sign(&mut self, engine: &impl CryptoEngine, keypair: &KeyPair) -> Result<NulsHash> {
        if self.signature.is_some() {
            return Err(BlockError::AlreadySigned);
        }
        let hash = self.hash();
        self.signature = Some(
            engine
                .sign(keypair, hash.as_bytes())
                .map_err(|err| BlockError::Crypto(err.to_string()))?,
        );
        Ok(hash)
    }

    /// Legacy compatibility API. New consensus code must use
    /// [`Self::verify_proposer_signature`].
    pub fn verify_signature_with_registry(&self, registry: &CryptoRegistry) -> Result<()> {
        let signature = self
            .signature
            .as_ref()
            .ok_or(BlockError::MissingSignature)?;
        registry
            .verify(self.hash().as_bytes(), signature)
            .map_err(|err| BlockError::Crypto(err.to_string()))
    }

    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.serialize_without_signature());
        encode_optional_signature(out, self.signature.as_ref());
    }

    fn decode_without_signature(reader: &mut NulsReader<'_>) -> Result<Self> {
        Ok(Self {
            parent_hash: NulsHash::decode(reader)?,
            merkle_hash: NulsHash::decode(reader)?,
            state_root: NulsHash::decode(reader)?,
            time: u64::decode(reader)?,
            height: u64::decode(reader)?,
            tx_count: u32::decode(reader)?,
            extension: BlockExtension::decode(reader)?,
            signature: None,
        })
    }

    fn decode(reader: &mut NulsReader<'_>) -> Result<Self> {
        let mut header = Self::decode_without_signature(reader)?;
        header.signature = decode_optional_signature(reader)?;
        Ok(header)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        self.encode(&mut bytes);
        bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_BLOCK_ENCODED_BYTES {
            return Err(BlockError::EncodedSizeLimitExceeded {
                actual: bytes.len(),
                max: MAX_BLOCK_ENCODED_BYTES,
            });
        }
        let mut reader = NulsReader::new(bytes);
        let header = Self::decode(&mut reader)?;
        if !reader.is_finished() {
            return Err(BlockError::TrailingBytesAfterHeader);
        }
        Ok(header)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub header: BlockHeader,
    pub transactions: Vec<Transaction>,
}

impl Block {
    pub fn new(
        parent_hash: NulsHash,
        height: u64,
        time: u64,
        transactions: Vec<Transaction>,
        state_root: NulsHash,
        extension: BlockExtension,
    ) -> Self {
        let merkle_hash = calculate_merkle_root(transactions.iter().map(Transaction::hash));
        let tx_count = transactions.len() as u32;
        Self {
            header: BlockHeader {
                parent_hash,
                merkle_hash,
                state_root,
                time,
                height,
                tx_count,
                extension,
                signature: None,
            },
            transactions,
        }
    }

    pub fn hash(&self) -> NulsHash {
        self.header.hash()
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.header.encode(&mut out);
        nuls_core::serialize::write_var_u64(&mut out, self.transactions.len() as u64);
        for transaction in &self.transactions {
            write_var_bytes(&mut out, &transaction.to_bytes());
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_BLOCK_ENCODED_BYTES {
            return Err(BlockError::EncodedSizeLimitExceeded {
                actual: bytes.len(),
                max: MAX_BLOCK_ENCODED_BYTES,
            });
        }
        let mut reader = NulsReader::new(bytes);
        let header = BlockHeader::decode(&mut reader)?;
        let encoded_tx_count = reader.read_var_u64()?;
        if encoded_tx_count > MAX_BLOCK_TRANSACTIONS as u64 {
            return Err(BlockError::TxCountLimitExceeded {
                actual: encoded_tx_count,
                max: MAX_BLOCK_TRANSACTIONS,
            });
        }
        let tx_count = encoded_tx_count as usize;
        if tx_count != header.tx_count as usize {
            return Err(BlockError::TxCountMismatch {
                expected: header.tx_count,
                actual: tx_count,
            });
        }
        let mut transactions = Vec::new();
        transactions
            .try_reserve_exact(tx_count)
            .map_err(|_| BlockError::TransactionAllocationFailed)?;
        for _ in 0..tx_count {
            let bytes = reader.read_var_bytes(16 * 1024 * 1024)?;
            transactions.push(
                Transaction::from_bytes(&bytes)
                    .map_err(|err| BlockError::Crypto(err.to_string()))?,
            );
        }
        if !reader.is_finished() {
            return Err(BlockError::TrailingBytes);
        }
        Ok(Self {
            header,
            transactions,
        })
    }

    pub fn validate_merkle_root(&self) -> Result<()> {
        if self.header.tx_count as usize != self.transactions.len() {
            return Err(BlockError::TxCountMismatch {
                expected: self.header.tx_count,
                actual: self.transactions.len(),
            });
        }

        let computed = calculate_merkle_root(self.transactions.iter().map(Transaction::hash));
        if computed != self.header.merkle_hash {
            return Err(BlockError::MerkleRootMismatch {
                expected: self.header.merkle_hash,
                computed,
            });
        }
        Ok(())
    }
}

pub trait BlockStateExecutor {
    fn execute_block(&self, block: &Block) -> Result<NulsHash>;
}

pub struct BlockValidator<E> {
    executor: E,
}

impl<E> BlockValidator<E>
where
    E: BlockStateExecutor,
{
    pub fn new(executor: E) -> Self {
        Self { executor }
    }

    pub fn validate_state_transition(&self, block: &Block) -> Result<()> {
        let computed = self.executor.execute_block(block)?;
        if computed != block.header.state_root {
            return Err(BlockError::StateRootMismatch {
                expected: block.header.state_root,
                computed,
            });
        }
        Ok(())
    }

    pub fn validate_block(&self, block: &Block) -> Result<()> {
        block.validate_merkle_root()?;
        self.validate_state_transition(block)
    }
}

pub fn calculate_merkle_root(hashes: impl IntoIterator<Item = NulsHash>) -> NulsHash {
    let mut level = hashes
        .into_iter()
        .map(|hash| {
            let mut bytes = hash.into_bytes();
            bytes.reverse();
            bytes
        })
        .collect::<Vec<_>>();

    if level.is_empty() {
        return NulsHash::digest([]);
    }

    while level.len() > 1 {
        if level.len() % 2 == 1 {
            level.push(*level.last().expect("non-empty level"));
        }

        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks_exact(2) {
            let mut bytes = Vec::with_capacity(NulsHash::LENGTH * 2);
            bytes.extend_from_slice(&pair[0]);
            bytes.extend_from_slice(&pair[1]);
            next.push(NulsHash::digest(bytes).into_bytes());
        }
        level = next;
    }

    NulsHash::from_bytes(level[0])
}

fn encode_optional_array<const N: usize>(out: &mut Vec<u8>, value: Option<&[u8; N]>) {
    match value {
        Some(value) => {
            1u8.encode(out);
            out.extend_from_slice(value);
        }
        None => 0u8.encode(out),
    }
}

fn decode_optional_array<const N: usize>(
    reader: &mut NulsReader<'_>,
) -> nuls_core::Result<Option<[u8; N]>> {
    match u8::decode(reader)? {
        0 => Ok(None),
        1 => Ok(Some(reader.read_array()?)),
        _ => Err(CoreError::LengthLimitExceeded { actual: 2, max: 1 }),
    }
}

fn encode_optional_signature(out: &mut Vec<u8>, signature: Option<&SignatureBundle>) {
    match signature {
        Some(signature) => {
            1u8.encode(out);
            signature.encode(out);
        }
        None => 0u8.encode(out),
    }
}

fn decode_optional_signature(reader: &mut NulsReader<'_>) -> Result<Option<SignatureBundle>> {
    match u8::decode(reader)? {
        0 => Ok(None),
        1 => SignatureBundle::decode(reader)
            .map(Some)
            .map_err(|err| BlockError::Crypto(err.to_string())),
        _ => Err(BlockError::Core(CoreError::LengthLimitExceeded {
            actual: 2,
            max: 1,
        })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nuls_core::{Address, AddressType, ChainId, NA_PER_NULS};
    use nuls_crypto::{Ed25519Engine, KeyPair};

    #[derive(Debug, Clone)]
    struct StaticExecutor {
        root: NulsHash,
    }

    impl BlockStateExecutor for StaticExecutor {
        fn execute_block(&self, _block: &Block) -> Result<NulsHash> {
            Ok(self.root)
        }
    }

    fn key(seed: u8) -> KeyPair {
        KeyPair::from_ed25519_seed([seed; 32])
    }

    fn transfer(nonce: u64, amount: u128) -> Transaction {
        let chain_id = ChainId::new(1).unwrap();
        let alice = key(1);
        let bob = key(2);
        Transaction::transfer(
            chain_id,
            alice.address(chain_id),
            bob.address(chain_id),
            amount,
            nonce,
            1_700_000_000 + nonce,
        )
    }

    fn signing_context(chain_id: ChainId) -> BlockSigningContext {
        BlockSigningContext::new(chain_id, NulsHash::digest(b"mainnet-genesis"))
    }

    fn sample_block() -> Block {
        Block::new(
            NulsHash::digest(b"parent"),
            1,
            1_700_000_010,
            vec![transfer(0, NA_PER_NULS)],
            NulsHash::digest(b"state"),
            BlockExtension::default(),
        )
    }

    #[test]
    fn proposer_signing_preimage_binds_domain_version_chain_genesis_and_header_hash() {
        let chain_id = ChainId::new(0x1234).unwrap();
        let context = signing_context(chain_id);
        let block = sample_block();

        let preimage = block.header.proposer_signing_preimage(&context);
        let mut expected = Vec::new();
        expected.extend_from_slice(b"NULS-MARS-BLOCK-PROPOSER");
        expected.push(1);
        expected.extend_from_slice(&chain_id.get().to_le_bytes());
        expected.extend_from_slice(context.genesis_commitment.as_bytes());
        expected.extend_from_slice(block.header.hash().as_bytes());
        assert_eq!(preimage, expected);

        let other_chain = signing_context(ChainId::new(0x1235).unwrap());
        assert_ne!(
            block.header.proposer_signing_preimage(&other_chain),
            preimage
        );

        let other_genesis = BlockSigningContext::new(chain_id, NulsHash::digest(b"other-genesis"));
        assert_ne!(
            block.header.proposer_signing_preimage(&other_genesis),
            preimage
        );

        let mut changed_header = block.header.clone();
        changed_header.height += 1;
        assert_ne!(changed_header.proposer_signing_preimage(&context), preimage);
    }

    #[test]
    fn proposer_signature_rejects_missing_signature() {
        let chain_id = ChainId::new(1).unwrap();
        let context = signing_context(chain_id);
        let block = sample_block();

        assert_eq!(
            block
                .header
                .verify_proposer_signature(
                    &context,
                    &key(9).address(chain_id),
                    &CryptoRegistry::new(),
                )
                .unwrap_err(),
            BlockError::MissingSignature
        );
    }

    #[test]
    fn proposer_signature_rejects_wrong_expected_packer_address() {
        let chain_id = ChainId::new(1).unwrap();
        let context = signing_context(chain_id);
        let engine = Ed25519Engine;
        let signer = key(9);
        let expected = key(10).address(chain_id);
        let actual = signer.address(chain_id);
        let mut block = sample_block();
        block
            .header
            .sign_proposer(&context, &engine, &signer)
            .unwrap();

        assert_eq!(
            block
                .header
                .verify_proposer_signature(&context, &expected, &CryptoRegistry::new())
                .unwrap_err(),
            BlockError::WrongProposer { expected, actual }
        );

        let contract_address = Address::from_public_key(
            chain_id,
            AddressType::Contract,
            signer.suite(),
            signer.public_key(),
        );
        assert_eq!(
            block
                .header
                .verify_proposer_signature(&context, &contract_address, &CryptoRegistry::new())
                .unwrap_err(),
            BlockError::InvalidProposerAddressType {
                actual: AddressType::Contract,
            }
        );
    }

    #[test]
    fn proposer_signature_rejects_tampered_signature() {
        let chain_id = ChainId::new(1).unwrap();
        let context = signing_context(chain_id);
        let engine = Ed25519Engine;
        let signer = key(9);
        let expected = signer.address(chain_id);
        let mut block = sample_block();
        block
            .header
            .sign_proposer(&context, &engine, &signer)
            .unwrap();
        block
            .header
            .verify_proposer_signature(&context, &expected, &CryptoRegistry::new())
            .unwrap();

        block.header.signature.as_mut().unwrap().signature[0] ^= 0x01;

        assert!(matches!(
            block
                .header
                .verify_proposer_signature(&context, &expected, &CryptoRegistry::new()),
            Err(BlockError::Crypto(_))
        ));
    }

    #[test]
    fn merkle_root_is_stable_for_empty_single_and_odd_levels() {
        let empty = calculate_merkle_root([]);
        assert_eq!(empty, NulsHash::digest([]));

        let one = transfer(0, NA_PER_NULS).hash();
        assert_eq!(
            calculate_merkle_root([one]),
            NulsHash::from_bytes({
                let mut bytes = one.into_bytes();
                bytes.reverse();
                bytes
            })
        );

        let odd = calculate_merkle_root([
            transfer(0, NA_PER_NULS).hash(),
            transfer(1, 2 * NA_PER_NULS).hash(),
            transfer(2, 3 * NA_PER_NULS).hash(),
        ]);
        let odd_again = calculate_merkle_root([
            transfer(0, NA_PER_NULS).hash(),
            transfer(1, 2 * NA_PER_NULS).hash(),
            transfer(2, 3 * NA_PER_NULS).hash(),
        ]);
        assert_eq!(odd, odd_again);
    }

    #[test]
    fn block_new_fills_tx_count_and_merkle_root() {
        let transactions = vec![transfer(0, NA_PER_NULS), transfer(1, 2 * NA_PER_NULS)];
        let expected_root = calculate_merkle_root(transactions.iter().map(Transaction::hash));
        let block = Block::new(
            NulsHash::digest(b"parent"),
            1,
            1_700_000_010,
            transactions,
            NulsHash::digest(b"state"),
            BlockExtension::default(),
        );

        assert_eq!(block.header.tx_count, 2);
        assert_eq!(block.header.merkle_hash, expected_root);
        block.validate_merkle_root().unwrap();
    }

    #[test]
    fn merkle_validation_detects_mutation_and_count_mismatch() {
        let mut block = Block::new(
            NulsHash::digest(b"parent"),
            1,
            1_700_000_010,
            vec![transfer(0, NA_PER_NULS)],
            NulsHash::digest(b"state"),
            BlockExtension::default(),
        );
        block.transactions.push(transfer(1, NA_PER_NULS));

        assert!(matches!(
            block.validate_merkle_root().unwrap_err(),
            BlockError::TxCountMismatch { .. }
        ));

        block.header.tx_count = 2;
        assert!(matches!(
            block.validate_merkle_root().unwrap_err(),
            BlockError::MerkleRootMismatch { .. }
        ));
    }

    #[test]
    fn block_header_hash_excludes_signature() {
        let engine = Ed25519Engine;
        let signer = key(9);
        let mut block = Block::new(
            NulsHash::digest(b"parent"),
            1,
            1_700_000_010,
            vec![transfer(0, NA_PER_NULS)],
            NulsHash::digest(b"state"),
            BlockExtension::default(),
        );
        let hash_before = block.hash();

        block.header.sign(&engine, &signer).unwrap();

        assert_eq!(block.hash(), hash_before);
        block
            .header
            .verify_signature_with_registry(&CryptoRegistry::new())
            .unwrap();
    }

    #[test]
    fn canonical_unsigned_header_round_trips_and_rejects_trailing_or_oversized_input() {
        let mut header = sample_block().header;
        header.extension.seed = Some([7; 32]);
        header.extension.next_seed_hash = Some([8; 8]);
        let canonical = header.canonical_unsigned_bytes();
        assert!(canonical.len() <= MAX_UNSIGNED_BLOCK_HEADER_BYTES);

        let decoded = BlockHeader::from_canonical_unsigned_bytes(&canonical).unwrap();
        assert_eq!(decoded, header);
        assert_eq!(decoded.canonical_unsigned_bytes(), canonical);

        let mut trailing = sample_block().header.canonical_unsigned_bytes();
        trailing.push(0);
        assert_eq!(
            BlockHeader::from_canonical_unsigned_bytes(&trailing).unwrap_err(),
            BlockError::TrailingBytesAfterUnsignedHeader
        );

        let oversized = vec![0; MAX_UNSIGNED_BLOCK_HEADER_BYTES + 1];
        assert_eq!(
            BlockHeader::from_canonical_unsigned_bytes(&oversized).unwrap_err(),
            BlockError::UnsignedHeaderSizeLimitExceeded {
                actual: MAX_UNSIGNED_BLOCK_HEADER_BYTES + 1,
                max: MAX_UNSIGNED_BLOCK_HEADER_BYTES,
            }
        );
    }

    #[test]
    fn block_round_trips_through_protocol_bytes() {
        let engine = Ed25519Engine;
        let signer = key(9);
        let mut block = Block::new(
            NulsHash::digest(b"parent"),
            3,
            1_700_000_010,
            vec![transfer(0, NA_PER_NULS), transfer(1, 2 * NA_PER_NULS)],
            NulsHash::digest(b"state"),
            BlockExtension {
                round_index: 1,
                consensus_member_count: 4,
                round_start_time: 1_700_000_000,
                slot_index_in_round: 2,
                aipow_compute_score: 10_000,
                aipow_service_multiplier_ppm: 1_000_000,
                pbft_commit_vote_count: 3,
                pbft_commit_quorum: 3,
                pbft_validator_set_id: 42,
                main_version: 1,
                block_version: 1,
                upgrade_interval: 100,
                upgrade_threshold_ratio: 80,
                upgrade_confirmation_count: 10,
                base_fee_per_byte: 3,
                gas_used: 2048,
                seed: Some([7; 32]),
                next_seed_hash: Some([8; 8]),
                protocol_manifest_hash: Some(NulsHash::digest(b"protocol-profile")),
            },
        );
        block.header.sign(&engine, &signer).unwrap();

        let decoded = Block::from_bytes(&block.to_bytes()).unwrap();

        assert_eq!(decoded, block);
        decoded.validate_merkle_root().unwrap();
    }

    #[test]
    fn block_decode_rejects_unbounded_or_header_mismatched_transaction_count_before_allocation() {
        let block = Block::new(
            NulsHash::digest(b"parent"),
            3,
            1_700_000_010,
            Vec::new(),
            NulsHash::digest(b"state"),
            BlockExtension::default(),
        );
        let mut oversized = block.to_bytes();
        oversized.pop();
        nuls_core::serialize::write_var_u64(&mut oversized, (MAX_BLOCK_TRANSACTIONS as u64) + 1);
        assert_eq!(
            Block::from_bytes(&oversized).unwrap_err(),
            BlockError::TxCountLimitExceeded {
                actual: (MAX_BLOCK_TRANSACTIONS as u64) + 1,
                max: MAX_BLOCK_TRANSACTIONS,
            }
        );

        let mut mismatched = block.to_bytes();
        *mismatched.last_mut().unwrap() = 1;
        assert_eq!(
            Block::from_bytes(&mismatched).unwrap_err(),
            BlockError::TxCountMismatch {
                expected: 0,
                actual: 1,
            }
        );
    }

    #[test]
    fn block_decode_rejects_encoded_payload_above_consensus_cap() {
        let oversized = vec![0_u8; MAX_BLOCK_ENCODED_BYTES + 1];
        assert_eq!(
            Block::from_bytes(&oversized).unwrap_err(),
            BlockError::EncodedSizeLimitExceeded {
                actual: MAX_BLOCK_ENCODED_BYTES + 1,
                max: MAX_BLOCK_ENCODED_BYTES,
            }
        );
    }

    #[test]
    fn validator_compares_computed_state_root_to_header_root() {
        let expected = NulsHash::digest(b"state");
        let block = Block::new(
            NulsHash::digest(b"parent"),
            1,
            1_700_000_010,
            vec![transfer(0, NA_PER_NULS)],
            expected,
            BlockExtension::default(),
        );
        BlockValidator::new(StaticExecutor { root: expected })
            .validate_block(&block)
            .unwrap();

        let err = BlockValidator::new(StaticExecutor {
            root: NulsHash::digest(b"other"),
        })
        .validate_state_transition(&block)
        .unwrap_err();
        assert!(matches!(err, BlockError::StateRootMismatch { .. }));
    }
}
