//! Authenticated post-quantum peer transport (Noise XX bootstrap + ML-DSA-87
//! identity + ephemeral bidirectional ML-KEM-1024 record protection).
//!
//! This module owns the production P2P transport core. `NodeRuntime` uses it
//! whenever an authenticated transport identity is configured; production node
//! startup requires that identity and rejects the identity-free plaintext path.
//! Implementation admission does not replace independent release security review.
//!
//! # Threat model
//!
//! - A passive network observer must not learn payload bytes (confidentiality)
//!   and must not be able to forge or modify them (AEAD authentication).
//! - An active attacker must not be able to roll back the chain/genesis
//!   context, downgrade the negotiated protocol version, or replace the
//!   authenticated peer identity.
//! - The Noise static X25519 key bound into the transcript must be linked
//!   to the stable ML-DSA-87 application identity (`PeerId`); a replayed
//!   identity proof signed for a different static key must be rejected.
//! - Plaintext bytes after the TCP handshake must be refused — only Noise
//!   XX handshake messages may flow over a fresh socket.
//!
//! # Handshake
//!
//! 1. Both sides load a [`TransportContext`] (magic, chain_id, genesis_hash,
//!    protocol floor / current version, transport version) and use its
//!    canonical byte encoding as the Noise prologue.
//! 2. They run `Noise_XX_25519_ChaChaPoly_SHA256` with locally generated
//!    X25519 static keypairs. XX is mandatory: inbound peers are unknown so
//!    neither side pre-possesses the other static key.
//! 3. After the handshake each side generates a fresh ML-KEM-1024 keypair and
//!    encrypts a single [`PqIdentityProof`] under the transport. The proof
//!    signs the **local** Noise static key and fresh KEM public key, so a peer
//!    cannot substitute either after the transcript completes.
//! 4. The peer authenticates the proof against its [`SecurePeerStream::remote_static_public`]
//!    field and uses the embedded ML-DSA-87 public key to derive the verified
//!    `PeerId`. A mismatch aborts the channel. ML-KEM secrets are never
//!    persisted, providing post-quantum forward secrecy for recorded frames.
//!
//! # Framing
//!
//! After the identity-proof bootstrap, every application payload is framed
//! as a length-prefixed AEAD message:
//!
//! ```text
//! [cipher_len: u32 BE] [ciphertext: cipher_len bytes]
//! ```
//!
//! `cipher_len` is bounded by [`MAX_FRAME_CIPHERTEXT_LEN`] (the Noise
//! `MAXMSGLEN` of 65535) and checked **before** allocating the ciphertext
//! buffer. Reading EOF cleanly returns `Ok(None)`; an unexpected EOF
//! mid-frame returns [`SecureTransportError::TruncatedFrame`]. Application
//! payloads above 65519 bytes are chunked across frames by T03.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Instant;

use crate::deadline_io::{operation_deadline, DeadlineTcpStream};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use curve25519_dalek::montgomery::MontgomeryPoint;
use nuls_core::{CryptoSuite, NulsHash};
use nuls_crypto::{
    CryptoRegistry, KemCiphertext, KemPublicKey, KeyPair, SharedSecret, SignatureBundle,
};
use sha3::{Digest, Sha3_512};
use snow::params::NoiseParams;
use snow::{Builder, HandshakeState, TransportState as SnowTransport};
use thiserror::Error;
use zeroize::Zeroize;

use crate::{NetworkError, PeerId, DEFAULT_MAGIC_NUMBER, DEFAULT_PROTOCOL_VERSION};

/// Transport-version constant for the ML-DSA-87 / ML-KEM-1024 protected wire
/// format. Bumped on every wire-incompatible security change.
pub const SECURE_TRANSPORT_VERSION: u32 = 3;
/// Length-prefix size (4 bytes, big endian) used for every encrypted frame.
pub const FRAME_LENGTH_PREFIX: usize = 4;
/// Hard cap on a single Noise transport message per the Noise Protocol spec.
const NOISE_MAX_MESSAGE_LEN: usize = 65535;
/// Maximum number of bytes the wire-level length prefix may advertise.
///
/// The Noise spec caps a single transport message at 65535 bytes
/// (`MAXMSGLEN`); the AEAD tag is 16 bytes, so a single frame can carry at
/// most `65535 - 16 = 65519` plaintext bytes. [`crate::MAX_PAYLOAD_SIZE`]
/// remains the application-level cap and is enforced by chunking across
/// frames in the higher-layer message codec (T03).
/// An ML-KEM-protected record wraps a Noise ciphertext with one additional
/// 16-byte AEAD tag.
pub const MAX_FRAME_CIPHERTEXT_LEN: u32 = (NOISE_MAX_MESSAGE_LEN + 16) as u32;
/// Maximum plaintext payload per AEAD frame. Kept slightly below the
/// ciphertext cap so the 16-byte Poly1305 tag fits under the same wire
/// budget.
pub const MAX_FRAME_PLAINTEXT_LEN: u32 = (NOISE_MAX_MESSAGE_LEN - 16) as u32;

/// Required fixed length of a Noise_XX_25519_ChaChaPoly_SHA256 static public key.
pub const NOISE_STATIC_PUBLIC_KEY_LEN: usize = 32;
/// Required fixed length of a Noise_XX_25519_ChaChaPoly_SHA256 static private key.
pub const NOISE_STATIC_PRIVATE_KEY_LEN: usize = 32;
pub const MAX_IDENTITY_PROOF_BYTES: usize = 16 * 1024;
pub const MAX_KEM_EXCHANGE_BYTES: usize = 4 * 1024;
/// Deterministic per-direction rekey cadence. Both peers advance the same
/// direction counter after each successfully authenticated frame.
pub const REKEY_INTERVAL_FRAMES: u64 = 1 << 20;

/// Snow resolver name for X25519 + ChaCha20-Poly1305 + SHA-256. The default
/// resolver in `snow` 0.9 uses pure-Rust crypto (curve25519-dalek,
/// chacha20poly1305) and matches the workspace's pure-Rust dependency
/// policy. We keep this string central so a future swap to a different
/// pattern is a one-line change.
const NOISE_PATTERN: &str = "Noise_XX_25519_ChaChaPoly_SHA256";
const PQ_IDENTITY_MAGIC: [u8; 8] = *b"NMPQID3\0";
const PQ_KEM_MAGIC: [u8; 8] = *b"NMPQKM3\0";
const PQ_IDENTITY_DOMAIN: &[u8] = b"NULS-MARS-PQ-TRANSPORT-IDENTITY-V3";
const PQ_RECORD_KEY_DOMAIN: &[u8] = b"NULS-MARS-PQ-TRANSPORT-RECORD-V3";

/// Versioned, deterministic binding for a chain deployment. The prologue is
/// derived from this struct and is mixed into the Noise key schedule before
/// any DH exchange happens, so a peer on the wrong chain cannot reach the
/// application-identity stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportContext {
    pub magic_number: u32,
    pub chain_id: u16,
    pub genesis_hash: NulsHash,
    pub min_protocol_version: u32,
    pub current_protocol_version: u32,
    pub transport_version: u32,
}

impl TransportContext {
    pub const fn new(
        magic_number: u32,
        chain_id: u16,
        genesis_hash: NulsHash,
        min_protocol_version: u32,
        current_protocol_version: u32,
        transport_version: u32,
    ) -> Self {
        Self {
            magic_number,
            chain_id,
            genesis_hash,
            min_protocol_version,
            current_protocol_version,
            transport_version,
        }
    }

    /// Convenience constructor that pins the mainnet defaults used by the
    /// rest of `nuls-network`.
    pub const fn mainnet(chain_id: u16, genesis_hash: NulsHash) -> Self {
        Self::new(
            DEFAULT_MAGIC_NUMBER,
            chain_id,
            genesis_hash,
            DEFAULT_PROTOCOL_VERSION,
            DEFAULT_PROTOCOL_VERSION,
            SECURE_TRANSPORT_VERSION,
        )
    }

    /// Bytes mixed into the Noise prologue. Both peers must agree byte-for-byte
    /// or the Noise transcript diverges and the handshake fails. The encoding
    /// is versioned by prefixing the magic with a literal tag so a future
    /// transport change can vary the prologue deterministically.
    pub fn prologue_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + 4 + 2 + NulsHash::LENGTH + 4 + 4 + 4);
        out.extend_from_slice(b"NMSP-1\0\0");
        out.extend_from_slice(&self.magic_number.to_be_bytes());
        out.extend_from_slice(&self.chain_id.to_be_bytes());
        out.extend_from_slice(self.genesis_hash.as_bytes());
        out.extend_from_slice(&self.min_protocol_version.to_be_bytes());
        out.extend_from_slice(&self.current_protocol_version.to_be_bytes());
        out.extend_from_slice(&self.transport_version.to_be_bytes());
        out
    }
}

/// Side of a Noise XX handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeRole {
    Initiator,
    Responder,
}

/// Locally generated Noise static keypair. The private half is zeroized on
/// drop. Callers that need to persist the key should serialize through the
/// explicit accessor and persist into a zeroizing store. T02 owns the
/// longer-lived transport identity lifecycle; this struct only owns the
/// fresh keypair generation path used by S01/T01.
#[derive(Clone)]
pub struct NoiseStaticKeypair {
    private: [u8; NOISE_STATIC_PRIVATE_KEY_LEN],
    public: [u8; NOISE_STATIC_PUBLIC_KEY_LEN],
}

impl NoiseStaticKeypair {
    pub fn generate() -> Result<Self> {
        let params: NoiseParams = NOISE_PATTERN
            .parse()
            .map_err(|e: snow::Error| SecureTransportError::NoiseConfig(e.to_string()))?;
        let builder = Builder::new(params);
        let keypair = builder
            .generate_keypair()
            .map_err(|e| SecureTransportError::Noise(e.to_string()))?;
        if keypair.private.len() != NOISE_STATIC_PRIVATE_KEY_LEN
            || keypair.public.len() != NOISE_STATIC_PUBLIC_KEY_LEN
        {
            return Err(SecureTransportError::Noise(format!(
                "unexpected keypair shape: private={}, public={}",
                keypair.private.len(),
                keypair.public.len()
            )));
        }
        let mut private = [0u8; NOISE_STATIC_PRIVATE_KEY_LEN];
        let mut public = [0u8; NOISE_STATIC_PUBLIC_KEY_LEN];
        private.copy_from_slice(&keypair.private);
        public.copy_from_slice(&keypair.public);
        Ok(Self { private, public })
    }

    pub fn from_private_key(private: [u8; NOISE_STATIC_PRIVATE_KEY_LEN]) -> Self {
        let public = MontgomeryPoint::mul_base_clamped(private).to_bytes();
        Self { private, public }
    }

    pub fn private_key(&self) -> &[u8; NOISE_STATIC_PRIVATE_KEY_LEN] {
        &self.private
    }

    pub fn public_key(&self) -> &[u8; NOISE_STATIC_PUBLIC_KEY_LEN] {
        &self.public
    }
}

/// Stable ML-DSA-87 application identity and an inner Noise static key. The
/// X25519 key is a bootstrap/DoS-resistance mechanism only: application
/// records are protected with fresh bidirectional ML-KEM-1024 secrets made
/// during every connection handshake.
#[derive(Clone)]
pub struct TransportIdentity {
    application_keypair: Arc<KeyPair>,
    noise_static_keypair: NoiseStaticKeypair,
    peer_id: PeerId,
}

impl TransportIdentity {
    pub fn new(
        application_keypair: KeyPair,
        noise_static_keypair: NoiseStaticKeypair,
    ) -> Result<Self> {
        if application_keypair.suite() != CryptoSuite::PqHigh {
            return Err(SecureTransportError::IdentityProofRejected(
                "transport identity requires an ML-DSA-87 identity key".to_owned(),
            ));
        }
        let registry = CryptoRegistry::new();
        if application_keypair.public_key().len()
            != registry.public_key_size(CryptoSuite::PqHigh)?
        {
            return Err(SecureTransportError::IdentityProofRejected(
                "ML-DSA-87 identity key has an invalid length".to_owned(),
            ));
        }
        let peer_id = PeerId::from_public_key(application_keypair.public_key());
        Ok(Self {
            application_keypair: Arc::new(application_keypair),
            noise_static_keypair,
            peer_id,
        })
    }

    pub fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    pub fn application_keypair(&self) -> &KeyPair {
        self.application_keypair.as_ref()
    }

    pub fn noise_static_keypair(&self) -> &NoiseStaticKeypair {
        &self.noise_static_keypair
    }
}

impl std::fmt::Debug for TransportIdentity {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TransportIdentity")
            .field("peer_id", &self.peer_id)
            .field(
                "noise_static_public",
                self.noise_static_keypair.public_key(),
            )
            .finish_non_exhaustive()
    }
}

impl Drop for NoiseStaticKeypair {
    fn drop(&mut self) {
        self.private.zeroize();
        self.public.zeroize();
    }
}

impl std::fmt::Debug for NoiseStaticKeypair {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let hex_chars = b"0123456789abcdef";
        let mut hex = [0u8; NOISE_STATIC_PUBLIC_KEY_LEN * 2];
        for (idx, byte) in self.public.iter().enumerate() {
            hex[idx * 2] = hex_chars[(byte >> 4) as usize];
            hex[idx * 2 + 1] = hex_chars[(byte & 0x0f) as usize];
        }
        let hex_str = std::str::from_utf8(&hex).unwrap_or("<invalid hex>");
        formatter
            .debug_struct("NoiseStaticKeypair")
            .field("public", &hex_str)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SecureTransportError {
    #[error("transport context mismatch: expected {expected:?}, got {actual:?}")]
    ContextMismatch {
        expected: TransportContext,
        actual: TransportContext,
    },
    #[error("noise protocol configuration error: {0}")]
    NoiseConfig(String),
    #[error("noise protocol error: {0}")]
    Noise(String),
    #[error("identity proof rejected: {0}")]
    IdentityProofRejected(String),
    #[error("ciphertext length {actual} exceeds maximum {max}")]
    FrameTooLarge { actual: usize, max: u32 },
    #[error("ciphertext length prefix malformed")]
    FrameLengthMalformed,
    #[error("frame truncated: expected {expected} bytes, got {actual} bytes")]
    TruncatedFrame { expected: usize, actual: usize },
    #[error("secure record length {actual} exceeds maximum {max}")]
    RecordTooLarge { actual: usize, max: usize },
    #[error("secure record framing is malformed: {0}")]
    RecordMalformed(String),
    #[error("plaintext byte received on encrypted channel")]
    PlaintextRejected,
    #[error("i/o error: {0}")]
    Io(String),
    #[error("network codec error: {0}")]
    Network(#[from] NetworkError),
}

impl From<std::io::Error> for SecureTransportError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

impl From<snow::Error> for SecureTransportError {
    fn from(error: snow::Error) -> Self {
        Self::Noise(error.to_string())
    }
}

impl From<nuls_crypto::CryptoError> for SecureTransportError {
    fn from(error: nuls_crypto::CryptoError) -> Self {
        Self::IdentityProofRejected(error.to_string())
    }
}

pub type Result<T> = std::result::Result<T, SecureTransportError>;

/// ML-DSA-87 proof binding an ML-KEM-1024 public key and the currently
/// authenticated inner Noise static key to a chain-specific transport
/// context. The signature bundle is variable-length because ML-DSA-87 is
/// deliberately not squeezed into a legacy fixed-width identity field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqIdentityProof {
    pub noise_static_public: [u8; NOISE_STATIC_PUBLIC_KEY_LEN],
    pub kem_public_key: KemPublicKey,
    pub signature: SignatureBundle,
}

impl PqIdentityProof {
    fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(
            PQ_IDENTITY_MAGIC.len()
                + NOISE_STATIC_PUBLIC_KEY_LEN
                + 1
                + 2
                + self.kem_public_key.bytes.len()
                + 1
                + 2
                + 2
                + self.signature.public_key.len()
                + self.signature.signature.len(),
        );
        bytes.extend_from_slice(&PQ_IDENTITY_MAGIC);
        bytes.extend_from_slice(&self.noise_static_public);
        bytes.push(self.kem_public_key.suite.id());
        bytes.extend_from_slice(&(self.kem_public_key.bytes.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&self.kem_public_key.bytes);
        bytes.push(self.signature.suite.id());
        bytes.extend_from_slice(&(self.signature.public_key.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&(self.signature.signature.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&self.signature.public_key);
        bytes.extend_from_slice(&self.signature.signature);
        bytes
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_IDENTITY_PROOF_BYTES {
            return Err(SecureTransportError::IdentityProofRejected(format!(
                "PQ identity proof exceeds {MAX_IDENTITY_PROOF_BYTES} bytes"
            )));
        }
        let mut reader = PqWireReader::new(bytes);
        if reader.array::<8>()? != PQ_IDENTITY_MAGIC {
            return Err(SecureTransportError::IdentityProofRejected(
                "invalid PQ identity proof magic".to_owned(),
            ));
        }
        let noise_static_public = reader.array()?;
        let kem_suite = CryptoSuite::try_from(reader.u8()?)
            .map_err(|error| SecureTransportError::IdentityProofRejected(error.to_string()))?;
        let kem_public_key_length = reader.u16()? as usize;
        let kem_public_key = KemPublicKey {
            suite: kem_suite,
            bytes: reader.bytes(kem_public_key_length)?.to_vec(),
        };
        let signature_suite = CryptoSuite::try_from(reader.u8()?)
            .map_err(|error| SecureTransportError::IdentityProofRejected(error.to_string()))?;
        let public_key_length = reader.u16()? as usize;
        let signature_length = reader.u16()? as usize;
        let signature = SignatureBundle {
            suite: signature_suite,
            public_key: reader.bytes(public_key_length)?.to_vec(),
            signature: reader.bytes(signature_length)?.to_vec(),
        };
        reader.finish()?;
        Ok(Self {
            noise_static_public,
            kem_public_key,
            signature,
        })
    }
}

fn pq_identity_signing_preimage(
    context: TransportContext,
    noise_static_public: &[u8; NOISE_STATIC_PUBLIC_KEY_LEN],
    kem_public_key: &KemPublicKey,
) -> Vec<u8> {
    let prologue = context.prologue_bytes();
    let mut bytes = Vec::with_capacity(
        PQ_IDENTITY_DOMAIN.len()
            + prologue.len()
            + noise_static_public.len()
            + 1
            + 2
            + kem_public_key.bytes.len(),
    );
    bytes.extend_from_slice(PQ_IDENTITY_DOMAIN);
    bytes.extend_from_slice(&prologue);
    bytes.extend_from_slice(noise_static_public);
    bytes.push(kem_public_key.suite.id());
    bytes.extend_from_slice(&(kem_public_key.bytes.len() as u16).to_be_bytes());
    bytes.extend_from_slice(&kem_public_key.bytes);
    bytes
}

fn encode_kem_ciphertext(ciphertext: &KemCiphertext) -> Result<Vec<u8>> {
    if ciphertext.suite != CryptoSuite::PqHigh || ciphertext.bytes.len() > MAX_KEM_EXCHANGE_BYTES {
        return Err(SecureTransportError::IdentityProofRejected(
            "invalid ML-KEM-1024 ciphertext for transport".to_owned(),
        ));
    }
    let mut bytes = Vec::with_capacity(PQ_KEM_MAGIC.len() + 1 + 2 + ciphertext.bytes.len());
    bytes.extend_from_slice(&PQ_KEM_MAGIC);
    bytes.push(ciphertext.suite.id());
    bytes.extend_from_slice(&(ciphertext.bytes.len() as u16).to_be_bytes());
    bytes.extend_from_slice(&ciphertext.bytes);
    Ok(bytes)
}

fn decode_kem_ciphertext(bytes: &[u8]) -> Result<KemCiphertext> {
    if bytes.len() > MAX_KEM_EXCHANGE_BYTES {
        return Err(SecureTransportError::IdentityProofRejected(
            "ML-KEM-1024 exchange frame is too large".to_owned(),
        ));
    }
    let mut reader = PqWireReader::new(bytes);
    if reader.array::<8>()? != PQ_KEM_MAGIC {
        return Err(SecureTransportError::IdentityProofRejected(
            "invalid ML-KEM-1024 exchange magic".to_owned(),
        ));
    }
    let suite = CryptoSuite::try_from(reader.u8()?)
        .map_err(|error| SecureTransportError::IdentityProofRejected(error.to_string()))?;
    let length = reader.u16()? as usize;
    let ciphertext = KemCiphertext {
        suite,
        bytes: reader.bytes(length)?.to_vec(),
    };
    reader.finish()?;
    if ciphertext.suite != CryptoSuite::PqHigh {
        return Err(SecureTransportError::IdentityProofRejected(
            "transport requires ML-KEM-1024".to_owned(),
        ));
    }
    Ok(ciphertext)
}

struct PqWireReader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> PqWireReader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn bytes(&mut self, length: usize) -> Result<&'a [u8]> {
        let end = self.offset.checked_add(length).ok_or_else(|| {
            SecureTransportError::IdentityProofRejected("PQ wire offset overflow".to_owned())
        })?;
        let value = self.bytes.get(self.offset..end).ok_or_else(|| {
            SecureTransportError::IdentityProofRejected("truncated PQ transport frame".to_owned())
        })?;
        self.offset = end;
        Ok(value)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.bytes(N)?.try_into().map_err(|_| {
            SecureTransportError::IdentityProofRejected("invalid PQ transport array".to_owned())
        })
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }

    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    fn finish(&self) -> Result<()> {
        if self.offset != self.bytes.len() {
            return Err(SecureTransportError::IdentityProofRejected(
                "trailing bytes in PQ transport frame".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Endpoint-side state for a Noise XX handshake. Wraps `snow::HandshakeState`
/// plus the configured prologue and identity material so the typed-error
/// surface stays narrow.
pub struct HandshakeDriver {
    role: HandshakeRole,
    context: TransportContext,
    noise: HandshakeState,
    local_static_public: [u8; NOISE_STATIC_PUBLIC_KEY_LEN],
}

impl HandshakeDriver {
    pub fn initiator(context: TransportContext, static_key: &NoiseStaticKeypair) -> Result<Self> {
        let params: NoiseParams = NOISE_PATTERN
            .parse()
            .map_err(|e: snow::Error| SecureTransportError::NoiseConfig(e.to_string()))?;
        let prologue = context.prologue_bytes();
        let builder = Builder::new(params)
            .prologue(&prologue)
            .local_private_key(static_key.private_key());
        let noise = builder
            .build_initiator()
            .map_err(|e| SecureTransportError::Noise(e.to_string()))?;
        Ok(Self {
            role: HandshakeRole::Initiator,
            context,
            noise,
            local_static_public: *static_key.public_key(),
        })
    }

    pub fn responder(context: TransportContext, static_key: &NoiseStaticKeypair) -> Result<Self> {
        let params: NoiseParams = NOISE_PATTERN
            .parse()
            .map_err(|e: snow::Error| SecureTransportError::NoiseConfig(e.to_string()))?;
        let prologue = context.prologue_bytes();
        let builder = Builder::new(params)
            .prologue(&prologue)
            .local_private_key(static_key.private_key());
        let noise = builder
            .build_responder()
            .map_err(|e| SecureTransportError::Noise(e.to_string()))?;
        Ok(Self {
            role: HandshakeRole::Responder,
            context,
            noise,
            local_static_public: *static_key.public_key(),
        })
    }

    pub fn role(&self) -> HandshakeRole {
        self.role
    }

    pub fn local_static_public(&self) -> &[u8; NOISE_STATIC_PUBLIC_KEY_LEN] {
        &self.local_static_public
    }

    /// Write the next handshake message into `out`. Returns the number of
    /// bytes written. Empty payload is correct for the canonical XX
    /// handshake; the responder writes a 96-byte token (e + s + payload +
    /// tag) and the initiator finishes with the s message.
    pub fn write_message(&mut self, payload: &[u8], out: &mut [u8]) -> Result<usize> {
        self.noise
            .write_message(payload, out)
            .map_err(|e| SecureTransportError::Noise(e.to_string()))
    }

    /// Read the next handshake message into `payload`. Returns the number
    /// of payload bytes produced.
    pub fn read_message(&mut self, message: &[u8], payload: &mut [u8]) -> Result<usize> {
        self.noise
            .read_message(message, payload)
            .map_err(|e| SecureTransportError::Noise(e.to_string()))
    }

    pub fn is_finished(&self) -> bool {
        self.noise.is_handshake_finished()
    }

    /// Finalise the handshake. Returns a [`SecurePeerStream`] ready for
    /// framed encrypted reads/writes.
    pub fn finish(self) -> Result<SecurePeerStream> {
        let transport = self
            .noise
            .into_transport_mode()
            .map_err(|e| SecureTransportError::Noise(e.to_string()))?;
        let remote_static = transport
            .get_remote_static()
            .ok_or_else(|| SecureTransportError::Noise("missing remote static key".into()))?;
        if remote_static.len() != NOISE_STATIC_PUBLIC_KEY_LEN {
            return Err(SecureTransportError::Noise(format!(
                "remote static len {}",
                remote_static.len()
            )));
        }
        let mut remote_static_key = [0u8; NOISE_STATIC_PUBLIC_KEY_LEN];
        remote_static_key.copy_from_slice(remote_static);
        Ok(SecurePeerStream {
            context: self.context,
            role: self.role,
            local_static_public: self.local_static_public,
            remote_static_public: remote_static_key,
            transport,
            sent_frame_count: 0,
            received_frame_count: 0,
            pq_records: None,
        })
    }
}

/// An authenticated, encrypted P2P stream. Implements bounded length-prefixed
/// framing and clean EOF semantics. Higher layers (`MessageCodec`,
/// `NodeRuntime`) own the application message format on top of this stream.
pub struct SecurePeerStream {
    context: TransportContext,
    role: HandshakeRole,
    #[allow(dead_code)]
    local_static_public: [u8; NOISE_STATIC_PUBLIC_KEY_LEN],
    remote_static_public: [u8; NOISE_STATIC_PUBLIC_KEY_LEN],
    transport: SnowTransport,
    sent_frame_count: u64,
    received_frame_count: u64,
    pq_records: Option<PqRecordCipher>,
}

struct PqRecordCipher {
    outgoing: ChaCha20Poly1305,
    incoming: ChaCha20Poly1305,
    associated_data: Vec<u8>,
    outgoing_counter: u64,
    incoming_counter: u64,
}

impl PqRecordCipher {
    fn new(
        context: TransportContext,
        initiator_to_responder: &SharedSecret,
        responder_to_initiator: &SharedSecret,
        role: HandshakeRole,
    ) -> Result<Self> {
        if initiator_to_responder.suite != CryptoSuite::PqHigh
            || responder_to_initiator.suite != CryptoSuite::PqHigh
            || initiator_to_responder.as_bytes().len() != 32
            || responder_to_initiator.as_bytes().len() != 32
        {
            return Err(SecureTransportError::IdentityProofRejected(
                "invalid ML-KEM-1024 shared secret for record protection".to_owned(),
            ));
        }
        let prologue = context.prologue_bytes();
        let derive = |label: &[u8]| -> [u8; 32] {
            let mut material = Vec::with_capacity(
                PQ_RECORD_KEY_DOMAIN.len()
                    + label.len()
                    + prologue.len()
                    + initiator_to_responder.as_bytes().len()
                    + responder_to_initiator.as_bytes().len(),
            );
            material.extend_from_slice(PQ_RECORD_KEY_DOMAIN);
            material.extend_from_slice(label);
            material.extend_from_slice(&prologue);
            material.extend_from_slice(initiator_to_responder.as_bytes());
            material.extend_from_slice(responder_to_initiator.as_bytes());
            let digest = Sha3_512::digest(material);
            let mut key = [0u8; 32];
            key.copy_from_slice(&digest[..32]);
            key
        };
        let initiator_key = derive(b"initiator-to-responder");
        let responder_key = derive(b"responder-to-initiator");
        let (outgoing_key, incoming_key) = match role {
            HandshakeRole::Initiator => (initiator_key, responder_key),
            HandshakeRole::Responder => (responder_key, initiator_key),
        };
        Ok(Self {
            outgoing: ChaCha20Poly1305::new_from_slice(&outgoing_key).map_err(|_| {
                SecureTransportError::IdentityProofRejected(
                    "cannot initialize post-quantum record cipher".to_owned(),
                )
            })?,
            incoming: ChaCha20Poly1305::new_from_slice(&incoming_key).map_err(|_| {
                SecureTransportError::IdentityProofRejected(
                    "cannot initialize post-quantum record cipher".to_owned(),
                )
            })?,
            associated_data: prologue,
            outgoing_counter: 0,
            incoming_counter: 0,
        })
    }

    fn nonce(counter: u64, direction: &[u8; 4]) -> Nonce {
        let mut bytes = [0u8; 12];
        bytes[..4].copy_from_slice(direction);
        bytes[4..].copy_from_slice(&counter.to_be_bytes());
        *Nonce::from_slice(&bytes)
    }

    fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let nonce = Self::nonce(self.outgoing_counter, b"NPOU");
        self.outgoing_counter = self.outgoing_counter.checked_add(1).ok_or_else(|| {
            SecureTransportError::Noise("post-quantum outgoing frame counter exhausted".to_owned())
        })?;
        self.outgoing
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: &self.associated_data,
                },
            )
            .map_err(|_| {
                SecureTransportError::IdentityProofRejected(
                    "post-quantum record encryption failed".to_owned(),
                )
            })
    }

    fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let nonce = Self::nonce(self.incoming_counter, b"NPOU");
        self.incoming_counter = self.incoming_counter.checked_add(1).ok_or_else(|| {
            SecureTransportError::Noise("post-quantum incoming frame counter exhausted".to_owned())
        })?;
        self.incoming
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad: &self.associated_data,
                },
            )
            .map_err(|_| {
                SecureTransportError::IdentityProofRejected(
                    "post-quantum record authentication failed".to_owned(),
                )
            })
    }
}

impl SecurePeerStream {
    pub fn context(&self) -> &TransportContext {
        &self.context
    }

    fn enable_post_quantum_records(
        &mut self,
        initiator_to_responder: &SharedSecret,
        responder_to_initiator: &SharedSecret,
    ) -> Result<()> {
        if self.pq_records.is_some() {
            return Err(SecureTransportError::IdentityProofRejected(
                "post-quantum record protection was enabled twice".to_owned(),
            ));
        }
        self.pq_records = Some(PqRecordCipher::new(
            self.context,
            initiator_to_responder,
            responder_to_initiator,
            self.role,
        )?);
        Ok(())
    }

    pub fn role(&self) -> HandshakeRole {
        self.role
    }

    pub fn remote_static_public(&self) -> &[u8; NOISE_STATIC_PUBLIC_KEY_LEN] {
        &self.remote_static_public
    }

    pub fn local_static_public(&self) -> &[u8; NOISE_STATIC_PUBLIC_KEY_LEN] {
        &self.local_static_public
    }

    /// Encrypt `payload`, write the framed ciphertext to `writer`, and
    /// flush. Payload is bounded by [`MAX_FRAME_PLAINTEXT_LEN`].
    pub fn write_frame<W: Write>(&mut self, writer: &mut W, payload: &[u8]) -> Result<()> {
        if payload.len() > MAX_FRAME_PLAINTEXT_LEN as usize {
            return Err(SecureTransportError::FrameTooLarge {
                actual: payload.len(),
                max: MAX_FRAME_PLAINTEXT_LEN,
            });
        }
        let mut noise_ciphertext = vec![0u8; payload.len() + 16];
        let cipher_len = self
            .transport
            .write_message(payload, &mut noise_ciphertext)
            .map_err(|e| SecureTransportError::Noise(e.to_string()))?;
        noise_ciphertext.truncate(cipher_len);
        let ciphertext = match &mut self.pq_records {
            Some(records) => records.encrypt(&noise_ciphertext)?,
            None => noise_ciphertext,
        };

        let ciphertext_len = ciphertext.len();
        let cipher_len_u32: u32 =
            ciphertext_len
                .try_into()
                .map_err(|_| SecureTransportError::FrameTooLarge {
                    actual: ciphertext_len,
                    max: MAX_FRAME_CIPHERTEXT_LEN,
                })?;
        writer.write_all(&cipher_len_u32.to_be_bytes())?;
        writer.write_all(&ciphertext)?;
        writer.flush()?;
        self.sent_frame_count = self.sent_frame_count.checked_add(1).ok_or_else(|| {
            SecureTransportError::Noise("outgoing Noise frame counter exhausted".to_owned())
        })?;
        if self.sent_frame_count.is_multiple_of(REKEY_INTERVAL_FRAMES) {
            self.transport.rekey_outgoing();
        }
        Ok(())
    }

    /// Read the next framed ciphertext and decrypt it. Returns
    /// `Ok(None)` on a clean EOF before any frame bytes.
    pub fn read_frame<R: Read>(&mut self, reader: &mut R) -> Result<Option<Vec<u8>>> {
        let mut length_prefix = [0u8; FRAME_LENGTH_PREFIX];
        let first = reader.read(&mut length_prefix[..1])?;
        if first == 0 {
            return Ok(None);
        }
        let mut prefix_bytes_read = first;
        while prefix_bytes_read < FRAME_LENGTH_PREFIX {
            match reader.read(&mut length_prefix[prefix_bytes_read..])? {
                0 => {
                    return Err(SecureTransportError::TruncatedFrame {
                        expected: FRAME_LENGTH_PREFIX,
                        actual: prefix_bytes_read,
                    });
                }
                count => prefix_bytes_read += count,
            }
        }
        let cipher_len_u32 = u32::from_be_bytes(length_prefix);
        if cipher_len_u32 > MAX_FRAME_CIPHERTEXT_LEN {
            return Err(SecureTransportError::FrameTooLarge {
                actual: cipher_len_u32 as usize,
                max: MAX_FRAME_CIPHERTEXT_LEN,
            });
        }
        if cipher_len_u32 < 16 {
            return Err(SecureTransportError::FrameLengthMalformed);
        }
        let cipher_len = cipher_len_u32 as usize;
        let mut ciphertext = vec![0u8; cipher_len];
        let mut read_so_far = 0usize;
        while read_so_far < cipher_len {
            match reader.read(&mut ciphertext[read_so_far..])? {
                0 => {
                    return Err(SecureTransportError::TruncatedFrame {
                        expected: cipher_len,
                        actual: read_so_far,
                    });
                }
                n => read_so_far += n,
            }
        }

        let noise_ciphertext = match &mut self.pq_records {
            Some(records) => records.decrypt(&ciphertext)?,
            None => ciphertext,
        };
        let mut payload = vec![0u8; noise_ciphertext.len()];
        let payload_len = self
            .transport
            .read_message(&noise_ciphertext, &mut payload)
            .map_err(|e| SecureTransportError::Noise(e.to_string()))?;
        payload.truncate(payload_len);
        self.received_frame_count = self.received_frame_count.checked_add(1).ok_or_else(|| {
            SecureTransportError::Noise("incoming Noise frame counter exhausted".to_owned())
        })?;
        if self
            .received_frame_count
            .is_multiple_of(REKEY_INTERVAL_FRAMES)
        {
            self.transport.rekey_incoming();
        }
        Ok(Some(payload))
    }

    /// Read and verify the ML-DSA-87 identity proof which binds the remote
    /// Noise static key, ML-KEM-1024 public key, and transport context.
    pub fn receive_identity_proof<R: Read>(
        &mut self,
        reader: &mut R,
    ) -> Result<IdentityVerification> {
        let payload = self
            .read_frame(reader)?
            .ok_or(SecureTransportError::TruncatedFrame {
                expected: 1,
                actual: 0,
            })?;
        let proof = PqIdentityProof::decode(&payload)?;
        if proof.noise_static_public != self.remote_static_public
            || proof.signature.suite != CryptoSuite::PqHigh
            || proof.kem_public_key.suite != CryptoSuite::PqHigh
        {
            return Err(SecureTransportError::IdentityProofRejected(
                "PQ identity proof does not bind the required remote identity".to_owned(),
            ));
        }
        let registry = CryptoRegistry::new();
        if proof.signature.public_key.len() != registry.public_key_size(CryptoSuite::PqHigh)?
            || proof.signature.signature.len()
                != registry.signature_max_size(CryptoSuite::PqHigh)?
            || proof.kem_public_key.bytes.len()
                != registry
                    .kem_public_key_size(CryptoSuite::PqHigh)?
                    .unwrap_or(0)
        {
            return Err(SecureTransportError::IdentityProofRejected(
                "PQ identity proof has invalid ML-DSA-87 or ML-KEM-1024 lengths".to_owned(),
            ));
        }
        registry.verify(
            &pq_identity_signing_preimage(
                self.context,
                &proof.noise_static_public,
                &proof.kem_public_key,
            ),
            &proof.signature,
        )?;
        let peer_id = PeerId::from_public_key(&proof.signature.public_key);
        let remote_kem_public_key = proof.kem_public_key.clone();
        Ok(IdentityVerification {
            proof,
            peer_id,
            remote_kem_public_key,
        })
    }

    /// Encrypt and send the local ML-DSA-87 / ML-KEM-1024 identity proof.
    pub fn send_identity_proof<W: Write>(
        &mut self,
        writer: &mut W,
        identity: &TransportIdentity,
        ephemeral_kem_public_key: &KemPublicKey,
    ) -> Result<()> {
        let registry = CryptoRegistry::new();
        let signature = registry.sign(
            identity.application_keypair(),
            &pq_identity_signing_preimage(
                self.context,
                &self.local_static_public,
                ephemeral_kem_public_key,
            ),
        )?;
        let proof = PqIdentityProof {
            noise_static_public: self.local_static_public,
            kem_public_key: ephemeral_kem_public_key.clone(),
            signature,
        };
        let encoded = proof.encode();
        if encoded.len() > MAX_IDENTITY_PROOF_BYTES {
            return Err(SecureTransportError::IdentityProofRejected(
                "local PQ identity proof exceeds the transport bound".to_owned(),
            ));
        }
        self.write_frame(writer, &encoded)?;
        Ok(())
    }
}

/// Result of a successful identity-proof exchange.
#[derive(Debug, Clone)]
pub struct IdentityVerification {
    pub proof: PqIdentityProof,
    pub peer_id: PeerId,
    pub remote_kem_public_key: KemPublicKey,
}

const MAX_HANDSHAKE_FRAME_LEN: usize = 1_024;
const MAX_SECURE_RECORD_LEN: usize = crate::MESSAGE_HEADER_SIZE + crate::MAX_PAYLOAD_SIZE;

/// A connected TCP socket after Noise XX and ML-DSA-87 identity authentication.
/// It implements `Read` and `Write` as a decrypted byte stream so the existing
/// message codec cannot accidentally bypass encryption during T03 migration.
pub struct SecureSocket {
    stream: DeadlineTcpStream,
    session: SecurePeerStream,
    authenticated_peer_id: PeerId,
    read_buffer: Vec<u8>,
    read_offset: usize,
}

impl SecureSocket {
    pub fn connect(
        stream: TcpStream,
        context: TransportContext,
        identity: &TransportIdentity,
    ) -> Result<Self> {
        let mut stream = DeadlineTcpStream::new(stream)?;
        stream.set_deadline(Some(operation_deadline(None)));
        let mut socket = Self::connect_with_deadline(stream, context, identity)?;
        socket.set_deadline(None);
        Ok(socket)
    }

    pub(crate) fn connect_with_deadline(
        mut stream: DeadlineTcpStream,
        context: TransportContext,
        identity: &TransportIdentity,
    ) -> Result<Self> {
        stream.set_deadline(Some(operation_deadline(stream.deadline())));
        let mut driver = HandshakeDriver::initiator(context, identity.noise_static_keypair())?;
        let mut message = [0u8; MAX_HANDSHAKE_FRAME_LEN];
        let mut payload = [0u8; MAX_HANDSHAKE_FRAME_LEN];

        let length = driver.write_message(&[], &mut message)?;
        write_handshake_frame(&mut stream, &message[..length])?;
        let response = read_handshake_frame(&mut stream)?;
        driver.read_message(&response, &mut payload)?;
        let length = driver.write_message(&[], &mut message)?;
        write_handshake_frame(&mut stream, &message[..length])?;

        let registry = CryptoRegistry::new();
        let mut session = driver.finish()?;
        let (local_kem_public_key, local_kem_secret_key) =
            registry.kem_keygen(CryptoSuite::PqHigh)?;
        session.send_identity_proof(&mut stream, identity, &local_kem_public_key)?;
        let verified = session.receive_identity_proof(&mut stream)?;
        let (initiator_to_responder, outbound_ciphertext) =
            registry.kem_encapsulate(&verified.remote_kem_public_key)?;
        session.write_frame(&mut stream, &encode_kem_ciphertext(&outbound_ciphertext)?)?;
        let inbound_ciphertext =
            session
                .read_frame(&mut stream)?
                .ok_or(SecureTransportError::TruncatedFrame {
                    expected: 1,
                    actual: 0,
                })?;
        let responder_to_initiator = registry.kem_decapsulate(
            &decode_kem_ciphertext(&inbound_ciphertext)?,
            &local_kem_secret_key,
        )?;
        session.enable_post_quantum_records(&initiator_to_responder, &responder_to_initiator)?;
        stream.check_deadline()?;
        Ok(Self::new(stream, session, verified.peer_id))
    }

    pub fn accept(
        stream: TcpStream,
        context: TransportContext,
        identity: &TransportIdentity,
    ) -> Result<Self> {
        let mut stream = DeadlineTcpStream::new(stream)?;
        stream.set_deadline(Some(operation_deadline(None)));
        let mut socket = Self::accept_with_deadline(stream, context, identity)?;
        socket.set_deadline(None);
        Ok(socket)
    }

    pub(crate) fn accept_with_deadline(
        mut stream: DeadlineTcpStream,
        context: TransportContext,
        identity: &TransportIdentity,
    ) -> Result<Self> {
        stream.set_deadline(Some(operation_deadline(stream.deadline())));
        let mut driver = HandshakeDriver::responder(context, identity.noise_static_keypair())?;
        let mut message = [0u8; MAX_HANDSHAKE_FRAME_LEN];
        let mut payload = [0u8; MAX_HANDSHAKE_FRAME_LEN];

        let request = read_handshake_frame(&mut stream)?;
        driver.read_message(&request, &mut payload)?;
        let length = driver.write_message(&[], &mut message)?;
        write_handshake_frame(&mut stream, &message[..length])?;
        let request = read_handshake_frame(&mut stream)?;
        driver.read_message(&request, &mut payload)?;

        let registry = CryptoRegistry::new();
        let mut session = driver.finish()?;
        let (local_kem_public_key, local_kem_secret_key) =
            registry.kem_keygen(CryptoSuite::PqHigh)?;
        let verified = session.receive_identity_proof(&mut stream)?;
        session.send_identity_proof(&mut stream, identity, &local_kem_public_key)?;
        let inbound_ciphertext =
            session
                .read_frame(&mut stream)?
                .ok_or(SecureTransportError::TruncatedFrame {
                    expected: 1,
                    actual: 0,
                })?;
        let initiator_to_responder = registry.kem_decapsulate(
            &decode_kem_ciphertext(&inbound_ciphertext)?,
            &local_kem_secret_key,
        )?;
        let (responder_to_initiator, outbound_ciphertext) =
            registry.kem_encapsulate(&verified.remote_kem_public_key)?;
        session.write_frame(&mut stream, &encode_kem_ciphertext(&outbound_ciphertext)?)?;
        session.enable_post_quantum_records(&initiator_to_responder, &responder_to_initiator)?;
        stream.check_deadline()?;
        Ok(Self::new(stream, session, verified.peer_id))
    }

    fn new(
        stream: DeadlineTcpStream,
        session: SecurePeerStream,
        authenticated_peer_id: PeerId,
    ) -> Self {
        Self {
            stream,
            session,
            authenticated_peer_id,
            read_buffer: Vec::new(),
            read_offset: 0,
        }
    }

    pub fn authenticated_peer_id(&self) -> PeerId {
        self.authenticated_peer_id
    }

    pub(crate) fn deadline(&self) -> Option<Instant> {
        self.stream.deadline()
    }

    pub(crate) fn set_deadline(&mut self, deadline: Option<Instant>) {
        self.stream.set_deadline(deadline);
    }

    fn write_record(&mut self, record: &[u8]) -> Result<()> {
        let outer = self.deadline();
        self.set_deadline(Some(operation_deadline(outer)));
        let result = self.write_record_inner(record);
        self.set_deadline(outer);
        result
    }

    fn write_record_inner(&mut self, record: &[u8]) -> Result<()> {
        if record.len() > MAX_SECURE_RECORD_LEN {
            return Err(SecureTransportError::RecordTooLarge {
                actual: record.len(),
                max: MAX_SECURE_RECORD_LEN,
            });
        }
        self.session
            .write_frame(&mut self.stream, &(record.len() as u32).to_be_bytes())?;
        for chunk in record.chunks(MAX_FRAME_PLAINTEXT_LEN as usize) {
            self.session.write_frame(&mut self.stream, chunk)?;
        }
        self.stream.check_deadline()?;
        Ok(())
    }

    fn read_record(&mut self) -> Result<Option<Vec<u8>>> {
        let outer = self.deadline();
        self.set_deadline(Some(operation_deadline(outer)));
        let result = self.read_record_inner();
        self.set_deadline(outer);
        result
    }

    fn read_record_inner(&mut self) -> Result<Option<Vec<u8>>> {
        let Some(header) = self.session.read_frame(&mut self.stream)? else {
            return Ok(None);
        };
        let total_length = u32::from_be_bytes(header.as_slice().try_into().map_err(|_| {
            SecureTransportError::RecordMalformed(
                "record header must contain one 32-bit length".to_owned(),
            )
        })?) as usize;
        if total_length > MAX_SECURE_RECORD_LEN {
            return Err(SecureTransportError::RecordTooLarge {
                actual: total_length,
                max: MAX_SECURE_RECORD_LEN,
            });
        }
        if total_length == 0 {
            return Err(SecureTransportError::RecordMalformed(
                "zero-length records are not permitted".to_owned(),
            ));
        }

        let mut record = Vec::with_capacity(total_length);
        while record.len() < total_length {
            let chunk = self.session.read_frame(&mut self.stream)?.ok_or(
                SecureTransportError::TruncatedFrame {
                    expected: total_length,
                    actual: record.len(),
                },
            )?;
            if chunk.is_empty() || record.len().saturating_add(chunk.len()) > total_length {
                return Err(SecureTransportError::RecordMalformed(
                    "record chunk exceeds declared length".to_owned(),
                ));
            }
            record.extend_from_slice(&chunk);
        }
        self.stream.check_deadline()?;
        Ok(Some(record))
    }
}

impl Read for SecureSocket {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        self.stream.check_deadline()?;
        if self.read_offset == self.read_buffer.len() {
            self.read_buffer = self
                .read_record()
                .map_err(secure_transport_io_error)?
                .unwrap_or_default();
            self.read_offset = 0;
            if self.read_buffer.is_empty() {
                return Ok(0);
            }
        }
        let available = &self.read_buffer[self.read_offset..];
        let count = available.len().min(output.len());
        output[..count].copy_from_slice(&available[..count]);
        self.read_offset += count;
        if self.read_offset == self.read_buffer.len() {
            self.read_buffer.clear();
            self.read_offset = 0;
        }
        Ok(count)
    }
}

impl Write for SecureSocket {
    fn write(&mut self, input: &[u8]) -> std::io::Result<usize> {
        if input.is_empty() {
            return Ok(0);
        }
        self.write_record(input)
            .map_err(secure_transport_io_error)?;
        Ok(input.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

fn secure_transport_io_error(error: SecureTransportError) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, error)
}

fn write_handshake_frame(stream: &mut DeadlineTcpStream, message: &[u8]) -> Result<()> {
    if message.is_empty() || message.len() > MAX_HANDSHAKE_FRAME_LEN {
        return Err(SecureTransportError::RecordMalformed(format!(
            "handshake frame length {} is invalid",
            message.len()
        )));
    }
    let length =
        u16::try_from(message.len()).map_err(|_| SecureTransportError::RecordTooLarge {
            actual: message.len(),
            max: MAX_HANDSHAKE_FRAME_LEN,
        })?;
    stream.write_all(&length.to_be_bytes())?;
    stream.write_all(message)?;
    stream.flush()?;
    Ok(())
}

fn read_handshake_frame(stream: &mut DeadlineTcpStream) -> Result<Vec<u8>> {
    let mut length = [0u8; 2];
    stream.read_exact(&mut length)?;
    let length = u16::from_be_bytes(length) as usize;
    if length == 0 || length > MAX_HANDSHAKE_FRAME_LEN {
        return Err(SecureTransportError::RecordTooLarge {
            actual: length,
            max: MAX_HANDSHAKE_FRAME_LEN,
        });
    }
    let mut message = vec![0u8; length];
    stream.read_exact(&mut message)?;
    Ok(message)
}

/// Run a full initiator→responder Noise XX handshake over an in-memory pipe
/// pair. This is the canonical helper used by unit tests and by `T03` to
/// bootstrap two `SecurePeerStream` halves from a connected socket pair.
pub fn perform_handshake_in_memory(
    initiator_key: &NoiseStaticKeypair,
    responder_key: &NoiseStaticKeypair,
    context: TransportContext,
) -> Result<(SecurePeerStream, SecurePeerStream)> {
    let mut initiator = HandshakeDriver::initiator(context, initiator_key)?;
    let mut responder = HandshakeDriver::responder(context, responder_key)?;

    // -> e
    let mut msg = [0u8; 256];
    let len = initiator.write_message(&[], &mut msg)?;
    let mut payload = [0u8; 256];
    responder.read_message(&msg[..len], &mut payload)?;

    // <- e, ee, s, es
    let len = responder.write_message(&[], &mut msg)?;
    initiator.read_message(&msg[..len], &mut payload)?;

    // -> s, se
    let len = initiator.write_message(&[], &mut msg)?;
    responder.read_message(&msg[..len], &mut payload)?;

    Ok((initiator.finish()?, responder.finish()?))
}

#[cfg(test)]
#[path = "deadline_tests.rs"]
mod deadline_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use nuls_crypto::{CryptoRegistry, KeyPair};
    use std::io::{Cursor, Read};
    use std::net::TcpListener;
    use std::thread;
    use std::time::Duration;

    struct ChunkedReader<R> {
        inner: R,
        max_chunk: usize,
    }

    impl<R: Read> Read for ChunkedReader<R> {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            let chunk_len = buffer.len().min(self.max_chunk);
            self.inner.read(&mut buffer[..chunk_len])
        }
    }

    fn test_context() -> TransportContext {
        TransportContext::new(
            0x4d41_5253,
            1,
            NulsHash::from_bytes([0x42u8; NulsHash::LENGTH]),
            3,
            3,
            SECURE_TRANSPORT_VERSION,
        )
    }

    fn test_identity(seed: u8) -> TransportIdentity {
        let application_keypair = KeyPair::from_pq_high_seed([seed; 32]);
        TransportIdentity::new(application_keypair, NoiseStaticKeypair::generate().unwrap())
            .unwrap()
    }

    fn test_noise_pair() -> (NoiseStaticKeypair, NoiseStaticKeypair) {
        (
            NoiseStaticKeypair::generate().unwrap(),
            NoiseStaticKeypair::generate().unwrap(),
        )
    }

    fn test_pq_record_secrets() -> (SharedSecret, SharedSecret) {
        let registry = CryptoRegistry::new();
        let (public, _) = registry.kem_keygen(CryptoSuite::PqHigh).unwrap();
        let (forward, _) = registry.kem_encapsulate(&public).unwrap();
        let (reverse, _) = registry.kem_encapsulate(&public).unwrap();
        (forward, reverse)
    }

    #[test]
    fn pq_records_reject_replay_reordering_and_reflection() {
        let (forward, reverse) = test_pq_record_secrets();
        let context = test_context();
        let mut alice =
            PqRecordCipher::new(context, &forward, &reverse, HandshakeRole::Initiator).unwrap();
        let mut bob =
            PqRecordCipher::new(context, &forward, &reverse, HandshakeRole::Responder).unwrap();
        let first = alice.encrypt(b"first record").unwrap();
        assert_eq!(bob.decrypt(&first).unwrap(), b"first record");
        assert!(bob.decrypt(&first).is_err(), "same-session replay");

        let second = alice.encrypt(b"second record").unwrap();
        let mut fresh_bob =
            PqRecordCipher::new(context, &forward, &reverse, HandshakeRole::Responder).unwrap();
        assert!(fresh_bob.decrypt(&second).is_err(), "out-of-order record");
        assert!(alice.decrypt(&first).is_err(), "reflected outgoing record");
    }

    #[test]
    fn pq_records_reject_tampering_and_cross_context_ciphertext() {
        let (forward, reverse) = test_pq_record_secrets();
        let context = test_context();
        let mut alice =
            PqRecordCipher::new(context, &forward, &reverse, HandshakeRole::Initiator).unwrap();
        let ciphertext = alice.encrypt(b"authenticated record").unwrap();
        for offset in [0, ciphertext.len() - 1] {
            let mut altered = ciphertext.clone();
            altered[offset] ^= 1;
            let mut bob =
                PqRecordCipher::new(context, &forward, &reverse, HandshakeRole::Responder).unwrap();
            assert!(bob.decrypt(&altered).is_err());
        }
        let mut other_chain = context;
        other_chain.chain_id += 1;
        let mut bob =
            PqRecordCipher::new(other_chain, &forward, &reverse, HandshakeRole::Responder).unwrap();
        assert!(bob.decrypt(&ciphertext).is_err());
    }

    #[test]
    fn pq_record_counter_exhaustion_fails_without_wrapping() {
        let (forward, reverse) = test_pq_record_secrets();
        let context = test_context();
        let mut alice =
            PqRecordCipher::new(context, &forward, &reverse, HandshakeRole::Initiator).unwrap();
        let mut bob =
            PqRecordCipher::new(context, &forward, &reverse, HandshakeRole::Responder).unwrap();
        let ciphertext = alice.encrypt(b"record").unwrap();
        alice.outgoing_counter = u64::MAX;
        bob.incoming_counter = u64::MAX;
        for _ in 0..2 {
            assert!(alice.encrypt(b"must not reuse nonce").is_err());
            assert!(bob.decrypt(&ciphertext).is_err());
            assert_eq!(alice.outgoing_counter, u64::MAX);
            assert_eq!(bob.incoming_counter, u64::MAX);
        }
    }

    #[test]
    fn persisted_noise_private_key_reconstructs_the_same_public_identity() {
        let generated = NoiseStaticKeypair::generate().unwrap();
        let restored = NoiseStaticKeypair::from_private_key(*generated.private_key());
        assert_eq!(restored.public_key(), generated.public_key());
    }

    #[test]
    fn transport_identity_requires_pq_high_identity_and_preserves_peer_id() {
        let identity = test_identity(0xC3);
        assert_eq!(
            identity.peer_id(),
            PeerId::from_public_key(identity.application_keypair().public_key())
        );
        assert_eq!(identity.application_keypair().suite(), CryptoSuite::PqHigh);
    }

    #[test]
    fn secure_socket_segments_large_records_and_authenticates_pq_peer_ids() {
        let alice = test_identity(0x11);
        let bob = test_identity(0x22);
        let alice_peer_id = alice.peer_id();
        let bob_peer_id = bob.peer_id();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let context = test_context();
        let payload = vec![0x5Au8; MAX_SECURE_RECORD_LEN];
        let expected_payload = payload.clone();

        let responder = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut socket = SecureSocket::accept(stream, context, &bob).unwrap();
            assert_eq!(socket.authenticated_peer_id(), alice_peer_id);
            let mut received = vec![0u8; expected_payload.len()];
            socket.read_exact(&mut received).unwrap();
            assert_eq!(received, expected_payload);
            socket.write_all(b"ack").unwrap();
        });

        let stream = TcpStream::connect(address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut socket = SecureSocket::connect(stream, context, &alice).unwrap();
        assert_eq!(socket.authenticated_peer_id(), bob_peer_id);
        socket.write_all(&payload).unwrap();
        let mut ack = [0u8; 3];
        socket.read_exact(&mut ack).unwrap();
        assert_eq!(&ack, b"ack");
        responder.join().unwrap();
    }

    #[test]
    fn prologue_changes_when_any_security_field_changes() {
        let mut base = test_context();
        let bytes = base.prologue_bytes();
        base.chain_id = 9;
        assert_ne!(bytes, base.prologue_bytes());

        let mut base = test_context();
        let bytes = base.prologue_bytes();
        base.genesis_hash = NulsHash::from_bytes([0x99u8; NulsHash::LENGTH]);
        assert_ne!(bytes, base.prologue_bytes());

        let mut base = test_context();
        let bytes = base.prologue_bytes();
        base.transport_version += 1;
        assert_ne!(bytes, base.prologue_bytes());
    }

    #[test]
    fn handshake_round_trip_binds_pq_identity_and_kem_key() {
        let alice_identity = test_identity(0x11);
        let bob_identity = test_identity(0x22);
        let ctx = test_context();
        let (mut alice, mut bob) = perform_handshake_in_memory(
            alice_identity.noise_static_keypair(),
            bob_identity.noise_static_keypair(),
            ctx,
        )
        .unwrap();

        assert_eq!(
            alice.remote_static_public(),
            bob_identity.noise_static_keypair().public_key()
        );
        assert_eq!(
            bob.remote_static_public(),
            alice_identity.noise_static_keypair().public_key()
        );

        let mut alice_to_bob = Vec::new();
        let registry = CryptoRegistry::new();
        let (alice_kem_public, _alice_kem_secret) =
            registry.kem_keygen(CryptoSuite::PqHigh).unwrap();
        let (bob_kem_public, _bob_kem_secret) = registry.kem_keygen(CryptoSuite::PqHigh).unwrap();
        alice
            .send_identity_proof(&mut alice_to_bob, &alice_identity, &alice_kem_public)
            .unwrap();
        let mut bob_to_alice = Vec::new();
        bob.send_identity_proof(&mut bob_to_alice, &bob_identity, &bob_kem_public)
            .unwrap();

        let alice_verified = alice
            .receive_identity_proof(&mut Cursor::new(bob_to_alice))
            .unwrap();
        let bob_verified = bob
            .receive_identity_proof(&mut Cursor::new(alice_to_bob))
            .unwrap();

        assert_eq!(alice_verified.peer_id, bob_identity.peer_id());
        assert_eq!(bob_verified.peer_id, alice_identity.peer_id());
        assert_eq!(alice_verified.remote_kem_public_key, bob_kem_public);
        assert_eq!(bob_verified.remote_kem_public_key, alice_kem_public);
    }

    #[test]
    fn frame_reader_accepts_partial_prefix_and_ciphertext_reads() {
        let (alice_noise, bob_noise) = test_noise_pair();
        let (mut alice, mut bob) =
            perform_handshake_in_memory(&alice_noise, &bob_noise, test_context()).unwrap();
        let mut wire = Vec::new();
        alice
            .write_frame(&mut wire, b"fragmented tcp frame")
            .unwrap();
        let mut reader = ChunkedReader {
            inner: Cursor::new(wire),
            max_chunk: 1,
        };
        assert_eq!(
            bob.read_frame(&mut reader).unwrap(),
            Some(b"fragmented tcp frame".to_vec())
        );
    }

    #[test]
    fn deterministic_noise_rekey_keeps_both_directions_synchronized() {
        let (alice_noise, bob_noise) = test_noise_pair();
        let (mut alice, mut bob) =
            perform_handshake_in_memory(&alice_noise, &bob_noise, test_context()).unwrap();
        alice.sent_frame_count = REKEY_INTERVAL_FRAMES - 1;
        bob.received_frame_count = REKEY_INTERVAL_FRAMES - 1;

        let mut first_wire = Vec::new();
        alice
            .write_frame(&mut first_wire, b"trigger rekey")
            .unwrap();
        assert_eq!(
            bob.read_frame(&mut Cursor::new(first_wire)).unwrap(),
            Some(b"trigger rekey".to_vec())
        );

        let mut second_wire = Vec::new();
        alice.write_frame(&mut second_wire, b"after rekey").unwrap();
        assert_eq!(
            bob.read_frame(&mut Cursor::new(second_wire)).unwrap(),
            Some(b"after rekey".to_vec())
        );
    }

    #[test]
    fn handshake_fails_on_wrong_chain_or_version_or_genesis() {
        let (alice_noise, bob_noise) = test_noise_pair();
        for remote_context in [
            {
                let mut context = test_context();
                context.chain_id = 99;
                context
            },
            {
                let mut context = test_context();
                context.transport_version += 1;
                context
            },
            {
                let mut context = test_context();
                context.genesis_hash = NulsHash::from_bytes([0xaau8; NulsHash::LENGTH]);
                context
            },
        ] {
            let local_context = test_context();
            let mut initiator = HandshakeDriver::initiator(local_context, &alice_noise).unwrap();
            let mut responder = HandshakeDriver::responder(remote_context, &bob_noise).unwrap();
            let mut message = [0u8; 256];
            let mut payload = [0u8; 256];
            let length = initiator.write_message(&[], &mut message).unwrap();
            responder
                .read_message(&message[..length], &mut payload)
                .unwrap();
            let length = responder.write_message(&[], &mut message).unwrap();
            assert!(initiator
                .read_message(&message[..length], &mut payload)
                .is_err());
        }
    }

    #[test]
    fn identity_proof_bound_to_wrong_noise_static_key_is_rejected() {
        let alice_identity = test_identity(0x11);
        let bob_identity = test_identity(0x22);
        let context = test_context();
        let (mut alice, mut bob) = perform_handshake_in_memory(
            alice_identity.noise_static_keypair(),
            bob_identity.noise_static_keypair(),
            context,
        )
        .unwrap();
        let rogue_noise_static = [0x33u8; NOISE_STATIC_PUBLIC_KEY_LEN];
        let (ephemeral_kem_public_key, _ephemeral_kem_secret_key) = CryptoRegistry::new()
            .kem_keygen(CryptoSuite::PqHigh)
            .unwrap();
        let signature = CryptoRegistry::new()
            .sign(
                alice_identity.application_keypair(),
                &pq_identity_signing_preimage(
                    context,
                    &rogue_noise_static,
                    &ephemeral_kem_public_key,
                ),
            )
            .unwrap();
        let forged = PqIdentityProof {
            noise_static_public: rogue_noise_static,
            kem_public_key: ephemeral_kem_public_key,
            signature,
        };
        let mut wire = Vec::new();
        bob.write_frame(&mut wire, &forged.encode()).unwrap();
        assert!(matches!(
            alice
                .receive_identity_proof(&mut Cursor::new(wire))
                .unwrap_err(),
            SecureTransportError::IdentityProofRejected(_)
        ));
    }

    #[test]
    fn identity_proof_rejects_truncated_payload() {
        let (alice_noise, bob_noise) = test_noise_pair();
        let (mut alice, _bob) =
            perform_handshake_in_memory(&alice_noise, &bob_noise, test_context()).unwrap();
        let err = alice
            .receive_identity_proof(&mut Cursor::new(vec![0u8; 32]))
            .unwrap_err();
        assert_eq!(err, SecureTransportError::FrameLengthMalformed);
    }

    #[test]
    fn malformed_and_truncated_frames_are_rejected_before_use() {
        let (alice_noise, bob_noise) = test_noise_pair();
        let (_alice, mut bob) =
            perform_handshake_in_memory(&alice_noise, &bob_noise, test_context()).unwrap();

        let oversize = (MAX_FRAME_CIPHERTEXT_LEN + 1).to_be_bytes().to_vec();
        assert!(matches!(
            bob.read_frame(&mut Cursor::new(oversize)).unwrap_err(),
            SecureTransportError::FrameTooLarge { .. }
        ));

        let mut truncated = Vec::new();
        truncated.extend_from_slice(&80u32.to_be_bytes());
        truncated.extend(std::iter::repeat_n(0u8, 8));
        assert!(matches!(
            bob.read_frame(&mut Cursor::new(truncated)).unwrap_err(),
            SecureTransportError::TruncatedFrame {
                expected: 80,
                actual: 8
            }
        ));
    }

    #[test]
    fn empty_stream_is_clean_eof_and_plaintext_is_rejected() {
        let (alice_noise, bob_noise) = test_noise_pair();
        let (_alice, mut bob) =
            perform_handshake_in_memory(&alice_noise, &bob_noise, test_context()).unwrap();
        assert!(bob
            .read_frame(&mut Cursor::new(Vec::<u8>::new()))
            .unwrap()
            .is_none());

        let wire = vec![0xffu8; 8];
        assert!(matches!(
            bob.read_frame(&mut Cursor::new(wire)).unwrap_err(),
            SecureTransportError::FrameTooLarge { .. }
        ));
    }

    #[test]
    fn max_payload_noise_frame_round_trips() {
        let (alice_noise, bob_noise) = test_noise_pair();
        let (mut alice, mut bob) =
            perform_handshake_in_memory(&alice_noise, &bob_noise, test_context()).unwrap();
        let payload = vec![0xa5u8; MAX_FRAME_PLAINTEXT_LEN as usize];
        let mut wire = Vec::new();
        alice.write_frame(&mut wire, &payload).unwrap();
        assert_eq!(
            bob.read_frame(&mut Cursor::new(wire)).unwrap(),
            Some(payload)
        );
    }

    #[test]
    fn write_frame_rejects_oversize_payload_before_sealing() {
        let (alice_noise, bob_noise) = test_noise_pair();
        let (mut alice, _bob) =
            perform_handshake_in_memory(&alice_noise, &bob_noise, test_context()).unwrap();
        let oversize = vec![0u8; MAX_FRAME_PLAINTEXT_LEN as usize + 1];
        let mut wire = Vec::new();
        assert!(matches!(
            alice.write_frame(&mut wire, &oversize).unwrap_err(),
            SecureTransportError::FrameTooLarge { .. }
        ));
        assert!(wire.is_empty());
    }
}
