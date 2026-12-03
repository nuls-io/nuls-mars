//! Pluggable cryptography interfaces and concrete suite engines.

use std::fmt;

use ed25519_dalek::{
    Signature as Ed25519Signature, Signer as Ed25519Signer, SigningKey,
    Verifier as Ed25519Verifier, VerifyingKey,
};
use ml_dsa::{
    EncodedVerifyingKey as MlDsaEncodedVerifyingKey, Generate as MlDsaGenerate,
    KeyExport as MlDsaKeyExport, Keypair as MlDsaKeypair, MlDsa65, MlDsa87,
    Signature as MlDsaSignature, Signer as MlDsaSigner, SigningKey as MlDsaSigningKey,
    Verifier as MlDsaVerifier, VerifyingKey as MlDsaVerifyingKey,
};
use ml_kem::{
    kem::{
        Decapsulate as MlKemDecapsulate, Encapsulate as MlKemEncapsulate, Kem as MlKem,
        Key as MlKemKey,
    },
    Ciphertext as MlKemCiphertext, DecapsulationKey1024,
    DecapsulationKey768 as MlKemDecapsulationKey, EncapsulationKey1024,
    EncapsulationKey768 as MlKemEncapsulationKey, MlKem1024, MlKem768,
};
use nuls_core::serialize::{write_var_bytes, NulsDecode, NulsEncode, NulsReader};
use nuls_core::{Address, AddressType, ChainId, CoreError, CryptoSuite, NulsHash};
use rand_core::OsRng;
use sha3::{Digest, Sha3_512};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const MAX_PUBLIC_KEY_LEN: usize = 4096;
const MAX_SIGNATURE_LEN: usize = 16 * 1024;
const MAX_KEM_PUBLIC_KEY_LEN: usize = 4096;
const MAX_KEM_CIPHERTEXT_LEN: usize = 4096;
const ML_DSA_65_PUBLIC_KEY_SIZE: usize = 1952;
const ML_DSA_65_EXPANDED_SECRET_KEY_SIZE: usize = 4032;
const ML_DSA_65_SEED_SIZE: usize = 32;
const ML_DSA_65_SIGNATURE_SIZE: usize = 3309;
const ML_DSA_87_PUBLIC_KEY_SIZE: usize = 2592;
const ML_DSA_87_EXPANDED_SECRET_KEY_SIZE: usize = 4896;
const ML_DSA_87_SEED_SIZE: usize = 32;
// FIPS 204 ML-DSA-87 has a fixed 4,627-byte signature encoding.
const ML_DSA_87_SIGNATURE_SIZE: usize = 4627;
const ML_KEM_768_PUBLIC_KEY_SIZE: usize = 1184;
const ML_KEM_768_EXPANDED_SECRET_KEY_SIZE: usize = 2400;
const ML_KEM_768_SEED_SIZE: usize = 64;
const ML_KEM_768_CIPHERTEXT_SIZE: usize = 1088;
const ML_KEM_768_SHARED_SECRET_SIZE: usize = 32;
const ML_KEM_1024_PUBLIC_KEY_SIZE: usize = 1568;
const ML_KEM_1024_EXPANDED_SECRET_KEY_SIZE: usize = 3168;
const ML_KEM_1024_SEED_SIZE: usize = 64;
const ML_KEM_1024_CIPHERTEXT_SIZE: usize = 1568;
const ML_KEM_1024_SHARED_SECRET_SIZE: usize = 32;

pub type Result<T> = std::result::Result<T, CryptoError>;
pub type Hash512 = [u8; 64];

/// Compile-time implementation assurance used by production policy.
///
/// This is intentionally not configurable at runtime. In particular, using
/// final FIPS wire formats does not make an independently unaudited
/// implementation production-ready.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CryptoImplementationAvailability {
    ProductionReady,
    Experimental,
    HistoricalOnly,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CryptoError {
    #[error("crypto suite mismatch: expected {expected:?}, got {actual:?}")]
    SuiteMismatch {
        expected: CryptoSuite,
        actual: CryptoSuite,
    },
    #[error("invalid public key")]
    InvalidPublicKey,
    #[error("invalid secret key")]
    InvalidSecretKey,
    #[error("invalid signature")]
    InvalidSignature,
    #[error("invalid KEM public key")]
    InvalidKemPublicKey,
    #[error("invalid KEM secret key")]
    InvalidKemSecretKey,
    #[error("invalid KEM ciphertext")]
    InvalidKemCiphertext,
    #[error("operation {operation} is not supported by {suite:?}")]
    NotSupported {
        suite: CryptoSuite,
        operation: &'static str,
    },
    #[error("unsupported crypto suite: {0:?}")]
    UnsupportedSuite(CryptoSuite),
    #[error("crypto suite {suite:?} is denied for production use ({availability:?})")]
    ProductionUseDenied {
        suite: CryptoSuite,
        availability: CryptoImplementationAvailability,
    },
    #[error("signature decode failed: {0}")]
    Decode(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureBundle {
    pub suite: CryptoSuite,
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Bounded Ed25519 identity proof that binds a Noise static X25519 key to a
/// stable `PeerId` so P2P transports can authenticate the public key they
/// authenticate through the Noise transcript.
///
/// Wire format (NULS-Mars application identity proof, versioned):
///
/// ```text
/// 0x00..0x20  local_noise_static_pubkey   (32 bytes, X25519)
/// 0x20..0x40  ed25519_public_key          (32 bytes)
/// 0x40..      ed25519_signature           (64 bytes)
/// ```
///
/// The signature is over the canonical `proof_message_v1` builder applied to
/// the embedded local_noise_static_pubkey. The signer signs a payload
/// binding *its own* Noise static key to the Ed25519 application identity,
/// and the peer verifies it against the same Noise static key it has
/// already authenticated through the Noise transcript. This binds the
/// Ed25519 PeerId to the Noise-static-authenticated transport identity.
///
/// The stable `PeerId` is the SHA3-512 hash of the application public key,
/// matching [`crate::peer_id_from_ed25519_public_key`] semantics.
pub const IDENTITY_PROOF_LENGTH: usize = 32 + 32 + 64;
pub const IDENTITY_PROOF_REMOTE_STATIC_OFFSET: usize = 0;
pub const IDENTITY_PROOF_ED25519_PUBKEY_OFFSET: usize = 32;
pub const IDENTITY_PROOF_SIGNATURE_OFFSET: usize = 64;
pub const IDENTITY_PROOF_MAGIC: &[u8; 32] = b"nuls-mars-identity-proof-v1\0\0\0\0\0";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityProof {
    /// Noise static public key bound by this proof. The signer attests that
    /// it controls the corresponding Noise private key plus the Ed25519
    /// [`Self::ed25519_public_key`]. The verifier checks it against the
    /// Noise static key it has authenticated through the transcript.
    pub remote_noise_static_pubkey: [u8; 32],
    pub ed25519_public_key: [u8; 32],
    pub signature: [u8; 64],
}

impl IdentityProof {
    pub fn encode(&self) -> [u8; IDENTITY_PROOF_LENGTH] {
        let mut out = [0u8; IDENTITY_PROOF_LENGTH];
        out[IDENTITY_PROOF_REMOTE_STATIC_OFFSET..IDENTITY_PROOF_ED25519_PUBKEY_OFFSET]
            .copy_from_slice(&self.remote_noise_static_pubkey);
        out[IDENTITY_PROOF_ED25519_PUBKEY_OFFSET..IDENTITY_PROOF_SIGNATURE_OFFSET]
            .copy_from_slice(&self.ed25519_public_key);
        out[IDENTITY_PROOF_SIGNATURE_OFFSET..].copy_from_slice(&self.signature);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != IDENTITY_PROOF_LENGTH {
            return Err(CryptoError::Decode(format!(
                "identity proof length {} != expected {}",
                bytes.len(),
                IDENTITY_PROOF_LENGTH
            )));
        }
        let mut remote = [0u8; 32];
        let mut pubkey = [0u8; 32];
        let mut signature = [0u8; 64];
        remote.copy_from_slice(
            &bytes[IDENTITY_PROOF_REMOTE_STATIC_OFFSET..IDENTITY_PROOF_ED25519_PUBKEY_OFFSET],
        );
        pubkey.copy_from_slice(
            &bytes[IDENTITY_PROOF_ED25519_PUBKEY_OFFSET..IDENTITY_PROOF_SIGNATURE_OFFSET],
        );
        signature.copy_from_slice(&bytes[IDENTITY_PROOF_SIGNATURE_OFFSET..]);
        Ok(Self {
            remote_noise_static_pubkey: remote,
            ed25519_public_key: pubkey,
            signature,
        })
    }
}

pub fn identity_proof_message(remote_noise_static_pubkey: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(IDENTITY_PROOF_MAGIC.len() + 32);
    out.extend_from_slice(IDENTITY_PROOF_MAGIC);
    out.extend_from_slice(remote_noise_static_pubkey);
    out
}

/// Deterministically derive the canonical stable `PeerId` from an Ed25519
/// application public key, using SHA3-256 to mirror the chain `NulsHash`
/// derivation that [`PeerId::from_public_key`] uses in `nuls-network`.
pub fn peer_id_from_ed25519_public_key(public_key: &[u8; 32]) -> [u8; NulsHash::LENGTH] {
    let digest = Sha3_512::digest(public_key);
    let mut out = [0u8; NulsHash::LENGTH];
    out.copy_from_slice(&digest);
    out
}

/// Sign an identity proof using the Ed25519 engine. The proof binds the local
/// stable PeerId signer to the remote Noise static pubkey that the responder
/// has just authenticated.
pub fn sign_identity_proof(
    keypair: &KeyPair,
    remote_noise_static_pubkey: &[u8; 32],
) -> Result<IdentityProof> {
    if keypair.suite() != CryptoSuite::Ed25519 {
        return Err(CryptoError::NotSupported {
            suite: keypair.suite(),
            operation: "sign_identity_proof",
        });
    }
    let ed25519_public_key: [u8; 32] = keypair
        .public_key()
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidPublicKey)?;
    let bundle =
        Ed25519Engine.sign(keypair, &identity_proof_message(remote_noise_static_pubkey))?;
    let signature: [u8; 64] = bundle
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidSignature)?;
    Ok(IdentityProof {
        remote_noise_static_pubkey: *remote_noise_static_pubkey,
        ed25519_public_key,
        signature,
    })
}

/// Verify an identity proof with the Ed25519 engine. The remote Noise static
/// pubkey bound by the signature must equal the `remote_noise_static_pubkey`
/// argument, which the caller has authenticated through the Noise transcript.
pub fn verify_identity_proof(
    proof: &IdentityProof,
    remote_noise_static_pubkey: &[u8; 32],
) -> Result<()> {
    if proof.remote_noise_static_pubkey != *remote_noise_static_pubkey {
        return Err(CryptoError::InvalidSignature);
    }
    let bundle = SignatureBundle {
        suite: CryptoSuite::Ed25519,
        public_key: proof.ed25519_public_key.to_vec(),
        signature: proof.signature.to_vec(),
    };
    Ed25519Engine.verify(&identity_proof_message(remote_noise_static_pubkey), &bundle)
}

impl NulsEncode for SignatureBundle {
    fn encode(&self, out: &mut Vec<u8>) {
        self.suite.encode(out);
        write_var_bytes(out, &self.public_key);
        write_var_bytes(out, &self.signature);
    }
}

impl SignatureBundle {
    pub fn decode(reader: &mut NulsReader<'_>) -> Result<Self> {
        Ok(Self {
            suite: CryptoSuite::decode(reader).map_err(CryptoError::from_core)?,
            public_key: reader
                .read_var_bytes(MAX_PUBLIC_KEY_LEN)
                .map_err(CryptoError::from_core)?,
            signature: reader
                .read_var_bytes(MAX_SIGNATURE_LEN)
                .map_err(CryptoError::from_core)?,
        })
    }
}

#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
struct SecretBytes(Vec<u8>);

impl SecretBytes {
    fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    fn as_slice(&self) -> &[u8] {
        &self.0
    }

    fn len(&self) -> usize {
        self.0.len()
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SecretBytes")
            .field("len", &self.len())
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KemPublicKey {
    pub suite: CryptoSuite,
    pub bytes: Vec<u8>,
}

impl NulsEncode for KemPublicKey {
    fn encode(&self, out: &mut Vec<u8>) {
        self.suite.encode(out);
        write_var_bytes(out, &self.bytes);
    }
}

impl KemPublicKey {
    pub fn decode(reader: &mut NulsReader<'_>) -> Result<Self> {
        Ok(Self {
            suite: CryptoSuite::decode(reader).map_err(CryptoError::from_core)?,
            bytes: reader
                .read_var_bytes(MAX_KEM_PUBLIC_KEY_LEN)
                .map_err(CryptoError::from_core)?,
        })
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct KemSecretKey {
    pub suite: CryptoSuite,
    bytes: SecretBytes,
}

impl KemSecretKey {
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }
}

impl fmt::Debug for KemSecretKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KemSecretKey")
            .field("suite", &self.suite)
            .field("bytes", &self.bytes)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KemCiphertext {
    pub suite: CryptoSuite,
    pub bytes: Vec<u8>,
}

impl NulsEncode for KemCiphertext {
    fn encode(&self, out: &mut Vec<u8>) {
        self.suite.encode(out);
        write_var_bytes(out, &self.bytes);
    }
}

impl KemCiphertext {
    pub fn decode(reader: &mut NulsReader<'_>) -> Result<Self> {
        Ok(Self {
            suite: CryptoSuite::decode(reader).map_err(CryptoError::from_core)?,
            bytes: reader
                .read_var_bytes(MAX_KEM_CIPHERTEXT_LEN)
                .map_err(CryptoError::from_core)?,
        })
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct SharedSecret {
    pub suite: CryptoSuite,
    bytes: SecretBytes,
}

impl SharedSecret {
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }
}

impl fmt::Debug for SharedSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SharedSecret")
            .field("suite", &self.suite)
            .field("bytes", &self.bytes)
            .finish()
    }
}

#[derive(Clone)]
pub struct KeyPair {
    suite: CryptoSuite,
    public_key: Vec<u8>,
    secret_key: SecretKeyMaterial,
}

#[derive(Clone)]
enum SecretKeyMaterial {
    Ed25519(SigningKey),
    PqStandard(SecretBytes),
    PqHigh(SecretBytes),
}

impl fmt::Debug for KeyPair {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KeyPair")
            .field("suite", &self.suite)
            .field("public_key_len", &self.public_key.len())
            .finish_non_exhaustive()
    }
}

impl KeyPair {
    pub fn from_ed25519_seed(seed: [u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(&seed);
        let public_key = signing_key.verifying_key().to_bytes().to_vec();
        Self {
            suite: CryptoSuite::Ed25519,
            public_key,
            secret_key: SecretKeyMaterial::Ed25519(signing_key),
        }
    }

    /// Deterministically constructs a final FIPS 204 ML-DSA-65 keypair from
    /// its preferred 32-byte seed representation.
    pub fn from_pq_standard_seed(seed: [u8; ML_DSA_65_SEED_SIZE]) -> Self {
        let seed = Zeroizing::new(seed);
        let signing_seed: ml_dsa::Seed = seed
            .as_slice()
            .try_into()
            .expect("ML-DSA-65 seed length is fixed by the type");
        let signing_seed = Zeroizing::new(signing_seed);
        let signing_key = MlDsaSigningKey::<MlDsa65>::from_seed(&signing_seed);
        let public_key = signing_key.verifying_key().to_bytes().to_vec();
        Self {
            suite: CryptoSuite::PqStandard,
            public_key,
            secret_key: SecretKeyMaterial::PqStandard(SecretBytes::new(seed.as_slice().to_vec())),
        }
    }

    /// Deterministically constructs a final FIPS 204 ML-DSA-87 keypair from
    /// its preferred 32-byte seed representation. This is the v3
    /// security-category-5 signing profile.
    pub fn from_pq_high_seed(seed: [u8; ML_DSA_87_SEED_SIZE]) -> Self {
        let seed = Zeroizing::new(seed);
        let signing_seed: ml_dsa::Seed = seed
            .as_slice()
            .try_into()
            .expect("ML-DSA-87 seed length is fixed by the type");
        let signing_seed = Zeroizing::new(signing_seed);
        let signing_key = MlDsaSigningKey::<MlDsa87>::from_seed(&signing_seed);
        let public_key = signing_key.verifying_key().to_bytes().to_vec();
        Self {
            suite: CryptoSuite::PqHigh,
            public_key,
            secret_key: SecretKeyMaterial::PqHigh(SecretBytes::new(seed.as_slice().to_vec())),
        }
    }

    pub fn suite(&self) -> CryptoSuite {
        self.suite
    }

    pub fn public_key(&self) -> Vec<u8> {
        self.public_key.clone()
    }

    pub fn address(&self, chain_id: ChainId) -> Address {
        Address::from_public_key(
            chain_id,
            AddressType::External,
            self.suite,
            self.public_key(),
        )
    }
}

pub trait CryptoEngine {
    fn suite(&self) -> CryptoSuite;

    fn suite_name(&self) -> &'static str {
        self.suite().as_config_str()
    }

    fn generate_keypair(&self) -> KeyPair;
    fn sign(&self, keypair: &KeyPair, message: &[u8]) -> Result<SignatureBundle>;
    fn verify(&self, message: &[u8], signature: &SignatureBundle) -> Result<()>;

    fn hash_256(&self, data: &[u8]) -> NulsHash {
        NulsHash::digest(data)
    }

    fn double_hash_256(&self, data: &[u8]) -> NulsHash {
        let first = self.hash_256(data);
        self.hash_256(first.as_bytes())
    }

    fn hash_512(&self, data: &[u8]) -> Hash512 {
        let digest = Sha3_512::digest(data);
        let mut bytes = [0u8; 64];
        bytes.copy_from_slice(&digest);
        bytes
    }

    fn supports_kem(&self) -> bool {
        false
    }

    fn public_key_size(&self) -> usize {
        match self.suite() {
            CryptoSuite::PqLegacyCandidateV1 | CryptoSuite::PqStandard => ML_DSA_65_PUBLIC_KEY_SIZE,
            CryptoSuite::PqHigh => ML_DSA_87_PUBLIC_KEY_SIZE,
            CryptoSuite::Falcon => 897,
            CryptoSuite::Sphincs => 32,
            CryptoSuite::Gm => 33,
            CryptoSuite::Classic => 33,
            CryptoSuite::Ed25519 => 32,
            CryptoSuite::Hybrid => 1985,
        }
    }

    /// Size of the expanded/interoperability secret-key encoding.
    ///
    /// Final ML-DSA implementations should persist the preferred seed form,
    /// whose size is reported separately by [`Self::secret_key_seed_size`].
    fn secret_key_size(&self) -> usize {
        match self.suite() {
            CryptoSuite::PqLegacyCandidateV1 => 4000,
            CryptoSuite::PqStandard => ML_DSA_65_EXPANDED_SECRET_KEY_SIZE,
            CryptoSuite::PqHigh => ML_DSA_87_EXPANDED_SECRET_KEY_SIZE,
            CryptoSuite::Falcon => 1281,
            CryptoSuite::Sphincs => 64,
            CryptoSuite::Gm => 32,
            CryptoSuite::Classic => 32,
            CryptoSuite::Ed25519 => 32,
            CryptoSuite::Hybrid => 4032,
        }
    }

    /// Preferred local seed serialization size, when the implemented suite
    /// has one distinct from its expanded secret-key encoding.
    fn secret_key_seed_size(&self) -> Option<usize> {
        match self.suite() {
            CryptoSuite::PqStandard => Some(ML_DSA_65_SEED_SIZE),
            CryptoSuite::PqHigh => Some(ML_DSA_87_SEED_SIZE),
            CryptoSuite::Ed25519 => Some(32),
            _ => None,
        }
    }

    fn signature_max_size(&self) -> usize {
        match self.suite() {
            CryptoSuite::PqLegacyCandidateV1 | CryptoSuite::PqStandard => ML_DSA_65_SIGNATURE_SIZE,
            CryptoSuite::PqHigh => ML_DSA_87_SIGNATURE_SIZE,
            CryptoSuite::Falcon => 690,
            CryptoSuite::Sphincs => 7856,
            CryptoSuite::Gm => 64,
            CryptoSuite::Classic => 72,
            CryptoSuite::Ed25519 => 64,
            CryptoSuite::Hybrid => 3383,
        }
    }

    fn kem_public_key_size(&self) -> Option<usize> {
        match self.suite() {
            CryptoSuite::PqLegacyCandidateV1
            | CryptoSuite::PqStandard
            | CryptoSuite::Falcon
            | CryptoSuite::Hybrid => Some(ML_KEM_768_PUBLIC_KEY_SIZE),
            CryptoSuite::PqHigh => Some(ML_KEM_1024_PUBLIC_KEY_SIZE),
            _ => None,
        }
    }

    fn kem_secret_key_size(&self) -> Option<usize> {
        match self.suite() {
            CryptoSuite::PqLegacyCandidateV1
            | CryptoSuite::PqStandard
            | CryptoSuite::Falcon
            | CryptoSuite::Hybrid => Some(ML_KEM_768_EXPANDED_SECRET_KEY_SIZE),
            CryptoSuite::PqHigh => Some(ML_KEM_1024_EXPANDED_SECRET_KEY_SIZE),
            _ => None,
        }
    }

    /// Preferred local seed serialization size for a KEM decapsulation key.
    fn kem_secret_key_seed_size(&self) -> Option<usize> {
        match self.suite() {
            CryptoSuite::PqStandard => Some(ML_KEM_768_SEED_SIZE),
            CryptoSuite::PqHigh => Some(ML_KEM_1024_SEED_SIZE),
            _ => None,
        }
    }

    fn kem_ciphertext_size(&self) -> Option<usize> {
        match self.suite() {
            CryptoSuite::PqLegacyCandidateV1
            | CryptoSuite::PqStandard
            | CryptoSuite::Falcon
            | CryptoSuite::Hybrid => Some(ML_KEM_768_CIPHERTEXT_SIZE),
            CryptoSuite::PqHigh => Some(ML_KEM_1024_CIPHERTEXT_SIZE),
            _ => None,
        }
    }

    fn shared_secret_size(&self) -> Option<usize> {
        match self.suite() {
            CryptoSuite::PqHigh => Some(ML_KEM_1024_SHARED_SECRET_SIZE),
            suite if self.kem_public_key_size().is_some() => {
                let _ = suite;
                Some(ML_KEM_768_SHARED_SECRET_SIZE)
            }
            _ => None,
        }
    }

    fn estimated_verify_time_us(&self) -> u32 {
        match self.suite() {
            CryptoSuite::PqLegacyCandidateV1 | CryptoSuite::PqStandard => 200,
            CryptoSuite::PqHigh => 400,
            CryptoSuite::Falcon => 100,
            CryptoSuite::Sphincs => 5000,
            CryptoSuite::Gm => 300,
            CryptoSuite::Classic => 100,
            CryptoSuite::Ed25519 => 60,
            CryptoSuite::Hybrid => 300,
        }
    }

    fn verification_gas_cost(&self) -> u64 {
        match self.suite() {
            CryptoSuite::PqLegacyCandidateV1 | CryptoSuite::PqStandard => 500,
            CryptoSuite::PqHigh => 800,
            CryptoSuite::Falcon => 300,
            CryptoSuite::Sphincs => 1000,
            CryptoSuite::Gm => 200,
            CryptoSuite::Classic => 100,
            CryptoSuite::Ed25519 => 100,
            CryptoSuite::Hybrid => 600,
        }
    }

    fn kem_keygen(&self) -> Result<(KemPublicKey, KemSecretKey)> {
        Err(CryptoError::NotSupported {
            suite: self.suite(),
            operation: "kem_keygen",
        })
    }

    fn kem_encapsulate(&self, public_key: &KemPublicKey) -> Result<(SharedSecret, KemCiphertext)> {
        Err(CryptoError::NotSupported {
            suite: public_key.suite,
            operation: "kem_encapsulate",
        })
    }

    fn kem_decapsulate(
        &self,
        ciphertext: &KemCiphertext,
        _secret_key: &KemSecretKey,
    ) -> Result<SharedSecret> {
        Err(CryptoError::NotSupported {
            suite: ciphertext.suite,
            operation: "kem_decapsulate",
        })
    }
}

#[derive(Debug, Default, Clone)]
pub struct CryptoRegistry {
    pq_high: PqHighEngine,
    pq_standard: PqStandardEngine,
    ed25519: Ed25519Engine,
}

impl CryptoRegistry {
    pub const DEFAULT_SUITE: CryptoSuite = CryptoSuite::PqHigh;
    pub const SUPPORTED_SUITES: [CryptoSuite; 3] = [
        CryptoSuite::PqHigh,
        CryptoSuite::PqStandard,
        CryptoSuite::Ed25519,
    ];
    /// Only category-5 ML-DSA-87 is eligible for the v3 production chain.
    /// Older suites remain decodable for explicit offline export tooling, but
    /// are rejected by production admission.
    pub const PRODUCTION_SUITES: [CryptoSuite; 1] = [CryptoSuite::PqHigh];

    pub fn new() -> Self {
        Self::default()
    }

    pub fn default_suite(&self) -> CryptoSuite {
        Self::DEFAULT_SUITE
    }

    pub fn supported_suites(&self) -> &'static [CryptoSuite] {
        &Self::SUPPORTED_SUITES
    }

    pub fn production_suites(&self) -> &'static [CryptoSuite] {
        &Self::PRODUCTION_SUITES
    }

    pub fn is_supported(&self, suite: CryptoSuite) -> bool {
        Self::SUPPORTED_SUITES.contains(&suite)
    }

    pub fn engine(&self, suite: CryptoSuite) -> Result<&dyn CryptoEngine> {
        match suite {
            CryptoSuite::PqHigh => Ok(&self.pq_high),
            CryptoSuite::PqStandard => Ok(&self.pq_standard),
            CryptoSuite::Ed25519 => Ok(&self.ed25519),
            suite => Err(CryptoError::UnsupportedSuite(suite)),
        }
    }

    pub fn supports_kem(&self, suite: CryptoSuite) -> bool {
        self.engine(suite)
            .map(|engine| engine.supports_kem())
            .unwrap_or(false)
    }

    pub fn public_key_size(&self, suite: CryptoSuite) -> Result<usize> {
        self.engine(suite).map(|engine| engine.public_key_size())
    }

    pub fn secret_key_size(&self, suite: CryptoSuite) -> Result<usize> {
        self.engine(suite).map(|engine| engine.secret_key_size())
    }

    pub fn secret_key_seed_size(&self, suite: CryptoSuite) -> Result<Option<usize>> {
        self.engine(suite)
            .map(|engine| engine.secret_key_seed_size())
    }

    pub fn signature_max_size(&self, suite: CryptoSuite) -> Result<usize> {
        self.engine(suite).map(|engine| engine.signature_max_size())
    }

    pub fn kem_public_key_size(&self, suite: CryptoSuite) -> Result<Option<usize>> {
        self.engine(suite)
            .map(|engine| engine.kem_public_key_size())
    }

    pub fn kem_secret_key_size(&self, suite: CryptoSuite) -> Result<Option<usize>> {
        self.engine(suite)
            .map(|engine| engine.kem_secret_key_size())
    }

    pub fn kem_secret_key_seed_size(&self, suite: CryptoSuite) -> Result<Option<usize>> {
        self.engine(suite)
            .map(|engine| engine.kem_secret_key_seed_size())
    }

    pub fn kem_ciphertext_size(&self, suite: CryptoSuite) -> Result<Option<usize>> {
        self.engine(suite)
            .map(|engine| engine.kem_ciphertext_size())
    }

    pub fn shared_secret_size(&self, suite: CryptoSuite) -> Result<Option<usize>> {
        self.engine(suite).map(|engine| engine.shared_secret_size())
    }

    pub fn estimated_verify_time_us(&self, suite: CryptoSuite) -> Result<u32> {
        self.engine(suite)
            .map(|engine| engine.estimated_verify_time_us())
    }

    pub fn verification_gas_cost(&self, suite: CryptoSuite) -> Result<u64> {
        self.engine(suite)
            .map(|engine| engine.verification_gas_cost())
    }

    /// Returns the compiled-in assurance state. There is deliberately no
    /// configuration override for this value.
    pub fn implementation_availability(
        &self,
        suite: CryptoSuite,
    ) -> Result<CryptoImplementationAvailability> {
        match suite {
            CryptoSuite::PqLegacyCandidateV1 => {
                Ok(CryptoImplementationAvailability::HistoricalOnly)
            }
            // The category-5 ML-DSA-87 / ML-KEM-1024 profile is the fixed
            // testnet baseline and the approved v3 production profile. Its
            // availability remains compiled into the registry: operators
            // cannot promote another suite with configuration.
            CryptoSuite::PqHigh => Ok(CryptoImplementationAvailability::ProductionReady),
            CryptoSuite::PqStandard | CryptoSuite::Ed25519 => {
                Ok(CryptoImplementationAvailability::HistoricalOnly)
            }
            suite => Err(CryptoError::UnsupportedSuite(suite)),
        }
    }

    /// Fails closed unless the suite is both registered and compiled as
    /// production-ready.
    pub fn validate_for_production(&self, suite: CryptoSuite) -> Result<()> {
        let _ = self.engine(suite)?;
        let availability = self.implementation_availability(suite)?;
        if availability != CryptoImplementationAvailability::ProductionReady {
            return Err(CryptoError::ProductionUseDenied {
                suite,
                availability,
            });
        }
        Ok(())
    }

    pub fn generate_default_keypair(&self) -> KeyPair {
        self.pq_high.generate_keypair()
    }

    pub fn sign(&self, keypair: &KeyPair, message: &[u8]) -> Result<SignatureBundle> {
        match keypair.suite() {
            CryptoSuite::PqHigh => self.pq_high.sign(keypair, message),
            CryptoSuite::PqStandard => self.pq_standard.sign(keypair, message),
            CryptoSuite::Ed25519 => self.ed25519.sign(keypair, message),
            suite => Err(CryptoError::UnsupportedSuite(suite)),
        }
    }

    pub fn verify(&self, message: &[u8], signature: &SignatureBundle) -> Result<()> {
        match signature.suite {
            CryptoSuite::PqHigh => self.pq_high.verify(message, signature),
            CryptoSuite::PqStandard => self.pq_standard.verify(message, signature),
            CryptoSuite::Ed25519 => self.ed25519.verify(message, signature),
            suite => Err(CryptoError::UnsupportedSuite(suite)),
        }
    }

    pub fn hash_256(&self, suite: CryptoSuite, data: &[u8]) -> Result<NulsHash> {
        match suite {
            CryptoSuite::PqHigh => Ok(self.pq_high.hash_256(data)),
            CryptoSuite::PqStandard => Ok(self.pq_standard.hash_256(data)),
            CryptoSuite::Ed25519 => Ok(self.ed25519.hash_256(data)),
            suite => Err(CryptoError::UnsupportedSuite(suite)),
        }
    }

    pub fn double_hash_256(&self, suite: CryptoSuite, data: &[u8]) -> Result<NulsHash> {
        match suite {
            CryptoSuite::PqHigh => Ok(self.pq_high.double_hash_256(data)),
            CryptoSuite::PqStandard => Ok(self.pq_standard.double_hash_256(data)),
            CryptoSuite::Ed25519 => Ok(self.ed25519.double_hash_256(data)),
            suite => Err(CryptoError::UnsupportedSuite(suite)),
        }
    }

    pub fn hash_512(&self, suite: CryptoSuite, data: &[u8]) -> Result<Hash512> {
        match suite {
            CryptoSuite::PqHigh => Ok(self.pq_high.hash_512(data)),
            CryptoSuite::PqStandard => Ok(self.pq_standard.hash_512(data)),
            CryptoSuite::Ed25519 => Ok(self.ed25519.hash_512(data)),
            suite => Err(CryptoError::UnsupportedSuite(suite)),
        }
    }

    pub fn kem_keygen(&self, suite: CryptoSuite) -> Result<(KemPublicKey, KemSecretKey)> {
        match suite {
            CryptoSuite::PqHigh => self.pq_high.kem_keygen(),
            CryptoSuite::PqStandard => self.pq_standard.kem_keygen(),
            CryptoSuite::Ed25519 => self.ed25519.kem_keygen(),
            suite => Err(CryptoError::UnsupportedSuite(suite)),
        }
    }

    pub fn kem_encapsulate(
        &self,
        public_key: &KemPublicKey,
    ) -> Result<(SharedSecret, KemCiphertext)> {
        match public_key.suite {
            CryptoSuite::PqHigh => self.pq_high.kem_encapsulate(public_key),
            CryptoSuite::PqStandard => self.pq_standard.kem_encapsulate(public_key),
            CryptoSuite::Ed25519 => self.ed25519.kem_encapsulate(public_key),
            suite => Err(CryptoError::UnsupportedSuite(suite)),
        }
    }

    pub fn kem_decapsulate(
        &self,
        ciphertext: &KemCiphertext,
        secret_key: &KemSecretKey,
    ) -> Result<SharedSecret> {
        if ciphertext.suite != secret_key.suite {
            return Err(CryptoError::SuiteMismatch {
                expected: ciphertext.suite,
                actual: secret_key.suite,
            });
        }

        match ciphertext.suite {
            CryptoSuite::PqHigh => self.pq_high.kem_decapsulate(ciphertext, secret_key),
            CryptoSuite::PqStandard => self.pq_standard.kem_decapsulate(ciphertext, secret_key),
            CryptoSuite::Ed25519 => self.ed25519.kem_decapsulate(ciphertext, secret_key),
            suite => Err(CryptoError::UnsupportedSuite(suite)),
        }
    }
}

/// Final ML-DSA-65/ML-KEM-768 implementation.
///
/// The signature mode is protocol-significant: FIPS 204's optional
/// deterministic variant with an empty context string. A network/genesis
/// profile must commit to this exact mode; changing to randomized signing or
/// a non-empty context requires a new protocol identity.
#[derive(Debug, Default, Clone, Copy)]
pub struct PqStandardEngine;

impl PqStandardEngine {
    /// Deterministically constructs a final FIPS 203 ML-KEM-768 keypair from
    /// its preferred 64-byte seed representation.
    pub fn kem_keypair_from_seed(
        &self,
        seed: [u8; ML_KEM_768_SEED_SIZE],
    ) -> (KemPublicKey, KemSecretKey) {
        let seed = Zeroizing::new(seed);
        let kem_seed: ml_kem::Seed = seed
            .as_slice()
            .try_into()
            .expect("ML-KEM-768 seed length is fixed by the type");
        let kem_seed = Zeroizing::new(kem_seed);
        let secret_key = MlKemDecapsulationKey::from_seed(*kem_seed);
        let public_key = secret_key.encapsulation_key();
        (
            KemPublicKey {
                suite: CryptoSuite::PqStandard,
                bytes: public_key.to_bytes().to_vec(),
            },
            KemSecretKey {
                suite: CryptoSuite::PqStandard,
                bytes: SecretBytes::new(seed.as_slice().to_vec()),
            },
        )
    }
}

impl CryptoEngine for PqStandardEngine {
    fn suite(&self) -> CryptoSuite {
        CryptoSuite::PqStandard
    }

    fn generate_keypair(&self) -> KeyPair {
        let signing_key = MlDsaSigningKey::<MlDsa65>::generate();
        KeyPair::from_pq_standard_seed(signing_key.to_seed().into())
    }

    fn sign(&self, keypair: &KeyPair, message: &[u8]) -> Result<SignatureBundle> {
        if keypair.suite() != self.suite() {
            return Err(CryptoError::SuiteMismatch {
                expected: self.suite(),
                actual: keypair.suite(),
            });
        }

        let SecretKeyMaterial::PqStandard(secret_key) = &keypair.secret_key else {
            return Err(CryptoError::SuiteMismatch {
                expected: self.suite(),
                actual: keypair.suite(),
            });
        };
        let seed: ml_dsa::Seed = secret_key
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidSecretKey)?;
        let seed = Zeroizing::new(seed);
        let signing_key = MlDsaSigningKey::<MlDsa65>::from_seed(&seed);
        let signature: MlDsaSignature<MlDsa65> = signing_key
            .try_sign(message)
            .map_err(|_| CryptoError::InvalidSignature)?;

        Ok(SignatureBundle {
            suite: self.suite(),
            public_key: keypair.public_key(),
            signature: signature.encode().to_vec(),
        })
    }

    fn verify(&self, message: &[u8], signature: &SignatureBundle) -> Result<()> {
        if signature.suite != self.suite() {
            return Err(CryptoError::SuiteMismatch {
                expected: self.suite(),
                actual: signature.suite,
            });
        }

        let encoded_public_key: MlDsaEncodedVerifyingKey<MlDsa65> = signature
            .public_key
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidPublicKey)?;
        let public_key = MlDsaVerifyingKey::<MlDsa65>::decode(&encoded_public_key);
        let signature = MlDsaSignature::<MlDsa65>::try_from(signature.signature.as_slice())
            .map_err(|_| CryptoError::InvalidSignature)?;

        public_key
            .verify(message, &signature)
            .map_err(|_| CryptoError::InvalidSignature)
    }

    fn supports_kem(&self) -> bool {
        true
    }

    fn kem_keygen(&self) -> Result<(KemPublicKey, KemSecretKey)> {
        let (secret_key, public_key) = MlKem768::generate_keypair();
        let seed = Zeroizing::new(
            secret_key
                .to_seed()
                .ok_or(CryptoError::InvalidKemSecretKey)?,
        );
        Ok((
            KemPublicKey {
                suite: self.suite(),
                bytes: public_key.to_bytes().to_vec(),
            },
            KemSecretKey {
                suite: self.suite(),
                bytes: SecretBytes::new(seed.as_slice().to_vec()),
            },
        ))
    }

    fn kem_encapsulate(&self, public_key: &KemPublicKey) -> Result<(SharedSecret, KemCiphertext)> {
        if public_key.suite != self.suite() {
            return Err(CryptoError::SuiteMismatch {
                expected: self.suite(),
                actual: public_key.suite,
            });
        }

        let encoded_public_key: MlKemKey<MlKemEncapsulationKey> = public_key
            .bytes
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidKemPublicKey)?;
        let public_key = MlKemEncapsulationKey::new(&encoded_public_key)
            .map_err(|_| CryptoError::InvalidKemPublicKey)?;
        let (ciphertext, shared_secret) = public_key.encapsulate();

        Ok((
            SharedSecret {
                suite: self.suite(),
                bytes: SecretBytes::new(shared_secret.to_vec()),
            },
            KemCiphertext {
                suite: self.suite(),
                bytes: ciphertext.to_vec(),
            },
        ))
    }

    fn kem_decapsulate(
        &self,
        ciphertext: &KemCiphertext,
        secret_key: &KemSecretKey,
    ) -> Result<SharedSecret> {
        if ciphertext.suite != self.suite() {
            return Err(CryptoError::SuiteMismatch {
                expected: self.suite(),
                actual: ciphertext.suite,
            });
        }
        if secret_key.suite != self.suite() {
            return Err(CryptoError::SuiteMismatch {
                expected: self.suite(),
                actual: secret_key.suite,
            });
        }

        let ciphertext: MlKemCiphertext<MlKem768> = ciphertext
            .bytes
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidKemCiphertext)?;
        let seed: ml_kem::Seed = secret_key
            .as_bytes()
            .try_into()
            .map_err(|_| CryptoError::InvalidKemSecretKey)?;
        let seed = Zeroizing::new(seed);
        let secret_key = MlKemDecapsulationKey::from_seed(*seed);
        let shared_secret = secret_key.decapsulate(&ciphertext);

        Ok(SharedSecret {
            suite: self.suite(),
            bytes: SecretBytes::new(shared_secret.to_vec()),
        })
    }
}

/// Final ML-DSA-87/ML-KEM-1024 implementation used by the v3 chain.
///
/// This is the highest NIST security category supplied by the selected FIPS
/// parameter sets.  As with ML-DSA-65, signatures use the deterministic
/// FIPS 204 mode with an empty context string; changing either is a protocol
/// fork.
#[derive(Debug, Default, Clone, Copy)]
pub struct PqHighEngine;

impl PqHighEngine {
    pub fn kem_keypair_from_seed(
        &self,
        seed: [u8; ML_KEM_1024_SEED_SIZE],
    ) -> (KemPublicKey, KemSecretKey) {
        let seed = Zeroizing::new(seed);
        let kem_seed: ml_kem::Seed = seed
            .as_slice()
            .try_into()
            .expect("ML-KEM-1024 seed length is fixed by the type");
        let kem_seed = Zeroizing::new(kem_seed);
        let secret_key = DecapsulationKey1024::from_seed(*kem_seed);
        let public_key = secret_key.encapsulation_key();
        (
            KemPublicKey {
                suite: CryptoSuite::PqHigh,
                bytes: public_key.to_bytes().to_vec(),
            },
            KemSecretKey {
                suite: CryptoSuite::PqHigh,
                bytes: SecretBytes::new(seed.as_slice().to_vec()),
            },
        )
    }
}

impl CryptoEngine for PqHighEngine {
    fn suite(&self) -> CryptoSuite {
        CryptoSuite::PqHigh
    }

    fn generate_keypair(&self) -> KeyPair {
        let signing_key = MlDsaSigningKey::<MlDsa87>::generate();
        KeyPair::from_pq_high_seed(signing_key.to_seed().into())
    }

    fn sign(&self, keypair: &KeyPair, message: &[u8]) -> Result<SignatureBundle> {
        if keypair.suite() != self.suite() {
            return Err(CryptoError::SuiteMismatch {
                expected: self.suite(),
                actual: keypair.suite(),
            });
        }
        let SecretKeyMaterial::PqHigh(secret_key) = &keypair.secret_key else {
            return Err(CryptoError::SuiteMismatch {
                expected: self.suite(),
                actual: keypair.suite(),
            });
        };
        let seed: ml_dsa::Seed = secret_key
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidSecretKey)?;
        let seed = Zeroizing::new(seed);
        let signing_key = MlDsaSigningKey::<MlDsa87>::from_seed(&seed);
        let signature: MlDsaSignature<MlDsa87> = signing_key
            .try_sign(message)
            .map_err(|_| CryptoError::InvalidSignature)?;
        Ok(SignatureBundle {
            suite: self.suite(),
            public_key: keypair.public_key(),
            signature: signature.encode().to_vec(),
        })
    }

    fn verify(&self, message: &[u8], signature: &SignatureBundle) -> Result<()> {
        if signature.suite != self.suite() {
            return Err(CryptoError::SuiteMismatch {
                expected: self.suite(),
                actual: signature.suite,
            });
        }
        let encoded_public_key: MlDsaEncodedVerifyingKey<MlDsa87> = signature
            .public_key
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidPublicKey)?;
        let public_key = MlDsaVerifyingKey::<MlDsa87>::decode(&encoded_public_key);
        let signature = MlDsaSignature::<MlDsa87>::try_from(signature.signature.as_slice())
            .map_err(|_| CryptoError::InvalidSignature)?;
        public_key
            .verify(message, &signature)
            .map_err(|_| CryptoError::InvalidSignature)
    }

    fn supports_kem(&self) -> bool {
        true
    }

    fn kem_keygen(&self) -> Result<(KemPublicKey, KemSecretKey)> {
        let (secret_key, public_key) = MlKem1024::generate_keypair();
        let seed = Zeroizing::new(
            secret_key
                .to_seed()
                .ok_or(CryptoError::InvalidKemSecretKey)?,
        );
        Ok((
            KemPublicKey {
                suite: self.suite(),
                bytes: public_key.to_bytes().to_vec(),
            },
            KemSecretKey {
                suite: self.suite(),
                bytes: SecretBytes::new(seed.as_slice().to_vec()),
            },
        ))
    }

    fn kem_encapsulate(&self, public_key: &KemPublicKey) -> Result<(SharedSecret, KemCiphertext)> {
        if public_key.suite != self.suite() {
            return Err(CryptoError::SuiteMismatch {
                expected: self.suite(),
                actual: public_key.suite,
            });
        }
        let encoded_public_key: MlKemKey<EncapsulationKey1024> = public_key
            .bytes
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidKemPublicKey)?;
        let public_key = EncapsulationKey1024::new(&encoded_public_key)
            .map_err(|_| CryptoError::InvalidKemPublicKey)?;
        let (ciphertext, shared_secret) = public_key.encapsulate();
        Ok((
            SharedSecret {
                suite: self.suite(),
                bytes: SecretBytes::new(shared_secret.to_vec()),
            },
            KemCiphertext {
                suite: self.suite(),
                bytes: ciphertext.to_vec(),
            },
        ))
    }

    fn kem_decapsulate(
        &self,
        ciphertext: &KemCiphertext,
        secret_key: &KemSecretKey,
    ) -> Result<SharedSecret> {
        if ciphertext.suite != self.suite() || secret_key.suite != self.suite() {
            return Err(CryptoError::SuiteMismatch {
                expected: self.suite(),
                actual: ciphertext.suite,
            });
        }
        let ciphertext: MlKemCiphertext<MlKem1024> = ciphertext
            .bytes
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidKemCiphertext)?;
        let seed: ml_kem::Seed = secret_key
            .as_bytes()
            .try_into()
            .map_err(|_| CryptoError::InvalidKemSecretKey)?;
        let seed = Zeroizing::new(seed);
        let secret_key = DecapsulationKey1024::from_seed(*seed);
        let shared_secret = secret_key.decapsulate(&ciphertext);
        Ok(SharedSecret {
            suite: self.suite(),
            bytes: SecretBytes::new(shared_secret.to_vec()),
        })
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Ed25519Engine;

impl CryptoEngine for Ed25519Engine {
    fn suite(&self) -> CryptoSuite {
        CryptoSuite::Ed25519
    }

    fn generate_keypair(&self) -> KeyPair {
        let signing_key = SigningKey::generate(&mut OsRng);
        let public_key = signing_key.verifying_key().to_bytes().to_vec();
        KeyPair {
            suite: self.suite(),
            public_key,
            secret_key: SecretKeyMaterial::Ed25519(signing_key),
        }
    }

    fn sign(&self, keypair: &KeyPair, message: &[u8]) -> Result<SignatureBundle> {
        if keypair.suite() != self.suite() {
            return Err(CryptoError::SuiteMismatch {
                expected: self.suite(),
                actual: keypair.suite(),
            });
        }

        let SecretKeyMaterial::Ed25519(signing_key) = &keypair.secret_key else {
            return Err(CryptoError::SuiteMismatch {
                expected: self.suite(),
                actual: keypair.suite(),
            });
        };

        let signature = signing_key.sign(message);
        Ok(SignatureBundle {
            suite: self.suite(),
            public_key: keypair.public_key(),
            signature: signature.to_bytes().to_vec(),
        })
    }

    fn verify(&self, message: &[u8], signature: &SignatureBundle) -> Result<()> {
        if signature.suite != self.suite() {
            return Err(CryptoError::SuiteMismatch {
                expected: self.suite(),
                actual: signature.suite,
            });
        }

        let public_key: [u8; 32] = signature
            .public_key
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidPublicKey)?;
        let verifying_key =
            VerifyingKey::from_bytes(&public_key).map_err(|_| CryptoError::InvalidPublicKey)?;

        let signature: [u8; 64] = signature
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidSignature)?;
        let signature = Ed25519Signature::from_bytes(&signature);

        verifying_key
            .verify(message, &signature)
            .map_err(|_| CryptoError::InvalidSignature)
    }
}

impl CryptoError {
    fn from_core(error: CoreError) -> Self {
        Self::Decode(error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA3_512_EMPTY: [u8; 64] = [
        0xa6, 0x9f, 0x73, 0xcc, 0xa2, 0x3a, 0x9a, 0xc5, 0xc8, 0xb5, 0x67, 0xdc, 0x18, 0x5a, 0x75,
        0x6e, 0x97, 0xc9, 0x82, 0x16, 0x4f, 0xe2, 0x58, 0x59, 0xe0, 0xd1, 0xdc, 0xc1, 0x47, 0x5c,
        0x80, 0xa6, 0x15, 0xb2, 0x12, 0x3a, 0xf1, 0xf5, 0xf9, 0x4c, 0x11, 0xe3, 0xe9, 0x40, 0x2c,
        0x3a, 0xc5, 0x58, 0xf5, 0x00, 0x19, 0x9d, 0x95, 0xb6, 0xd3, 0xe3, 0x01, 0x75, 0x85, 0x86,
        0x28, 0x1d, 0xcd, 0x26,
    ];

    #[test]
    fn ed25519_signatures_verify_and_detect_tampering() {
        let engine = Ed25519Engine;
        let keypair = KeyPair::from_ed25519_seed([7u8; 32]);
        let message = b"nuls-mars";

        let signature = engine.sign(&keypair, message).unwrap();
        engine.verify(message, &signature).unwrap();

        assert_eq!(
            engine.verify(b"tampered", &signature).unwrap_err(),
            CryptoError::InvalidSignature
        );
    }

    #[test]
    fn pq_high_hashes_use_sha3_512_vectors_and_double_hashing() {
        let engine = PqHighEngine;
        let empty_hash = engine.hash_256(b"");
        let first = engine.hash_256(b"nuls-mars");
        let double = engine.double_hash_256(b"nuls-mars");

        assert_eq!(empty_hash.into_bytes(), SHA3_512_EMPTY);
        assert_eq!(engine.hash_512(b""), SHA3_512_EMPTY);
        assert_eq!(double, engine.hash_256(first.as_bytes()));
    }

    #[test]
    fn engine_and_registry_expose_runtime_suite_metadata() {
        let registry = CryptoRegistry::new();

        assert_eq!(PqStandardEngine.suite_name(), "pq-standard");
        assert_eq!(Ed25519Engine.suite_name(), "ed25519");
        assert_eq!(
            registry.supported_suites(),
            &[
                CryptoSuite::PqHigh,
                CryptoSuite::PqStandard,
                CryptoSuite::Ed25519
            ]
        );
        assert_eq!(registry.production_suites(), &[CryptoSuite::PqHigh]);
        assert!(registry.is_supported(CryptoSuite::PqHigh));
        assert!(registry.is_supported(CryptoSuite::PqStandard));
        assert!(registry.is_supported(CryptoSuite::Ed25519));
        assert!(!registry.is_supported(CryptoSuite::Classic));
        assert!(!registry.is_supported(CryptoSuite::PqLegacyCandidateV1));
        assert!(registry.supports_kem(CryptoSuite::PqStandard));
        assert!(!registry.supports_kem(CryptoSuite::Ed25519));
        assert!(!registry.supports_kem(CryptoSuite::Classic));
        assert_eq!(PqHighEngine.public_key_size(), 2592);
        assert_eq!(PqHighEngine.secret_key_size(), 4896);
        assert_eq!(PqHighEngine.secret_key_seed_size(), Some(32));
        assert_eq!(PqHighEngine.signature_max_size(), 4627);
        assert_eq!(PqHighEngine.kem_public_key_size(), Some(1568));
        assert_eq!(PqHighEngine.kem_secret_key_size(), Some(3168));
        assert_eq!(PqHighEngine.kem_secret_key_seed_size(), Some(64));
        assert_eq!(PqHighEngine.kem_ciphertext_size(), Some(1568));
        assert_eq!(PqHighEngine.estimated_verify_time_us(), 400);
        assert_eq!(PqHighEngine.verification_gas_cost(), 800);
        assert_eq!(PqStandardEngine.public_key_size(), 1952);
        assert_eq!(PqStandardEngine.secret_key_size(), 4032);
        assert_eq!(PqStandardEngine.secret_key_seed_size(), Some(32));
        assert_eq!(PqStandardEngine.signature_max_size(), 3309);
        assert_eq!(PqStandardEngine.kem_secret_key_size(), Some(2400));
        assert_eq!(PqStandardEngine.kem_secret_key_seed_size(), Some(64));
        assert_eq!(PqStandardEngine.estimated_verify_time_us(), 200);
        assert_eq!(PqStandardEngine.verification_gas_cost(), 500);
        assert_eq!(Ed25519Engine.public_key_size(), 32);
        assert_eq!(Ed25519Engine.secret_key_size(), 32);
        assert_eq!(Ed25519Engine.signature_max_size(), 64);
        assert_eq!(Ed25519Engine.estimated_verify_time_us(), 60);
        assert_eq!(Ed25519Engine.verification_gas_cost(), 100);
        assert_eq!(registry.public_key_size(CryptoSuite::PqHigh).unwrap(), 2592);
        assert_eq!(
            registry.signature_max_size(CryptoSuite::PqHigh).unwrap(),
            4627
        );
        assert_eq!(
            registry
                .verification_gas_cost(CryptoSuite::Ed25519)
                .unwrap(),
            100
        );
        assert_eq!(
            registry.public_key_size(CryptoSuite::Classic).unwrap_err(),
            CryptoError::UnsupportedSuite(CryptoSuite::Classic)
        );
        assert_eq!(
            registry
                .engine(CryptoSuite::PqLegacyCandidateV1)
                .err()
                .unwrap()
                .to_string(),
            CryptoError::UnsupportedSuite(CryptoSuite::PqLegacyCandidateV1).to_string()
        );
    }

    #[test]
    fn pq_standard_signatures_verify_and_detect_tampering() {
        let engine = PqStandardEngine;
        let keypair = engine.generate_keypair();
        let message = b"nuls-mars-pq-standard";

        let signature = engine.sign(&keypair, message).unwrap();

        assert_eq!(keypair.suite(), CryptoSuite::PqStandard);
        assert_eq!(signature.suite, CryptoSuite::PqStandard);
        assert_eq!(signature.suite.id(), 8);
        assert_eq!(signature.to_bytes()[0], 8);
        assert_eq!(signature.public_key.len(), 1952);
        assert_eq!(signature.signature.len(), 3309);
        engine.verify(message, &signature).unwrap();

        assert_eq!(
            engine.verify(b"tampered", &signature).unwrap_err(),
            CryptoError::InvalidSignature
        );

        let mut corrupted = signature;
        corrupted.signature[0] ^= 0x01;
        assert_eq!(
            engine.verify(message, &corrupted).unwrap_err(),
            CryptoError::InvalidSignature
        );
    }

    #[test]
    fn pq_high_seed_serializations_are_deterministic() {
        let engine = PqHighEngine;
        let signing_key = KeyPair::from_pq_high_seed([0x42; 32]);
        let signature = engine
            .sign(&signing_key, b"nuls-mars:fips-204:deterministic-vector:v3")
            .unwrap();
        let repeated_signature = engine
            .sign(&signing_key, b"nuls-mars:fips-204:deterministic-vector:v3")
            .unwrap();
        let (kem_public_key, kem_secret_key) =
            engine.kem_keypair_from_seed([0x24; ML_KEM_1024_SEED_SIZE]);
        let (repeated_kem_public_key, repeated_kem_secret_key) =
            engine.kem_keypair_from_seed([0x24; ML_KEM_1024_SEED_SIZE]);

        assert_eq!(signing_key.suite(), CryptoSuite::PqHigh);
        assert_eq!(signature, repeated_signature);
        assert_eq!(signature.public_key.len(), ML_DSA_87_PUBLIC_KEY_SIZE);
        assert_eq!(signature.signature.len(), ML_DSA_87_SIGNATURE_SIZE);
        engine
            .verify(b"nuls-mars:fips-204:deterministic-vector:v3", &signature)
            .unwrap();
        assert_eq!(kem_public_key, repeated_kem_public_key);
        assert_eq!(kem_secret_key, repeated_kem_secret_key);
        assert_eq!(kem_secret_key.as_bytes(), &[0x24; ML_KEM_1024_SEED_SIZE]);
        assert_eq!(
            NulsHash::digest(signing_key.public_key()).as_bytes().len(),
            NulsHash::LENGTH
        );
        assert_ne!(NulsHash::digest(&signature.signature), NulsHash::default());
        assert_ne!(NulsHash::digest(&kem_public_key.bytes), NulsHash::default());
    }

    #[test]
    fn pq_standard_kem_round_trips_and_detects_wrong_secret_key() {
        let engine = PqStandardEngine;
        let (public_key, secret_key) = engine.kem_keygen().unwrap();
        let (shared_secret, ciphertext) = engine.kem_encapsulate(&public_key).unwrap();
        let recovered_secret = engine.kem_decapsulate(&ciphertext, &secret_key).unwrap();

        assert_eq!(public_key.suite, CryptoSuite::PqStandard);
        assert_eq!(secret_key.suite, CryptoSuite::PqStandard);
        assert_eq!(ciphertext.suite, CryptoSuite::PqStandard);
        assert_eq!(shared_secret.suite, CryptoSuite::PqStandard);
        assert_eq!(engine.kem_public_key_size(), Some(public_key.bytes.len()));
        assert_eq!(
            engine.kem_secret_key_seed_size(),
            Some(secret_key.as_bytes().len())
        );
        assert_eq!(engine.kem_ciphertext_size(), Some(ciphertext.bytes.len()));
        assert_eq!(
            engine.shared_secret_size(),
            Some(shared_secret.as_bytes().len())
        );
        assert_eq!(public_key.bytes.len(), 1184);
        assert_eq!(secret_key.as_bytes().len(), 64);
        assert_eq!(ciphertext.bytes.len(), 1088);
        assert_eq!(shared_secret.as_bytes().len(), 32);
        assert_eq!(recovered_secret, shared_secret);

        let (_, wrong_secret_key) = engine.kem_keygen().unwrap();
        let wrong_recovered_secret = engine
            .kem_decapsulate(&ciphertext, &wrong_secret_key)
            .unwrap();

        assert_ne!(wrong_recovered_secret, shared_secret);
    }

    #[test]
    fn kem_public_material_serializes() {
        let engine = PqStandardEngine;
        let (public_key, _secret_key) = engine.kem_keygen().unwrap();
        let (_shared_secret, ciphertext) = engine.kem_encapsulate(&public_key).unwrap();

        let public_key_bytes = public_key.to_bytes();
        let mut public_key_reader = NulsReader::new(&public_key_bytes);
        let decoded_public_key = KemPublicKey::decode(&mut public_key_reader).unwrap();

        let ciphertext_bytes = ciphertext.to_bytes();
        let mut ciphertext_reader = NulsReader::new(&ciphertext_bytes);
        let decoded_ciphertext = KemCiphertext::decode(&mut ciphertext_reader).unwrap();

        assert_eq!(decoded_public_key, public_key);
        assert_eq!(decoded_ciphertext, ciphertext);
        assert!(public_key_reader.is_finished());
        assert!(ciphertext_reader.is_finished());
    }

    #[test]
    fn registry_routes_pq_high_as_default_suite() {
        let registry = CryptoRegistry::new();
        let keypair = registry.generate_default_keypair();
        let message = b"default-registry-suite";

        let signature = registry.sign(&keypair, message).unwrap();
        let bytes = signature.to_bytes();
        let mut reader = NulsReader::new(&bytes);
        let decoded = SignatureBundle::decode(&mut reader).unwrap();

        assert_eq!(registry.default_suite(), CryptoSuite::PqHigh);
        assert_eq!(keypair.suite(), CryptoSuite::PqHigh);
        assert_eq!(decoded, signature);
        assert!(reader.is_finished());
        registry.verify(message, &decoded).unwrap();
    }

    #[test]
    fn registry_never_reinterprets_legacy_suite_zero_as_final_ml_dsa() {
        let registry = CryptoRegistry::new();
        let legacy = SignatureBundle {
            suite: CryptoSuite::PqLegacyCandidateV1,
            public_key: vec![0; 1952],
            signature: vec![0; 3309],
        };
        let encoded = legacy.to_bytes();
        let mut reader = NulsReader::new(&encoded);
        let decoded = SignatureBundle::decode(&mut reader).unwrap();

        assert_eq!(encoded[0], 0);
        assert_eq!(decoded.suite, CryptoSuite::PqLegacyCandidateV1);
        assert!(reader.is_finished());
        assert_eq!(
            registry.verify(b"legacy-candidate", &decoded).unwrap_err(),
            CryptoError::UnsupportedSuite(CryptoSuite::PqLegacyCandidateV1)
        );
    }

    #[test]
    fn implementation_availability_is_hard_coded_and_pq_high_is_production_ready() {
        let registry = CryptoRegistry::new();

        assert_eq!(
            registry
                .implementation_availability(CryptoSuite::PqHigh)
                .unwrap(),
            CryptoImplementationAvailability::ProductionReady
        );
        registry
            .validate_for_production(CryptoSuite::PqHigh)
            .unwrap();
        assert!(matches!(
            registry.validate_for_production(CryptoSuite::PqStandard),
            Err(CryptoError::ProductionUseDenied {
                suite: CryptoSuite::PqStandard,
                availability: CryptoImplementationAvailability::HistoricalOnly,
            })
        ));
        assert!(matches!(
            registry.validate_for_production(CryptoSuite::Ed25519),
            Err(CryptoError::ProductionUseDenied {
                suite: CryptoSuite::Ed25519,
                availability: CryptoImplementationAvailability::HistoricalOnly,
            })
        ));
        assert_eq!(
            registry
                .validate_for_production(CryptoSuite::PqLegacyCandidateV1)
                .unwrap_err(),
            CryptoError::UnsupportedSuite(CryptoSuite::PqLegacyCandidateV1)
        );
    }

    #[test]
    fn malformed_final_pq_material_returns_typed_errors_without_panicking() {
        let engine = PqStandardEngine;
        let keypair = engine.generate_keypair();
        let valid_signature = engine.sign(&keypair, b"typed-errors").unwrap();

        let mut invalid_public_key = valid_signature.clone();
        invalid_public_key.public_key.pop();
        assert_eq!(
            engine
                .verify(b"typed-errors", &invalid_public_key)
                .unwrap_err(),
            CryptoError::InvalidPublicKey
        );

        let mut invalid_encoded_public_key = valid_signature.clone();
        invalid_encoded_public_key.public_key.fill(0xff);
        assert_eq!(
            engine
                .verify(b"typed-errors", &invalid_encoded_public_key)
                .unwrap_err(),
            CryptoError::InvalidSignature
        );

        let mut invalid_signature = valid_signature.clone();
        invalid_signature.signature.pop();
        assert_eq!(
            engine
                .verify(b"typed-errors", &invalid_signature)
                .unwrap_err(),
            CryptoError::InvalidSignature
        );

        let mut invalid_encoded_signature = valid_signature;
        invalid_encoded_signature.signature.fill(0xff);
        assert_eq!(
            engine
                .verify(b"typed-errors", &invalid_encoded_signature)
                .unwrap_err(),
            CryptoError::InvalidSignature
        );

        let invalid_kem_public_key = KemPublicKey {
            suite: CryptoSuite::PqStandard,
            bytes: vec![0; 1183],
        };
        assert_eq!(
            engine.kem_encapsulate(&invalid_kem_public_key).unwrap_err(),
            CryptoError::InvalidKemPublicKey
        );

        let invalid_encoded_kem_public_key = KemPublicKey {
            suite: CryptoSuite::PqStandard,
            bytes: vec![0xff; 1184],
        };
        assert_eq!(
            engine
                .kem_encapsulate(&invalid_encoded_kem_public_key)
                .unwrap_err(),
            CryptoError::InvalidKemPublicKey
        );

        let (_, valid_secret_key) = engine.kem_keygen().unwrap();
        let (_, valid_ciphertext) = engine
            .kem_encapsulate(&engine.kem_keygen().unwrap().0)
            .unwrap();
        let invalid_secret_key = KemSecretKey {
            suite: CryptoSuite::PqStandard,
            bytes: SecretBytes::new(vec![0; 63]),
        };
        assert_eq!(
            engine
                .kem_decapsulate(&valid_ciphertext, &invalid_secret_key)
                .unwrap_err(),
            CryptoError::InvalidKemSecretKey
        );

        let invalid_ciphertext = KemCiphertext {
            suite: CryptoSuite::PqStandard,
            bytes: vec![0; 1087],
        };
        assert_eq!(
            engine
                .kem_decapsulate(&invalid_ciphertext, &valid_secret_key)
                .unwrap_err(),
            CryptoError::InvalidKemCiphertext
        );
    }

    #[test]
    fn registry_routes_hashing_by_suite_and_rejects_unknown_hash_suite() {
        let registry = CryptoRegistry::new();
        let message = b"registry-hash";
        let pq_hash = registry.hash_256(CryptoSuite::PqStandard, message).unwrap();
        let ed25519_hash = registry.hash_256(CryptoSuite::Ed25519, message).unwrap();

        assert_eq!(pq_hash, PqStandardEngine.hash_256(message));
        assert_eq!(ed25519_hash, Ed25519Engine.hash_256(message));
        assert_eq!(
            registry
                .double_hash_256(CryptoSuite::PqStandard, message)
                .unwrap(),
            PqStandardEngine.double_hash_256(message)
        );
        assert_eq!(
            registry.hash_512(CryptoSuite::PqStandard, b"").unwrap(),
            SHA3_512_EMPTY
        );
        assert_eq!(
            registry
                .hash_256(CryptoSuite::Classic, message)
                .unwrap_err(),
            CryptoError::UnsupportedSuite(CryptoSuite::Classic)
        );
    }

    #[test]
    fn registry_routes_pq_standard_kem_and_rejects_non_kem_suite() {
        let registry = CryptoRegistry::new();
        let (public_key, secret_key) = registry.kem_keygen(CryptoSuite::PqStandard).unwrap();
        let (shared_secret, ciphertext) = registry.kem_encapsulate(&public_key).unwrap();
        let recovered_secret = registry.kem_decapsulate(&ciphertext, &secret_key).unwrap();

        assert_eq!(recovered_secret, shared_secret);
        assert_eq!(
            registry.kem_keygen(CryptoSuite::Ed25519).unwrap_err(),
            CryptoError::NotSupported {
                suite: CryptoSuite::Ed25519,
                operation: "kem_keygen",
            }
        );
    }

    #[test]
    fn signature_bundle_serializes_and_registry_verifies() {
        let registry = CryptoRegistry::new();
        let keypair = KeyPair::from_ed25519_seed([9u8; 32]);
        let message = b"registry";

        let signature = registry.sign(&keypair, message).unwrap();
        let bytes = signature.to_bytes();
        let mut reader = NulsReader::new(&bytes);
        let decoded = SignatureBundle::decode(&mut reader).unwrap();

        assert!(reader.is_finished());
        assert_eq!(decoded, signature);
        registry.verify(message, &decoded).unwrap();
    }

    #[test]
    fn identity_proof_round_trips_and_rejects_replayed_binding() {
        let keypair = KeyPair::from_ed25519_seed([7u8; 32]);
        let legitimate_static = [0x99u8; 32];
        let proof = sign_identity_proof(&keypair, &legitimate_static).unwrap();
        let bytes = proof.encode();
        let decoded = IdentityProof::decode(&bytes).unwrap();

        assert_eq!(decoded, proof);
        assert_eq!(
            decoded.remote_noise_static_pubkey, legitimate_static,
            "wire field carries the bound Noise static key"
        );
        let expected_pubkey: [u8; 32] = keypair.public_key().as_slice().try_into().unwrap();
        assert_eq!(decoded.ed25519_public_key, expected_pubkey);
        verify_identity_proof(&decoded, &legitimate_static).unwrap();

        // Replay attack: a proof signed for one Noise static key must not
        // verify against a different one.
        let bogus_static = [0x77u8; 32];
        assert_eq!(
            verify_identity_proof(&decoded, &bogus_static).unwrap_err(),
            CryptoError::InvalidSignature
        );

        // And a proof freshly signed for the wrong key still fails under
        // the legitimate one.
        let forged = sign_identity_proof(&keypair, &bogus_static).unwrap();
        assert_eq!(
            verify_identity_proof(&forged, &legitimate_static).unwrap_err(),
            CryptoError::InvalidSignature
        );

        // The PeerId derivation is deterministic across SHA3-256.
        let expected_peer_id = peer_id_from_ed25519_public_key(&expected_pubkey);
        let recomputed_peer_id = peer_id_from_ed25519_public_key(&decoded.ed25519_public_key);
        assert_eq!(expected_peer_id, recomputed_peer_id);
    }
}
