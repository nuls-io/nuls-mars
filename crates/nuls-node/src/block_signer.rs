//! Bounded Unix-socket client and standalone server for external block signing.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use nuls_block::{
    BlockHeader, BlockSigningContext, BLOCK_PROPOSER_SIGNING_DOMAIN,
    BLOCK_PROPOSER_SIGNING_VERSION, MAX_UNSIGNED_BLOCK_HEADER_BYTES,
};
use nuls_core::{Address, AddressType, ChainId, CryptoSuite, NulsHash};
use nuls_crypto::{CryptoEngine, CryptoRegistry, KeyPair, PqHighEngine, SignatureBundle};
use thiserror::Error;
use zeroize::Zeroize;

const SIGNER_PROTOCOL_MAGIC: [u8; 4] = *b"NPS4";
pub const SIGNER_PROTOCOL_VERSION: u8 = 4;
/// Includes the largest registered signature bundle (ML-DSA-87) plus its
/// public key, a block-header hash, and protocol framing. The cap remains
/// below a single 32 KiB Unix-socket frame to bound peer-controlled memory.
pub const MAX_SIGNER_FRAME_BYTES: usize = 32 * 1024;
pub const ED25519_PUBLIC_KEY_BYTES: usize = 32;
pub const ED25519_SIGNATURE_BYTES: usize = 64;
pub const ED25519_SEED_BYTES: usize = 32;
pub const PQ_HIGH_PUBLIC_KEY_BYTES: usize = 2_592;
pub const PQ_HIGH_SIGNATURE_BYTES: usize = 4_627;
const MAX_SIGNER_PUBLIC_KEY_BYTES: usize = 4_096;
const MAX_SIGNER_SIGNATURE_BYTES: usize = 16 * 1024;
const MAX_REMOTE_ERROR_MESSAGE_BYTES: usize = 256;
const PROBE_REQUEST_OPCODE: u8 = 0x01;
const SIGN_REQUEST_OPCODE: u8 = 0x02;
const PROBE_RESPONSE_OPCODE: u8 = 0x81;
const SIGN_RESPONSE_OPCODE: u8 = 0x82;
const RESPONSE_STATUS_OK: u8 = 0;
const RESPONSE_STATUS_ERROR: u8 = 1;
const COMMON_HEADER_BYTES: usize = 4 + 1 + 1 + 8;
const PROBE_REQUEST_PAYLOAD_BYTES: usize =
    COMMON_HEADER_BYTES + 2 + NulsHash::LENGTH + NulsHash::LENGTH;
const SIGN_REQUEST_FIXED_PAYLOAD_BYTES: usize = COMMON_HEADER_BYTES
    + 2
    + NulsHash::LENGTH
    + 8
    + 4
    + 2
    + NulsHash::LENGTH
    + NulsHash::LENGTH
    + 2;
pub const MAX_SIGN_REQUEST_PAYLOAD_BYTES: usize =
    SIGN_REQUEST_FIXED_PAYLOAD_BYTES + MAX_UNSIGNED_BLOCK_HEADER_BYTES;
const SIGNATURE_BUNDLE_WIRE_FIXED_BYTES: usize = 1 + 2 + 2;
const PROBE_RESPONSE_MIN_PAYLOAD_BYTES: usize =
    COMMON_HEADER_BYTES + 1 + SIGNATURE_BUNDLE_WIRE_FIXED_BYTES;
const SIGN_RESPONSE_MIN_PAYLOAD_BYTES: usize = PROBE_RESPONSE_MIN_PAYLOAD_BYTES + NulsHash::LENGTH;
const PROBE_SIGNING_DOMAIN: &[u8] = b"NULS-MARS-PROPOSER-SIGNER-PROBE";

pub const SERVER_ERROR_INVALID_REQUEST: u16 = 1;
pub const SERVER_ERROR_DOUBLE_SIGN: u16 = 2;
pub const SERVER_ERROR_INTERNAL: u16 = 3;

const JOURNAL_MANIFEST_MAGIC: [u8; 8] = *b"NPSJMNF3";
const JOURNAL_ENTRY_MAGIC: [u8; 8] = *b"NPSJENT2";
const JOURNAL_SIGNATURE_MAGIC: [u8; 8] = *b"NPSJSIG2";
const JOURNAL_MANIFEST_VERSION: u16 = 3;
const JOURNAL_ENTRY_VERSION: u16 = 2;
const JOURNAL_SIGNATURE_VERSION: u16 = 2;
const JOURNAL_MANIFEST_FILE: &str = "manifest.npsj";
const JOURNAL_LOCK_FILE: &str = ".lock";
const JOURNAL_ENTRY_PREFIX: &str = "height-";
const JOURNAL_ENTRY_SUFFIX: &str = ".npsj";
const JOURNAL_SIGNATURE_PREFIX: &str = "signature-";
const JOURNAL_SIGNATURE_SUFFIX: &str = ".npsj";
const JOURNAL_MANIFEST_BYTES: usize = 8
    + 2
    + NulsHash::LENGTH
    + NulsHash::LENGTH
    + 2
    + NulsHash::LENGTH
    + 8
    + 8
    + NulsHash::LENGTH
    + NulsHash::LENGTH;
const JOURNAL_ENTRY_BYTES: usize = 8
    + 2
    + NulsHash::LENGTH
    + 2
    + NulsHash::LENGTH
    + 8
    + 4
    + 2
    + NulsHash::LENGTH
    + NulsHash::LENGTH
    + 1
    + ED25519_SIGNATURE_BYTES
    + NulsHash::LENGTH;
const JOURNAL_SIGNATURE_MIN_BYTES: usize =
    8 + 2 + NulsHash::LENGTH + 2 + NulsHash::LENGTH + 8 + 1 + 2 + 2 + NulsHash::LENGTH;
const MAX_JOURNAL_RECORD_BYTES: usize = 32 * 1024;
const JOURNAL_STATE_RESERVED: u8 = 0;
const JOURNAL_STATE_SIGNED: u8 = 1;
const JOURNAL_STATE_SIGNED_EXTERNAL: u8 = 2;
const MAX_JOURNAL_ENTRIES: usize = 10_000_000;
const JOURNAL_MANIFEST_CHECKSUM_DOMAIN: &[u8] = b"NULS-MARS-NPS4-JOURNAL-MANIFEST";
const JOURNAL_ENTRY_CHECKSUM_DOMAIN: &[u8] = b"NULS-MARS-NPS4-JOURNAL-ENTRY";
const JOURNAL_SIGNATURE_CHECKSUM_DOMAIN: &[u8] = b"NULS-MARS-NPS4-JOURNAL-SIGNATURE";
const JOURNAL_EMPTY_COMMITMENT_DOMAIN: &[u8] = b"NULS-MARS-NPS4-JOURNAL-EMPTY-COMMITMENT";
const JOURNAL_PROJECTION_COMMITMENT_DOMAIN: &[u8] = b"NULS-MARS-NPS4-JOURNAL-PROJECTION-COMMITMENT";
const SERVER_ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(10);
const MAX_SERVER_IO_TIMEOUT: Duration = Duration::from_secs(60);
static JOURNAL_TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

pub type ProposerSignerResult<T> = std::result::Result<T, ProposerSignerError>;

#[derive(Debug, Error)]
pub enum ProposerSignerError {
    #[error("proposer signer {operation} timed out")]
    Timeout { operation: &'static str },
    #[error("proposer signer {operation} failed: {message}")]
    Io {
        operation: &'static str,
        message: String,
    },
    #[error("proposer signer frame is too large: {actual} bytes, maximum {max}")]
    FrameTooLarge { actual: usize, max: usize },
    #[error("proposer signer protocol violation: {0}")]
    Protocol(String),
    #[error("proposer signer identity is invalid: {0}")]
    Identity(String),
    #[error("proposer signer returned header hash {actual:?}, expected {expected:?}")]
    HeaderHashMismatch {
        expected: NulsHash,
        actual: NulsHash,
    },
    #[error("proposer signer rejected request with code {code}: {message}")]
    Remote { code: u16, message: String },
    #[error("proposer signer server configuration is invalid: {0}")]
    Configuration(String),
    #[error("proposer signer journal is invalid: {0}")]
    Journal(String),
    #[error("proposer signer refused a conflicting request at height {height}")]
    DoubleSignConflict { height: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposerSignerIdentity {
    pub suite: CryptoSuite,
    pub public_key: Vec<u8>,
    pub packing_address: Address,
}

/// Structured request passed to the external signer.
///
/// The signer must durably reserve a journal row before returning a signature.
/// Its uniqueness scope must include the key identity, chain, genesis, and
/// height. Round, slot, parent hash, and header hash are stored values: an
/// exact replay is idempotent, while any difference at the same height is a
/// double-sign conflict. The node never owns that journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposerSignRequest {
    pub context: BlockSigningContext,
    pub height: u64,
    pub round_index: u32,
    pub slot_index: u16,
    pub parent_hash: NulsHash,
    pub header_hash: NulsHash,
    canonical_unsigned_header: Vec<u8>,
}

impl ProposerSignRequest {
    /// Builds a request whose redundant anti-double-sign projection is
    /// derived from the same canonical unsigned header sent to the signer.
    pub fn from_header(context: BlockSigningContext, header: &BlockHeader) -> Self {
        Self {
            context,
            height: header.height,
            round_index: header.extension.round_index,
            slot_index: header.extension.slot_index_in_round,
            parent_hash: header.parent_hash,
            header_hash: header.hash(),
            canonical_unsigned_header: header.canonical_unsigned_bytes(),
        }
    }

    fn from_wire_claims(
        context: BlockSigningContext,
        height: u64,
        round_index: u32,
        slot_index: u16,
        parent_hash: NulsHash,
        header_hash: NulsHash,
        canonical_unsigned_header: Vec<u8>,
    ) -> Self {
        Self {
            context,
            height,
            round_index,
            slot_index,
            parent_hash,
            header_hash,
            canonical_unsigned_header,
        }
    }

    pub fn canonical_unsigned_header(&self) -> &[u8] {
        &self.canonical_unsigned_header
    }

    pub fn signing_preimage(&self) -> Vec<u8> {
        block_signing_preimage(self.context, self.header_hash)
    }

    fn validate_header_binding(&self) -> ProposerSignerResult<BlockHeader> {
        if self.canonical_unsigned_header.len() > MAX_UNSIGNED_BLOCK_HEADER_BYTES {
            return Err(ProposerSignerError::Protocol(format!(
                "unsigned header is {} bytes, maximum {MAX_UNSIGNED_BLOCK_HEADER_BYTES}",
                self.canonical_unsigned_header.len()
            )));
        }
        let header = BlockHeader::from_canonical_unsigned_bytes(&self.canonical_unsigned_header)
            .map_err(|error| {
                ProposerSignerError::Protocol(format!(
                    "unsigned header is not canonical and complete: {error}"
                ))
            })?;
        if header.canonical_unsigned_bytes() != self.canonical_unsigned_header {
            return Err(ProposerSignerError::Protocol(
                "unsigned header does not re-serialize canonically".to_owned(),
            ));
        }
        if self.height != header.height {
            return Err(ProposerSignerError::Protocol(format!(
                "claimed height {} does not match unsigned header height {}",
                self.height, header.height
            )));
        }
        if self.parent_hash != header.parent_hash {
            return Err(ProposerSignerError::Protocol(
                "claimed parent hash does not match unsigned header".to_owned(),
            ));
        }
        if self.round_index != header.extension.round_index {
            return Err(ProposerSignerError::Protocol(format!(
                "claimed round {} does not match unsigned header round {}",
                self.round_index, header.extension.round_index
            )));
        }
        if self.slot_index != header.extension.slot_index_in_round {
            return Err(ProposerSignerError::Protocol(format!(
                "claimed slot {} does not match unsigned header slot {}",
                self.slot_index, header.extension.slot_index_in_round
            )));
        }
        let actual_header_hash = header.hash();
        if self.header_hash != actual_header_hash {
            return Err(ProposerSignerError::HeaderHashMismatch {
                expected: actual_header_hash,
                actual: self.header_hash,
            });
        }
        Ok(header)
    }

    fn projection(&self) -> ProposerSignProjection {
        ProposerSignProjection {
            context: self.context,
            height: self.height,
            round_index: self.round_index,
            slot_index: self.slot_index,
            parent_hash: self.parent_hash,
            header_hash: self.header_hash,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ProposerSignProjection {
    context: BlockSigningContext,
    height: u64,
    round_index: u32,
    slot_index: u16,
    parent_hash: NulsHash,
    header_hash: NulsHash,
}

impl ProposerSignProjection {
    fn signing_preimage(&self) -> Vec<u8> {
        block_signing_preimage(self.context, self.header_hash)
    }
}

pub trait ProposerSigner: Send + Sync {
    fn identity(&self) -> &ProposerSignerIdentity;
    fn sign_block(&self, request: &ProposerSignRequest) -> ProposerSignerResult<SignatureBundle>;
}

#[derive(Debug)]
pub struct UnixSocketProposerSigner {
    socket_path: PathBuf,
    connect_timeout: Duration,
    io_timeout: Duration,
    context: BlockSigningContext,
    identity: ProposerSignerIdentity,
    next_request_id: AtomicU64,
}

impl UnixSocketProposerSigner {
    pub fn connect_and_probe(
        socket_path: impl AsRef<Path>,
        connect_timeout: Duration,
        io_timeout: Duration,
        context: BlockSigningContext,
        expected_packing_address: Address,
    ) -> ProposerSignerResult<Self> {
        let entropy = PqHighEngine.generate_keypair();
        let challenge = NulsHash::digest(entropy.public_key()).into_bytes();
        Self::connect_and_probe_with_challenge(
            socket_path,
            connect_timeout,
            io_timeout,
            context,
            expected_packing_address,
            challenge,
        )
    }

    fn connect_and_probe_with_challenge(
        socket_path: impl AsRef<Path>,
        connect_timeout: Duration,
        io_timeout: Duration,
        context: BlockSigningContext,
        expected_packing_address: Address,
        challenge: [u8; NulsHash::LENGTH],
    ) -> ProposerSignerResult<Self> {
        validate_client_configuration(
            socket_path.as_ref(),
            connect_timeout,
            io_timeout,
            context,
            expected_packing_address,
        )?;
        let request_id = 1;
        let request = ProbeRequest { context, challenge };
        let response = perform_rpc(
            socket_path.as_ref(),
            connect_timeout,
            io_timeout,
            &encode_probe_request(request_id, &request),
        )?;
        let proof = decode_probe_response(&response, request_id)?;
        let actual_address = Address::from_public_key(
            context.chain_id,
            AddressType::External,
            proof.suite,
            &proof.public_key,
        );
        if actual_address != expected_packing_address {
            return Err(ProposerSignerError::Identity(format!(
                "public key derives packing address {actual_address:?}, expected {expected_packing_address:?}"
            )));
        }
        CryptoRegistry::new()
            .verify(&request.signing_preimage(), &proof)
            .map_err(|error| {
                ProposerSignerError::Identity(format!("probe proof verification failed: {error}"))
            })?;

        Ok(Self {
            socket_path: socket_path.as_ref().to_path_buf(),
            connect_timeout,
            io_timeout,
            context,
            identity: ProposerSignerIdentity {
                suite: proof.suite,
                public_key: proof.public_key,
                packing_address: actual_address,
            },
            next_request_id: AtomicU64::new(2),
        })
    }

    pub fn identity(&self) -> &ProposerSignerIdentity {
        &self.identity
    }
}

impl ProposerSigner for UnixSocketProposerSigner {
    fn identity(&self) -> &ProposerSignerIdentity {
        self.identity()
    }

    fn sign_block(&self, request: &ProposerSignRequest) -> ProposerSignerResult<SignatureBundle> {
        if request.context != self.context {
            return Err(ProposerSignerError::Protocol(
                "sign request chain context differs from the probed identity".to_owned(),
            ));
        }
        if request.height == 0 {
            return Err(ProposerSignerError::Protocol(
                "network genesis blocks cannot be signed".to_owned(),
            ));
        }
        // Decode, canonicalize, and recompute locally before a single request
        // byte is sent to the independently validating signer process.
        request.validate_header_binding()?;
        let request_id = self.next_request_id.fetch_add(1, Ordering::Relaxed);
        let response = perform_rpc(
            &self.socket_path,
            self.connect_timeout,
            self.io_timeout,
            &encode_sign_request(request_id, request),
        )?;
        let signature = decode_sign_response(&response, request_id, request.header_hash)?;
        if signature.suite != self.identity.suite
            || signature.public_key != self.identity.public_key
        {
            return Err(ProposerSignerError::Identity(
                "sign response does not match the public key pinned during probe".to_owned(),
            ));
        }
        CryptoRegistry::new()
            .verify(&request.signing_preimage(), &signature)
            .map_err(|error| {
                ProposerSignerError::Protocol(format!("sign response verification failed: {error}"))
            })?;
        Ok(signature)
    }
}

/// Fixed identity and filesystem configuration for the standalone NPS4 signer.
///
/// A v3 seed file is exactly 33 bytes: `0x01 || 32-byte-seed`, where `0x01`
/// is the ML-DSA-87 suite identifier. It must be a regular file owned by the
/// effective user with mode exactly `0600`. All paths must be absolute.
/// The socket parent and journal directory must be private directories owned
/// by the effective user with mode exactly `0700`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposerSignerServerConfig {
    pub socket_path: PathBuf,
    pub seed_path: PathBuf,
    pub journal_directory: PathBuf,
    pub context: BlockSigningContext,
    pub io_timeout: Duration,
}

/// Standalone, software-key NPS4 signer over an owner-only Unix socket.
///
/// This implementation deliberately makes no HSM claim. Its ML-DSA-87 key is
/// loaded from the owner-only seed file at startup and never accepted through
/// environment variables or node configuration.
#[derive(Debug)]
pub struct UnixSocketProposerSignerServer {
    config: ProposerSignerServerConfig,
    listener: UnixListener,
    socket_device: u64,
    socket_inode: u64,
    keypair: KeyPair,
    identity: ProposerSignerIdentity,
    journal: DurableProposerJournal,
}

impl UnixSocketProposerSignerServer {
    pub fn open(config: ProposerSignerServerConfig) -> ProposerSignerResult<Self> {
        validate_server_configuration(&config)?;
        let keypair = load_owner_only_seed(&config.seed_path)?;
        let public_key = keypair.public_key();
        let identity = ProposerSignerIdentity {
            suite: keypair.suite(),
            packing_address: keypair.address(config.context.chain_id),
            public_key: public_key.clone(),
        };
        let key_id = NulsHash::digest(&public_key).into_bytes();
        let journal = DurableProposerJournal::open(
            &config.journal_directory,
            config.context,
            key_id,
            keypair.suite(),
            public_key,
        )?;
        let (listener, socket_device, socket_inode) = bind_owner_only_socket(&config.socket_path)?;

        Ok(Self {
            config,
            listener,
            socket_device,
            socket_inode,
            keypair,
            identity,
            journal,
        })
    }

    pub fn identity(&self) -> &ProposerSignerIdentity {
        &self.identity
    }

    /// Serve until `shutdown` becomes true. Connections are processed one at
    /// a time so a single journal lock totally orders all reservations.
    pub fn serve_until(mut self, shutdown: &AtomicBool) -> ProposerSignerResult<()> {
        self.listener
            .set_nonblocking(true)
            .map_err(|error| io_error("configure signer listener", error))?;
        while !shutdown.load(Ordering::Acquire) {
            match self.listener.accept() {
                Ok((stream, _)) => self.handle_connection(stream)?,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(SERVER_ACCEPT_POLL_INTERVAL);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(io_error("accept signer connection", error)),
            }
        }
        Ok(())
    }

    #[cfg(test)]
    fn serve_connections_for_test(mut self, connection_count: usize) -> ProposerSignerResult<()> {
        self.listener
            .set_nonblocking(false)
            .map_err(|error| io_error("configure signer listener", error))?;
        for _ in 0..connection_count {
            let (stream, _) = self
                .listener
                .accept()
                .map_err(|error| io_error("accept signer connection", error))?;
            self.handle_connection(stream)?;
        }
        Ok(())
    }

    fn handle_connection(&mut self, mut stream: UnixStream) -> ProposerSignerResult<()> {
        if stream
            .set_read_timeout(Some(self.config.io_timeout))
            .and_then(|()| stream.set_write_timeout(Some(self.config.io_timeout)))
            .is_err()
        {
            return Ok(());
        }
        let payload = match read_frame(&mut stream) {
            Ok(payload) => payload,
            Err(_) => return Ok(()),
        };
        let (opcode, request_id) = match decode_server_common_header(&payload) {
            Ok(header) => header,
            Err(_) => return Ok(()),
        };
        let response_opcode = match opcode {
            PROBE_REQUEST_OPCODE => PROBE_RESPONSE_OPCODE,
            SIGN_REQUEST_OPCODE => SIGN_RESPONSE_OPCODE,
            _ => return Ok(()),
        };

        match self.process_request(opcode, &payload) {
            Ok(response) => {
                let _ = write_frame(&mut stream, &response);
                Ok(())
            }
            Err(error) => {
                let (code, message, fatal) = match &error {
                    ProposerSignerError::DoubleSignConflict { .. } => (
                        SERVER_ERROR_DOUBLE_SIGN,
                        "same-height request conflicts with the durable reservation",
                        false,
                    ),
                    ProposerSignerError::Protocol(_)
                    | ProposerSignerError::Identity(_)
                    | ProposerSignerError::HeaderHashMismatch { .. } => (
                        SERVER_ERROR_INVALID_REQUEST,
                        "request is invalid for this fixed signer identity",
                        false,
                    ),
                    _ => (
                        SERVER_ERROR_INTERNAL,
                        "signer failed closed before returning a signature",
                        true,
                    ),
                };
                let response = encode_error_response(response_opcode, request_id, code, message);
                let _ = write_frame(&mut stream, &response);
                if fatal {
                    Err(error)
                } else {
                    Ok(())
                }
            }
        }
    }

    fn process_request(&mut self, opcode: u8, payload: &[u8]) -> ProposerSignerResult<Vec<u8>> {
        match opcode {
            PROBE_REQUEST_OPCODE => {
                let (request_id, request) = decode_probe_request(payload)?;
                if request.context != self.config.context {
                    return Err(ProposerSignerError::Protocol(
                        "probe context does not match the fixed signer context".to_owned(),
                    ));
                }
                let proof = CryptoRegistry::new()
                    .sign(&self.keypair, &request.signing_preimage())
                    .map_err(|error| {
                        ProposerSignerError::Journal(format!(
                            "cannot create fixed-identity probe proof: {error}"
                        ))
                    })?;
                Ok(encode_probe_success_response(request_id, &proof))
            }
            SIGN_REQUEST_OPCODE => {
                let (request_id, request) = decode_sign_request(payload)?;
                if request.context != self.config.context {
                    return Err(ProposerSignerError::Protocol(
                        "sign context does not match the fixed signer context".to_owned(),
                    ));
                }
                if request.height == 0 {
                    return Err(ProposerSignerError::Protocol(
                        "network genesis blocks cannot be signed".to_owned(),
                    ));
                }
                // Keep this validation at the signing boundary even though
                // the wire decoder also validates. No journal reservation is
                // reached without an independent canonical decode and hash.
                request.validate_header_binding()?;
                let signature = self.journal.sign_or_replay(&self.keypair, &request)?;
                Ok(encode_sign_success_response(
                    request_id,
                    &signature,
                    request.header_hash,
                ))
            }
            _ => Err(ProposerSignerError::Protocol(
                "unsupported signer request opcode".to_owned(),
            )),
        }
    }
}

impl Drop for UnixSocketProposerSignerServer {
    fn drop(&mut self) {
        let Ok(metadata) = fs::symlink_metadata(&self.config.socket_path) else {
            return;
        };
        if metadata.file_type().is_socket()
            && metadata.dev() == self.socket_device
            && metadata.ino() == self.socket_inode
        {
            let _ = fs::remove_file(&self.config.socket_path);
        }
    }
}

fn validate_server_configuration(config: &ProposerSignerServerConfig) -> ProposerSignerResult<()> {
    for (label, path) in [
        ("socket", config.socket_path.as_path()),
        ("seed", config.seed_path.as_path()),
        ("journal", config.journal_directory.as_path()),
    ] {
        if !path.is_absolute() {
            return Err(ProposerSignerError::Configuration(format!(
                "{label} path must be absolute"
            )));
        }
        if path.as_os_str().as_bytes().contains(&0) {
            return Err(ProposerSignerError::Configuration(format!(
                "{label} path contains a NUL byte"
            )));
        }
    }
    if config.io_timeout.is_zero() || config.io_timeout > MAX_SERVER_IO_TIMEOUT {
        return Err(ProposerSignerError::Configuration(
            "I/O timeout must be from 1 nanosecond through 60 seconds".to_owned(),
        ));
    }
    let socket_address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if config.socket_path.as_os_str().as_bytes().len() + 1 > socket_address.sun_path.len() {
        return Err(ProposerSignerError::Configuration(format!(
            "socket path is too long: maximum {} bytes",
            socket_address.sun_path.len().saturating_sub(1)
        )));
    }
    if config.socket_path == config.seed_path
        || config.socket_path == config.journal_directory
        || config.seed_path == config.journal_directory
    {
        return Err(ProposerSignerError::Configuration(
            "socket, seed, and journal paths must be distinct".to_owned(),
        ));
    }
    let socket_parent = path_parent(&config.socket_path);
    validate_owner_only_directory(socket_parent, "socket parent")?;
    let journal_parent = path_parent(&config.journal_directory);
    validate_owner_only_directory(journal_parent, "journal parent")?;
    Ok(())
}

fn path_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("/"))
}

fn validate_owner_only_directory(path: &Path, label: &str) -> ProposerSignerResult<()> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        ProposerSignerError::Configuration(format!(
            "cannot inspect {label} {}: {error}",
            path.display()
        ))
    })?;
    if !metadata.file_type().is_dir() {
        return Err(ProposerSignerError::Configuration(format!(
            "{label} {} is not a directory",
            path.display()
        )));
    }
    if metadata.uid() != effective_uid() {
        return Err(ProposerSignerError::Configuration(format!(
            "{label} {} is not owned by the effective user",
            path.display()
        )));
    }
    if metadata.mode() & 0o777 != 0o700 {
        return Err(ProposerSignerError::Configuration(format!(
            "{label} {} must have mode 0700",
            path.display()
        )));
    }
    Ok(())
}

fn effective_uid() -> u32 {
    unsafe { libc::geteuid() }
}

struct SeedBuffer([u8; ED25519_SEED_BYTES]);

impl Drop for SeedBuffer {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

pub(crate) fn load_owner_only_seed(path: &Path) -> ProposerSignerResult<KeyPair> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)
        .map_err(|error| {
            ProposerSignerError::Configuration(format!(
                "cannot open seed file {}: {error}",
                path.display()
            ))
        })?;
    let metadata = file.metadata().map_err(|error| {
        ProposerSignerError::Configuration(format!(
            "cannot inspect seed file {}: {error}",
            path.display()
        ))
    })?;
    validate_owner_only_regular_file(&metadata, path, "seed file")?;
    let length = metadata.len();
    if length != (ED25519_SEED_BYTES + 1) as u64 {
        return Err(ProposerSignerError::Configuration(format!(
            "seed file must contain 0x01 followed by 32 ML-DSA-87 seed bytes"
        )));
    }
    let mut suite_id = [0u8; 1];
    file.read_exact(&mut suite_id).map_err(|error| {
        ProposerSignerError::Configuration(format!("cannot read seed suite identifier: {error}"))
    })?;
    let suite = CryptoSuite::try_from(suite_id[0]).map_err(|error| {
        ProposerSignerError::Configuration(format!("invalid seed suite identifier: {error}"))
    })?;
    if suite != CryptoSuite::PqHigh {
        return Err(ProposerSignerError::Configuration(
            "only pq-high is supported in tagged proposer seed files".to_owned(),
        ));
    }
    let mut seed = SeedBuffer([0u8; ED25519_SEED_BYTES]);
    file.read_exact(&mut seed.0).map_err(|error| {
        ProposerSignerError::Configuration(format!("cannot read seed file: {error}"))
    })?;
    let mut trailing = [0u8; 1];
    if file.read(&mut trailing).map_err(|error| {
        ProposerSignerError::Configuration(format!("cannot finish reading seed file: {error}"))
    })? != 0
    {
        return Err(ProposerSignerError::Configuration(
            "seed file changed while being read".to_owned(),
        ));
    }
    let keypair = KeyPair::from_pq_high_seed(seed.0);
    seed.0.zeroize();
    Ok(keypair)
}

fn validate_owner_only_regular_file(
    metadata: &fs::Metadata,
    path: &Path,
    label: &str,
) -> ProposerSignerResult<()> {
    if !metadata.file_type().is_file() {
        return Err(ProposerSignerError::Configuration(format!(
            "{label} {} is not a regular file",
            path.display()
        )));
    }
    if metadata.uid() != effective_uid() {
        return Err(ProposerSignerError::Configuration(format!(
            "{label} {} is not owned by the effective user",
            path.display()
        )));
    }
    if metadata.mode() & 0o777 != 0o600 {
        return Err(ProposerSignerError::Configuration(format!(
            "{label} {} must have mode 0600",
            path.display()
        )));
    }
    Ok(())
}

fn bind_owner_only_socket(path: &Path) -> ProposerSignerResult<(UnixListener, u64, u64)> {
    match fs::symlink_metadata(path) {
        Ok(_) => {
            return Err(ProposerSignerError::Configuration(format!(
                "socket path {} already exists",
                path.display()
            )));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(ProposerSignerError::Configuration(format!(
                "cannot inspect socket path {}: {error}",
                path.display()
            )));
        }
    }
    let listener = UnixListener::bind(path).map_err(|error| ProposerSignerError::Io {
        operation: "bind signer socket",
        message: error.to_string(),
    })?;
    if let Err(error) = fs::set_permissions(path, fs::Permissions::from_mode(0o600)) {
        let _ = fs::remove_file(path);
        return Err(ProposerSignerError::Io {
            operation: "secure signer socket",
            message: error.to_string(),
        });
    }
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        let _ = fs::remove_file(path);
        ProposerSignerError::Io {
            operation: "verify signer socket",
            message: error.to_string(),
        }
    })?;
    if !metadata.file_type().is_socket()
        || metadata.uid() != effective_uid()
        || metadata.mode() & 0o777 != 0o600
    {
        let _ = fs::remove_file(path);
        return Err(ProposerSignerError::Configuration(
            "signer socket is not an owner-only socket".to_owned(),
        ));
    }
    Ok((listener, metadata.dev(), metadata.ino()))
}

#[derive(Debug)]
struct DurableProposerJournal {
    directory: PathBuf,
    context: BlockSigningContext,
    key_id: [u8; NulsHash::LENGTH],
    suite: CryptoSuite,
    public_key: Vec<u8>,
    manifest_public_key: [u8; NulsHash::LENGTH],
    manifest: JournalManifestState,
    _lock_file: File,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct JournalManifestState {
    entry_count: u64,
    max_height: u64,
    projection_commitment: NulsHash,
}

impl JournalManifestState {
    fn empty(
        context: BlockSigningContext,
        key_id: [u8; NulsHash::LENGTH],
        public_key: &[u8],
    ) -> Self {
        let mut preimage = Vec::with_capacity(
            JOURNAL_EMPTY_COMMITMENT_DOMAIN.len()
                + size_of::<u16>()
                + (NulsHash::LENGTH * 2)
                + public_key.len(),
        );
        preimage.extend_from_slice(JOURNAL_EMPTY_COMMITMENT_DOMAIN);
        preimage.extend_from_slice(&context.chain_id.get().to_le_bytes());
        preimage.extend_from_slice(context.genesis_commitment.as_bytes());
        preimage.extend_from_slice(&key_id);
        preimage.extend_from_slice(public_key);
        Self {
            entry_count: 0,
            max_height: 0,
            projection_commitment: NulsHash::digest(preimage),
        }
    }

    fn append(self, projection: ProposerSignProjection) -> ProposerSignerResult<Self> {
        if projection.height == 0 || (self.entry_count != 0 && projection.height <= self.max_height)
        {
            return Err(ProposerSignerError::Journal(format!(
                "new journal height {} is not above durable maximum {}",
                projection.height, self.max_height
            )));
        }
        let entry_count = self.entry_count.checked_add(1).ok_or_else(|| {
            ProposerSignerError::Journal("journal entry count overflow".to_owned())
        })?;
        let mut preimage = Vec::with_capacity(
            JOURNAL_PROJECTION_COMMITMENT_DOMAIN.len()
                + NulsHash::LENGTH
                + 2
                + NulsHash::LENGTH
                + 8
                + 4
                + 2
                + (NulsHash::LENGTH * 2),
        );
        preimage.extend_from_slice(JOURNAL_PROJECTION_COMMITMENT_DOMAIN);
        preimage.extend_from_slice(self.projection_commitment.as_bytes());
        preimage.extend_from_slice(&projection.context.chain_id.get().to_le_bytes());
        preimage.extend_from_slice(projection.context.genesis_commitment.as_bytes());
        preimage.extend_from_slice(&projection.height.to_le_bytes());
        preimage.extend_from_slice(&projection.round_index.to_le_bytes());
        preimage.extend_from_slice(&projection.slot_index.to_le_bytes());
        preimage.extend_from_slice(projection.parent_hash.as_bytes());
        preimage.extend_from_slice(projection.header_hash.as_bytes());
        Ok(Self {
            entry_count,
            max_height: projection.height,
            projection_commitment: NulsHash::digest(preimage),
        })
    }
}

impl DurableProposerJournal {
    fn open(
        directory: &Path,
        context: BlockSigningContext,
        key_id: [u8; NulsHash::LENGTH],
        suite: CryptoSuite,
        public_key: Vec<u8>,
    ) -> ProposerSignerResult<Self> {
        let expected_public_key_length = CryptoRegistry::new()
            .public_key_size(suite)
            .map_err(|error| ProposerSignerError::Journal(error.to_string()))?;
        if public_key.len() != expected_public_key_length {
            return Err(ProposerSignerError::Journal(
                "fixed signer public key has the wrong length".to_owned(),
            ));
        }
        if suite != CryptoSuite::PqHigh {
            return Err(ProposerSignerError::Journal(format!(
                "unsupported durable signer suite {suite:?}"
            )));
        }
        // Full ML-DSA-87 keys live in signed sidecars. The fixed manifest
        // commits to their SHA3-512 identity, avoiding a second variable-size
        // persistence format while keeping the manifest self-authenticating.
        let manifest_public_key = key_id;
        match fs::symlink_metadata(directory) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let mut builder = DirBuilder::new();
                builder.mode(0o700);
                builder.create(directory).map_err(|error| {
                    ProposerSignerError::Journal(format!(
                        "cannot create journal directory {}: {error}",
                        directory.display()
                    ))
                })?;
                sync_directory(path_parent(directory))?;
            }
            Err(error) => {
                return Err(ProposerSignerError::Journal(format!(
                    "cannot inspect journal directory {}: {error}",
                    directory.display()
                )));
            }
        }
        validate_owner_only_directory(directory, "journal directory")?;
        let lock_file = open_and_lock_journal(directory)?;
        cleanup_orphan_journal_temps(directory)?;
        let manifest_path = directory.join(JOURNAL_MANIFEST_FILE);
        let empty_manifest = JournalManifestState::empty(context, key_id, &public_key);
        let stored_manifest = match fs::symlink_metadata(&manifest_path) {
            Ok(_) => {
                let bytes = read_fixed_journal_file(&manifest_path, JOURNAL_MANIFEST_BYTES)?;
                Some(decode_journal_manifest(
                    &bytes,
                    context,
                    key_id,
                    &manifest_public_key,
                )?)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => {
                return Err(ProposerSignerError::Journal(format!(
                    "cannot inspect journal manifest: {error}"
                )));
            }
        };

        let mut journal = Self {
            directory: directory.to_path_buf(),
            context,
            key_id,
            suite,
            public_key,
            manifest_public_key,
            manifest: stored_manifest.unwrap_or(empty_manifest),
            _lock_file: lock_file,
        };
        let entries = journal.load_sorted_entries()?;
        if stored_manifest.is_none() {
            if !entries.is_empty() {
                return Err(ProposerSignerError::Journal(
                    "journal manifest is missing while durable entries exist".to_owned(),
                ));
            }
            journal.publish_manifest(empty_manifest)?;
        } else {
            journal.reconcile_manifest(&entries)?;
        }
        Ok(journal)
    }

    fn load_sorted_entries(&self) -> ProposerSignerResult<Vec<JournalEntry>> {
        let mut entries = Vec::new();
        let mut signature_heights = Vec::new();
        for item in fs::read_dir(&self.directory).map_err(|error| {
            ProposerSignerError::Journal(format!("cannot enumerate journal: {error}"))
        })? {
            let item = item.map_err(|error| {
                ProposerSignerError::Journal(format!("cannot enumerate journal entry: {error}"))
            })?;
            let file_name = item.file_name();
            let name = file_name.to_str().ok_or_else(|| {
                ProposerSignerError::Journal("journal contains a non-UTF-8 file name".to_owned())
            })?;
            if name == JOURNAL_MANIFEST_FILE {
                continue;
            }
            if name == JOURNAL_LOCK_FILE {
                let metadata = item.metadata().map_err(|error| {
                    ProposerSignerError::Journal(format!("cannot inspect journal lock: {error}"))
                })?;
                validate_journal_file_metadata(&metadata, &item.path(), "journal lock")?;
                if metadata.len() != 0 {
                    return Err(ProposerSignerError::Journal(
                        "journal lock file must be empty".to_owned(),
                    ));
                }
                continue;
            }
            if let Some(height) = parse_journal_signature_name(name)? {
                signature_heights.push(height);
                continue;
            }
            let height = parse_journal_entry_name(name)?;
            if entries.len() >= MAX_JOURNAL_ENTRIES {
                return Err(ProposerSignerError::Journal(format!(
                    "journal has more than {MAX_JOURNAL_ENTRIES} entries"
                )));
            }
            entries.try_reserve(1).map_err(|_| {
                ProposerSignerError::Journal(
                    "cannot allocate bounded journal entry index".to_owned(),
                )
            })?;
            let bytes = read_fixed_journal_file(&item.path(), JOURNAL_ENTRY_BYTES)?;
            entries.push(decode_journal_entry(
                &bytes,
                height,
                self.context,
                self.key_id,
                self.suite,
                &self.public_key,
            )?);
        }
        entries.sort_unstable_by_key(|entry| entry.projection.height);
        signature_heights.sort_unstable();
        for entry in &entries {
            if entry.signature.is_external() {
                let signature = self.load_external_signature(entry.projection)?;
                self.verify_fixed_identity_signature(&entry.projection, &signature)?;
            }
        }
        for height in signature_heights {
            if !entries
                .iter()
                .any(|entry| entry.projection.height == height && entry.signature.is_external())
            {
                return Err(ProposerSignerError::Journal(format!(
                    "orphan or unexpected external signature record at height {height}"
                )));
            }
        }
        Ok(entries)
    }

    fn manifest_for_entries(
        &self,
        entries: &[JournalEntry],
    ) -> ProposerSignerResult<JournalManifestState> {
        let mut manifest = JournalManifestState::empty(self.context, self.key_id, &self.public_key);
        for entry in entries {
            manifest = manifest.append(entry.projection)?;
        }
        Ok(manifest)
    }

    fn reconcile_manifest(&mut self, entries: &[JournalEntry]) -> ProposerSignerResult<()> {
        let actual = self.manifest_for_entries(entries)?;
        if actual == self.manifest {
            return Ok(());
        }
        if actual.entry_count <= self.manifest.entry_count {
            return Err(ProposerSignerError::Journal(format!(
                "journal manifest commits to {} entries through height {}, but {} entries through height {} remain",
                self.manifest.entry_count,
                self.manifest.max_height,
                actual.entry_count,
                actual.max_height
            )));
        }
        let prefix_length = usize::try_from(self.manifest.entry_count).map_err(|_| {
            ProposerSignerError::Journal(
                "manifest entry count does not fit memory bounds".to_owned(),
            )
        })?;
        let prefix = entries.get(..prefix_length).ok_or_else(|| {
            ProposerSignerError::Journal("manifest prefix exceeds available entries".to_owned())
        })?;
        if self.manifest_for_entries(prefix)? != self.manifest {
            return Err(ProposerSignerError::Journal(
                "durable entries do not extend the manifest's committed prefix".to_owned(),
            ));
        }
        if actual.entry_count != self.manifest.entry_count + 1
            || entries.last().is_some_and(JournalEntry::is_signed)
        {
            return Err(ProposerSignerError::Journal(
                "manifest may roll forward over exactly one unsigned durable reservation"
                    .to_owned(),
            ));
        }

        // An entry publication is durable before its manifest update. A crash
        // in that narrow interval leaves a verifiable suffix. Roll forward to
        // it; never delete or roll entries back. Complete directory rollback
        // still requires an external monotonic anchor and is out of scope.
        self.publish_manifest(actual)?;
        self.manifest = actual;
        Ok(())
    }

    fn publish_manifest(&self, manifest: JournalManifestState) -> ProposerSignerResult<()> {
        atomic_publish_journal_file(
            &self.directory,
            &self.directory.join(JOURNAL_MANIFEST_FILE),
            &encode_journal_manifest(
                self.context,
                self.key_id,
                &self.manifest_public_key,
                manifest,
            ),
        )
    }

    fn sign_or_replay(
        &mut self,
        keypair: &KeyPair,
        request: &ProposerSignRequest,
    ) -> ProposerSignerResult<SignatureBundle> {
        let projection = request.projection();
        let path = journal_entry_path(&self.directory, projection.height);
        let mut entry = match fs::symlink_metadata(&path) {
            Ok(_) => {
                let bytes = read_fixed_journal_file(&path, JOURNAL_ENTRY_BYTES)?;
                let existing = decode_journal_entry(
                    &bytes,
                    projection.height,
                    self.context,
                    self.key_id,
                    self.suite,
                    &self.public_key,
                )?;
                if existing.projection != projection {
                    return Err(ProposerSignerError::DoubleSignConflict {
                        height: projection.height,
                    });
                }
                if existing.signature.is_external() {
                    return self.load_external_signature(projection);
                }
                if journal_signature_path(&self.directory, projection.height).exists() {
                    let signature = self.load_external_signature(projection)?;
                    self.verify_fixed_identity_signature(&projection, &signature)?;
                    let committed = JournalEntry {
                        projection,
                        signature: JournalSignature::External,
                    };
                    atomic_publish_journal_file(
                        &self.directory,
                        &path,
                        &encode_journal_entry(self.key_id, &committed),
                    )?;
                    return Ok(signature);
                }
                existing
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if self.manifest.entry_count >= MAX_JOURNAL_ENTRIES as u64 {
                    return Err(ProposerSignerError::Journal(format!(
                        "journal reached the runtime limit of {MAX_JOURNAL_ENTRIES} entries"
                    )));
                }
                let next_manifest = self.manifest.append(projection)?;
                let reservation = JournalEntry {
                    projection,
                    signature: JournalSignature::Reserved,
                };
                let bytes = encode_journal_entry(self.key_id, &reservation);
                atomic_publish_journal_file(&self.directory, &path, &bytes)?;
                // A reservation is safe to sign only once both the entry and
                // the manifest commitment have crossed their fsync+rename
                // durability boundaries.
                self.publish_manifest(next_manifest)?;
                self.manifest = next_manifest;
                reservation
            }
            Err(error) => {
                return Err(ProposerSignerError::Journal(format!(
                    "cannot inspect height {} reservation: {error}",
                    projection.height
                )));
            }
        };

        // The reservation and its manifest commitment have both been flushed,
        // fsynced, atomically published, and followed by directory fsyncs.
        // Signing happens only after both durability boundaries.
        let signature = CryptoRegistry::new()
            .sign(keypair, &request.signing_preimage())
            .map_err(|error| {
                ProposerSignerError::Journal(format!(
                    "cannot sign durably reserved height {}: {error}",
                    projection.height
                ))
            })?;
        self.verify_fixed_identity_signature(&projection, &signature)?;
        match self.suite {
            CryptoSuite::PqHigh => {
                let signature_path = journal_signature_path(&self.directory, projection.height);
                atomic_publish_journal_file(
                    &self.directory,
                    &signature_path,
                    &encode_journal_signature(self.key_id, projection, &signature),
                )?;
                entry.signature = JournalSignature::External;
                atomic_publish_journal_file(
                    &self.directory,
                    &path,
                    &encode_journal_entry(self.key_id, &entry),
                )?;
            }
            suite => {
                return Err(ProposerSignerError::Journal(format!(
                    "unsupported durable signer suite {suite:?}"
                )));
            }
        }
        Ok(signature)
    }

    fn load_external_signature(
        &self,
        projection: ProposerSignProjection,
    ) -> ProposerSignerResult<SignatureBundle> {
        let path = journal_signature_path(&self.directory, projection.height);
        let bytes = read_bounded_journal_file(
            &path,
            JOURNAL_SIGNATURE_MIN_BYTES,
            MAX_JOURNAL_RECORD_BYTES,
        )?;
        decode_journal_signature(
            &bytes,
            self.key_id,
            self.suite,
            &self.public_key,
            projection,
        )
    }

    fn verify_fixed_identity_signature(
        &self,
        projection: &ProposerSignProjection,
        signature: &SignatureBundle,
    ) -> ProposerSignerResult<()> {
        if signature.suite != self.suite || signature.public_key != self.public_key {
            return Err(ProposerSignerError::Journal(
                "signing engine returned a bundle outside the fixed identity".to_owned(),
            ));
        }
        validate_signer_signature_bundle(signature)
            .map_err(|error| ProposerSignerError::Journal(error.to_string()))?;
        CryptoRegistry::new()
            .verify(&projection.signing_preimage(), signature)
            .map_err(|error| {
                ProposerSignerError::Journal(format!(
                    "fixed-identity signature does not verify: {error}"
                ))
            })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct JournalEntry {
    projection: ProposerSignProjection,
    signature: JournalSignature,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JournalSignature {
    Reserved,
    External,
}

impl JournalSignature {
    const fn is_external(self) -> bool {
        matches!(self, Self::External)
    }
}

impl JournalEntry {
    const fn is_signed(&self) -> bool {
        !matches!(self.signature, JournalSignature::Reserved)
    }
}

fn open_and_lock_journal(directory: &Path) -> ProposerSignerResult<File> {
    let path = directory.join(JOURNAL_LOCK_FILE);
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(&path)
        .map_err(|error| {
            ProposerSignerError::Journal(format!("cannot open journal lock: {error}"))
        })?;
    let metadata = file.metadata().map_err(|error| {
        ProposerSignerError::Journal(format!("cannot inspect journal lock: {error}"))
    })?;
    validate_journal_file_metadata(&metadata, &path, "journal lock")?;
    if metadata.len() != 0 {
        return Err(ProposerSignerError::Journal(
            "journal lock file must be empty".to_owned(),
        ));
    }
    let lock_result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if lock_result != 0 {
        let error = io::Error::last_os_error();
        return Err(ProposerSignerError::Journal(format!(
            "journal is already locked or cannot be locked: {error}"
        )));
    }
    file.sync_all().map_err(|error| {
        ProposerSignerError::Journal(format!("cannot sync journal lock: {error}"))
    })?;
    sync_directory(directory)?;
    Ok(file)
}

fn journal_entry_path(directory: &Path, height: u64) -> PathBuf {
    directory.join(format!(
        "{JOURNAL_ENTRY_PREFIX}{height:020}{JOURNAL_ENTRY_SUFFIX}"
    ))
}

fn journal_signature_path(directory: &Path, height: u64) -> PathBuf {
    directory.join(format!(
        "{JOURNAL_SIGNATURE_PREFIX}{height:020}{JOURNAL_SIGNATURE_SUFFIX}"
    ))
}

fn parse_journal_entry_name(name: &str) -> ProposerSignerResult<u64> {
    let digits = name
        .strip_prefix(JOURNAL_ENTRY_PREFIX)
        .and_then(|value| value.strip_suffix(JOURNAL_ENTRY_SUFFIX))
        .ok_or_else(|| {
            ProposerSignerError::Journal(format!("unknown file in journal directory: {name}"))
        })?;
    if digits.len() != 20 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(ProposerSignerError::Journal(format!(
            "invalid journal entry file name: {name}"
        )));
    }
    let height = digits.parse::<u64>().map_err(|_| {
        ProposerSignerError::Journal(format!("invalid journal height in file name: {name}"))
    })?;
    if journal_entry_path(Path::new(""), height)
        .file_name()
        .and_then(|v| v.to_str())
        != Some(name)
    {
        return Err(ProposerSignerError::Journal(format!(
            "non-canonical journal entry file name: {name}"
        )));
    }
    Ok(height)
}

fn parse_journal_signature_name(name: &str) -> ProposerSignerResult<Option<u64>> {
    let Some(digits) = name
        .strip_prefix(JOURNAL_SIGNATURE_PREFIX)
        .and_then(|value| value.strip_suffix(JOURNAL_SIGNATURE_SUFFIX))
    else {
        return Ok(None);
    };
    if digits.len() != 20 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(ProposerSignerError::Journal(format!(
            "invalid journal signature file name: {name}"
        )));
    }
    let height = digits.parse::<u64>().map_err(|_| {
        ProposerSignerError::Journal(format!("invalid signature height in file name: {name}"))
    })?;
    if journal_signature_path(Path::new(""), height)
        .file_name()
        .and_then(|value| value.to_str())
        != Some(name)
    {
        return Err(ProposerSignerError::Journal(format!(
            "non-canonical journal signature file name: {name}"
        )));
    }
    Ok(Some(height))
}

fn cleanup_orphan_journal_temps(directory: &Path) -> ProposerSignerResult<()> {
    let mut removed_any = false;
    for item in fs::read_dir(directory).map_err(|error| {
        ProposerSignerError::Journal(format!(
            "cannot enumerate journal publication temps: {error}"
        ))
    })? {
        let item = item.map_err(|error| {
            ProposerSignerError::Journal(format!(
                "cannot enumerate journal publication temp: {error}"
            ))
        })?;
        let file_name = item.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if !name.starts_with(".tmp-") {
            continue;
        }
        if !is_canonical_journal_temp_name(name) {
            return Err(ProposerSignerError::Journal(format!(
                "refusing unrecognized journal temp file: {name}"
            )));
        }
        let path = item.path();
        let metadata = fs::symlink_metadata(&path).map_err(|error| {
            ProposerSignerError::Journal(format!(
                "cannot inspect orphan journal temp {}: {error}",
                path.display()
            ))
        })?;
        validate_journal_file_metadata(&metadata, &path, "orphan journal temp")?;
        fs::remove_file(&path).map_err(|error| {
            ProposerSignerError::Journal(format!(
                "cannot remove orphan journal temp {}: {error}",
                path.display()
            ))
        })?;
        removed_any = true;
    }
    if removed_any {
        sync_directory(directory)?;
    }
    Ok(())
}

fn is_canonical_journal_temp_name(name: &str) -> bool {
    let Some(suffix) = name.strip_prefix(".tmp-") else {
        return false;
    };
    let mut parts = suffix.split('-');
    let (Some(pid), Some(counter), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    if pid.is_empty()
        || counter.is_empty()
        || !pid.bytes().all(|byte| byte.is_ascii_digit())
        || !counter.bytes().all(|byte| byte.is_ascii_digit())
    {
        return false;
    }
    let (Ok(pid), Ok(counter)) = (pid.parse::<u32>(), counter.parse::<u64>()) else {
        return false;
    };
    format!(".tmp-{pid}-{counter}") == name
}

fn encode_journal_manifest(
    context: BlockSigningContext,
    key_id: [u8; NulsHash::LENGTH],
    public_key: &[u8],
    manifest: JournalManifestState,
) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(JOURNAL_MANIFEST_BYTES);
    bytes.extend_from_slice(&JOURNAL_MANIFEST_MAGIC);
    bytes.extend_from_slice(&JOURNAL_MANIFEST_VERSION.to_le_bytes());
    bytes.extend_from_slice(&key_id);
    bytes.extend_from_slice(public_key);
    bytes.extend_from_slice(&context.chain_id.get().to_le_bytes());
    bytes.extend_from_slice(context.genesis_commitment.as_bytes());
    bytes.extend_from_slice(&manifest.entry_count.to_le_bytes());
    bytes.extend_from_slice(&manifest.max_height.to_le_bytes());
    bytes.extend_from_slice(manifest.projection_commitment.as_bytes());
    append_journal_checksum(JOURNAL_MANIFEST_CHECKSUM_DOMAIN, &mut bytes);
    debug_assert_eq!(bytes.len(), JOURNAL_MANIFEST_BYTES);
    bytes
}

fn decode_journal_manifest(
    bytes: &[u8],
    expected_context: BlockSigningContext,
    expected_key_id: [u8; NulsHash::LENGTH],
    expected_public_key: &[u8],
) -> ProposerSignerResult<JournalManifestState> {
    let content = verified_journal_content(
        JOURNAL_MANIFEST_CHECKSUM_DOMAIN,
        bytes,
        JOURNAL_MANIFEST_BYTES,
        "manifest",
    )?;
    let mut reader = JournalReader::new(content);
    if reader.array::<8>()? != JOURNAL_MANIFEST_MAGIC {
        return Err(ProposerSignerError::Journal(
            "invalid journal manifest magic".to_owned(),
        ));
    }
    if reader.u16()? != JOURNAL_MANIFEST_VERSION {
        return Err(ProposerSignerError::Journal(
            "unsupported journal manifest version".to_owned(),
        ));
    }
    if reader.array::<{ NulsHash::LENGTH }>()? != expected_key_id {
        return Err(ProposerSignerError::Journal(
            "journal belongs to a different key identity".to_owned(),
        ));
    }
    if reader.bytes(NulsHash::LENGTH)? != expected_public_key {
        return Err(ProposerSignerError::Journal(
            "journal public key does not match the seed file".to_owned(),
        ));
    }
    let chain_id = ChainId::new(reader.u16()?)
        .map_err(|error| ProposerSignerError::Journal(error.to_string()))?;
    let genesis_commitment = NulsHash::from_bytes(reader.array()?);
    let manifest = JournalManifestState {
        entry_count: reader.u64()?,
        max_height: reader.u64()?,
        projection_commitment: NulsHash::from_bytes(reader.array()?),
    };
    reader.finish()?;
    if BlockSigningContext::new(chain_id, genesis_commitment) != expected_context {
        return Err(ProposerSignerError::Journal(
            "journal belongs to a different chain or genesis".to_owned(),
        ));
    }
    if manifest.entry_count > MAX_JOURNAL_ENTRIES as u64 {
        return Err(ProposerSignerError::Journal(format!(
            "journal manifest exceeds the {MAX_JOURNAL_ENTRIES}-entry bound"
        )));
    }
    if (manifest.entry_count == 0) != (manifest.max_height == 0) {
        return Err(ProposerSignerError::Journal(
            "journal manifest count and maximum height are inconsistent".to_owned(),
        ));
    }
    Ok(manifest)
}

fn encode_journal_entry(key_id: [u8; NulsHash::LENGTH], entry: &JournalEntry) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(JOURNAL_ENTRY_BYTES);
    bytes.extend_from_slice(&JOURNAL_ENTRY_MAGIC);
    bytes.extend_from_slice(&JOURNAL_ENTRY_VERSION.to_le_bytes());
    bytes.extend_from_slice(&key_id);
    bytes.extend_from_slice(&entry.projection.context.chain_id.get().to_le_bytes());
    bytes.extend_from_slice(entry.projection.context.genesis_commitment.as_bytes());
    bytes.extend_from_slice(&entry.projection.height.to_le_bytes());
    bytes.extend_from_slice(&entry.projection.round_index.to_le_bytes());
    bytes.extend_from_slice(&entry.projection.slot_index.to_le_bytes());
    bytes.extend_from_slice(entry.projection.parent_hash.as_bytes());
    bytes.extend_from_slice(entry.projection.header_hash.as_bytes());
    match entry.signature {
        JournalSignature::Reserved => {
            bytes.push(JOURNAL_STATE_RESERVED);
            bytes.extend_from_slice(&[0u8; ED25519_SIGNATURE_BYTES]);
        }
        JournalSignature::External => {
            bytes.push(JOURNAL_STATE_SIGNED_EXTERNAL);
            bytes.extend_from_slice(&[0u8; ED25519_SIGNATURE_BYTES]);
        }
    }
    append_journal_checksum(JOURNAL_ENTRY_CHECKSUM_DOMAIN, &mut bytes);
    debug_assert_eq!(bytes.len(), JOURNAL_ENTRY_BYTES);
    bytes
}

fn decode_journal_entry(
    bytes: &[u8],
    expected_height: u64,
    expected_context: BlockSigningContext,
    expected_key_id: [u8; NulsHash::LENGTH],
    expected_suite: CryptoSuite,
    _public_key: &[u8],
) -> ProposerSignerResult<JournalEntry> {
    let content = verified_journal_content(
        JOURNAL_ENTRY_CHECKSUM_DOMAIN,
        bytes,
        JOURNAL_ENTRY_BYTES,
        "entry",
    )?;
    let mut reader = JournalReader::new(content);
    if reader.array::<8>()? != JOURNAL_ENTRY_MAGIC {
        return Err(ProposerSignerError::Journal(
            "invalid journal entry magic".to_owned(),
        ));
    }
    if reader.u16()? != JOURNAL_ENTRY_VERSION {
        return Err(ProposerSignerError::Journal(
            "unsupported journal entry version".to_owned(),
        ));
    }
    if reader.array::<{ NulsHash::LENGTH }>()? != expected_key_id {
        return Err(ProposerSignerError::Journal(
            "journal entry belongs to a different key identity".to_owned(),
        ));
    }
    let chain_id = ChainId::new(reader.u16()?)
        .map_err(|error| ProposerSignerError::Journal(error.to_string()))?;
    let genesis_commitment = NulsHash::from_bytes(reader.array()?);
    let context = BlockSigningContext::new(chain_id, genesis_commitment);
    if context != expected_context {
        return Err(ProposerSignerError::Journal(
            "journal entry belongs to a different chain or genesis".to_owned(),
        ));
    }
    let height = reader.u64()?;
    if height == 0 || height != expected_height {
        return Err(ProposerSignerError::Journal(
            "journal entry height is invalid or does not match its file name".to_owned(),
        ));
    }
    let projection = ProposerSignProjection {
        context,
        height,
        round_index: reader.u32()?,
        slot_index: reader.u16()?,
        parent_hash: NulsHash::from_bytes(reader.array()?),
        header_hash: NulsHash::from_bytes(reader.array()?),
    };
    let state = reader.u8()?;
    let signature_bytes = reader.array::<ED25519_SIGNATURE_BYTES>()?;
    reader.finish()?;
    let signature = match state {
        JOURNAL_STATE_RESERVED => {
            if signature_bytes != [0u8; ED25519_SIGNATURE_BYTES] {
                return Err(ProposerSignerError::Journal(
                    "reserved journal entry contains signature bytes".to_owned(),
                ));
            }
            JournalSignature::Reserved
        }
        JOURNAL_STATE_SIGNED => {
            return Err(ProposerSignerError::Journal(
                "inline signatures are not valid for an ML-DSA-87 signer journal".to_owned(),
            ));
        }
        JOURNAL_STATE_SIGNED_EXTERNAL => {
            if expected_suite != CryptoSuite::PqHigh {
                return Err(ProposerSignerError::Journal(
                    "external signature is not valid for this signer suite".to_owned(),
                ));
            }
            if signature_bytes != [0u8; ED25519_SIGNATURE_BYTES] {
                return Err(ProposerSignerError::Journal(
                    "external-signature journal entry contains inline bytes".to_owned(),
                ));
            }
            JournalSignature::External
        }
        other => {
            return Err(ProposerSignerError::Journal(format!(
                "unknown journal entry state {other}"
            )));
        }
    };
    Ok(JournalEntry {
        projection,
        signature,
    })
}

fn encode_journal_signature(
    key_id: [u8; NulsHash::LENGTH],
    projection: ProposerSignProjection,
    signature: &SignatureBundle,
) -> Vec<u8> {
    debug_assert!(validate_signer_signature_bundle(signature).is_ok());
    let mut bytes = Vec::with_capacity(
        JOURNAL_SIGNATURE_MIN_BYTES + signature.public_key.len() + signature.signature.len(),
    );
    bytes.extend_from_slice(&JOURNAL_SIGNATURE_MAGIC);
    bytes.extend_from_slice(&JOURNAL_SIGNATURE_VERSION.to_le_bytes());
    bytes.extend_from_slice(&key_id);
    bytes.extend_from_slice(&projection.context.chain_id.get().to_le_bytes());
    bytes.extend_from_slice(projection.context.genesis_commitment.as_bytes());
    bytes.extend_from_slice(&projection.height.to_le_bytes());
    bytes.push(signature.suite.id());
    bytes.extend_from_slice(&(signature.public_key.len() as u16).to_le_bytes());
    bytes.extend_from_slice(&(signature.signature.len() as u16).to_le_bytes());
    bytes.extend_from_slice(&signature.public_key);
    bytes.extend_from_slice(&signature.signature);
    append_journal_checksum(JOURNAL_SIGNATURE_CHECKSUM_DOMAIN, &mut bytes);
    debug_assert!(bytes.len() <= MAX_JOURNAL_RECORD_BYTES);
    bytes
}

fn decode_journal_signature(
    bytes: &[u8],
    expected_key_id: [u8; NulsHash::LENGTH],
    expected_suite: CryptoSuite,
    expected_public_key: &[u8],
    expected_projection: ProposerSignProjection,
) -> ProposerSignerResult<SignatureBundle> {
    let content = verified_bounded_journal_content(
        JOURNAL_SIGNATURE_CHECKSUM_DOMAIN,
        bytes,
        JOURNAL_SIGNATURE_MIN_BYTES,
        MAX_JOURNAL_RECORD_BYTES,
        "signature",
    )?;
    let mut reader = JournalReader::new(content);
    if reader.array::<8>()? != JOURNAL_SIGNATURE_MAGIC {
        return Err(ProposerSignerError::Journal(
            "invalid journal signature magic".to_owned(),
        ));
    }
    if reader.u16()? != JOURNAL_SIGNATURE_VERSION {
        return Err(ProposerSignerError::Journal(
            "unsupported journal signature version".to_owned(),
        ));
    }
    if reader.array::<{ NulsHash::LENGTH }>()? != expected_key_id {
        return Err(ProposerSignerError::Journal(
            "journal signature belongs to a different key identity".to_owned(),
        ));
    }
    let chain_id = ChainId::new(reader.u16()?)
        .map_err(|error| ProposerSignerError::Journal(error.to_string()))?;
    let genesis_commitment = NulsHash::from_bytes(reader.array()?);
    let height = reader.u64()?;
    if BlockSigningContext::new(chain_id, genesis_commitment) != expected_projection.context
        || height != expected_projection.height
    {
        return Err(ProposerSignerError::Journal(
            "journal signature belongs to a different signing projection".to_owned(),
        ));
    }
    let suite = CryptoSuite::try_from(reader.u8()?)
        .map_err(|error| ProposerSignerError::Journal(error.to_string()))?;
    let public_key_length = reader.u16()? as usize;
    let signature_length = reader.u16()? as usize;
    if public_key_length > MAX_SIGNER_PUBLIC_KEY_BYTES
        || signature_length > MAX_SIGNER_SIGNATURE_BYTES
    {
        return Err(ProposerSignerError::Journal(
            "journal signature bundle exceeds signer length bounds".to_owned(),
        ));
    }
    let signature = SignatureBundle {
        suite,
        public_key: reader.bytes(public_key_length)?.to_vec(),
        signature: reader.bytes(signature_length)?.to_vec(),
    };
    reader.finish()?;
    if signature.suite != expected_suite || signature.public_key != expected_public_key {
        return Err(ProposerSignerError::Journal(
            "journal signature does not match the fixed signer identity".to_owned(),
        ));
    }
    validate_signer_signature_bundle(&signature)
        .map_err(|error| ProposerSignerError::Journal(error.to_string()))?;
    CryptoRegistry::new()
        .verify(&expected_projection.signing_preimage(), &signature)
        .map_err(|error| {
            ProposerSignerError::Journal(format!("journal signature does not verify: {error}"))
        })?;
    Ok(signature)
}

fn append_journal_checksum(domain: &[u8], bytes: &mut Vec<u8>) {
    let mut input = Vec::with_capacity(domain.len() + bytes.len());
    input.extend_from_slice(domain);
    input.extend_from_slice(bytes);
    bytes.extend_from_slice(NulsHash::digest(input).as_bytes());
}

fn verified_journal_content<'a>(
    domain: &[u8],
    bytes: &'a [u8],
    expected_length: usize,
    label: &str,
) -> ProposerSignerResult<&'a [u8]> {
    if bytes.len() != expected_length {
        return Err(ProposerSignerError::Journal(format!(
            "journal {label} has length {}, expected {expected_length}",
            bytes.len()
        )));
    }
    let content_length = expected_length - NulsHash::LENGTH;
    let (content, checksum) = bytes.split_at(content_length);
    let mut input = Vec::with_capacity(domain.len() + content.len());
    input.extend_from_slice(domain);
    input.extend_from_slice(content);
    if NulsHash::digest(input).as_bytes().as_slice() != checksum {
        return Err(ProposerSignerError::Journal(format!(
            "journal {label} checksum mismatch"
        )));
    }
    Ok(content)
}

fn verified_bounded_journal_content<'a>(
    domain: &[u8],
    bytes: &'a [u8],
    minimum_length: usize,
    maximum_length: usize,
    label: &str,
) -> ProposerSignerResult<&'a [u8]> {
    if bytes.len() < minimum_length || bytes.len() > maximum_length {
        return Err(ProposerSignerError::Journal(format!(
            "journal {label} has length {}, expected from {minimum_length} through {maximum_length}",
            bytes.len()
        )));
    }
    let content_length = bytes
        .len()
        .checked_sub(NulsHash::LENGTH)
        .ok_or_else(|| ProposerSignerError::Journal("journal signature is truncated".to_owned()))?;
    let (content, checksum) = bytes.split_at(content_length);
    let mut input = Vec::with_capacity(domain.len() + content.len());
    input.extend_from_slice(domain);
    input.extend_from_slice(content);
    if NulsHash::digest(input).as_bytes().as_slice() != checksum {
        return Err(ProposerSignerError::Journal(format!(
            "journal {label} checksum mismatch"
        )));
    }
    Ok(content)
}

fn read_fixed_journal_file(path: &Path, expected_length: usize) -> ProposerSignerResult<Vec<u8>> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)
        .map_err(|error| {
            ProposerSignerError::Journal(format!(
                "cannot open journal file {}: {error}",
                path.display()
            ))
        })?;
    let metadata = file.metadata().map_err(|error| {
        ProposerSignerError::Journal(format!(
            "cannot inspect journal file {}: {error}",
            path.display()
        ))
    })?;
    validate_journal_file_metadata(&metadata, path, "journal file")?;
    if metadata.len() != expected_length as u64 {
        return Err(ProposerSignerError::Journal(format!(
            "journal file {} has length {}, expected {expected_length}",
            path.display(),
            metadata.len()
        )));
    }
    let mut bytes = vec![0u8; expected_length];
    file.read_exact(&mut bytes).map_err(|error| {
        ProposerSignerError::Journal(format!(
            "cannot read journal file {}: {error}",
            path.display()
        ))
    })?;
    let mut trailing = [0u8; 1];
    if file.read(&mut trailing).map_err(|error| {
        ProposerSignerError::Journal(format!(
            "cannot finish reading journal file {}: {error}",
            path.display()
        ))
    })? != 0
    {
        return Err(ProposerSignerError::Journal(format!(
            "journal file {} changed while being read",
            path.display()
        )));
    }
    Ok(bytes)
}

fn read_bounded_journal_file(
    path: &Path,
    minimum_length: usize,
    maximum_length: usize,
) -> ProposerSignerResult<Vec<u8>> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)
        .map_err(|error| {
            ProposerSignerError::Journal(format!(
                "cannot open journal file {}: {error}",
                path.display()
            ))
        })?;
    let metadata = file.metadata().map_err(|error| {
        ProposerSignerError::Journal(format!(
            "cannot inspect journal file {}: {error}",
            path.display()
        ))
    })?;
    validate_journal_file_metadata(&metadata, path, "journal file")?;
    let length = usize::try_from(metadata.len()).map_err(|_| {
        ProposerSignerError::Journal(format!("journal file {} is too large", path.display()))
    })?;
    if !(minimum_length..=maximum_length).contains(&length) {
        return Err(ProposerSignerError::Journal(format!(
            "journal file {} has length {length}, expected from {minimum_length} through {maximum_length}",
            path.display()
        )));
    }
    let mut bytes = vec![0u8; length];
    file.read_exact(&mut bytes).map_err(|error| {
        ProposerSignerError::Journal(format!(
            "cannot read journal file {}: {error}",
            path.display()
        ))
    })?;
    let mut trailing = [0u8; 1];
    if file.read(&mut trailing).map_err(|error| {
        ProposerSignerError::Journal(format!(
            "cannot finish reading journal file {}: {error}",
            path.display()
        ))
    })? != 0
    {
        return Err(ProposerSignerError::Journal(format!(
            "journal file {} changed while being read",
            path.display()
        )));
    }
    Ok(bytes)
}

fn validate_journal_file_metadata(
    metadata: &fs::Metadata,
    path: &Path,
    label: &str,
) -> ProposerSignerResult<()> {
    if !metadata.file_type().is_file()
        || metadata.uid() != effective_uid()
        || metadata.mode() & 0o777 != 0o600
    {
        return Err(ProposerSignerError::Journal(format!(
            "{label} {} must be an owner-only regular file with mode 0600",
            path.display()
        )));
    }
    Ok(())
}

fn atomic_publish_journal_file(
    directory: &Path,
    target: &Path,
    bytes: &[u8],
) -> ProposerSignerResult<()> {
    if bytes.len() > MAX_JOURNAL_RECORD_BYTES {
        return Err(ProposerSignerError::Journal(
            "journal publication exceeds the record bound".to_owned(),
        ));
    }
    let temp_name = format!(
        ".tmp-{}-{}",
        std::process::id(),
        JOURNAL_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    );
    let temp_path = directory.join(temp_name);
    let result = (|| {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(&temp_path)
            .map_err(|error| {
                ProposerSignerError::Journal(format!(
                    "cannot create journal publication file: {error}"
                ))
            })?;
        file.write_all(bytes).map_err(|error| {
            ProposerSignerError::Journal(format!("cannot write journal publication: {error}"))
        })?;
        file.flush().map_err(|error| {
            ProposerSignerError::Journal(format!("cannot flush journal publication: {error}"))
        })?;
        file.sync_all().map_err(|error| {
            ProposerSignerError::Journal(format!("cannot fsync journal publication: {error}"))
        })?;
        drop(file);
        fs::rename(&temp_path, target).map_err(|error| {
            ProposerSignerError::Journal(format!(
                "cannot atomically publish journal record: {error}"
            ))
        })?;
        sync_directory(directory)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    result
}

fn sync_directory(directory: &Path) -> ProposerSignerResult<()> {
    File::open(directory)
        .and_then(|file| file.sync_all())
        .map_err(|error| {
            ProposerSignerError::Journal(format!(
                "cannot fsync directory {}: {error}",
                directory.display()
            ))
        })
}

struct JournalReader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> JournalReader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn bytes(&mut self, length: usize) -> ProposerSignerResult<&'a [u8]> {
        let end = self
            .position
            .checked_add(length)
            .ok_or_else(|| ProposerSignerError::Journal("journal offset overflow".to_owned()))?;
        let value = self
            .bytes
            .get(self.position..end)
            .ok_or_else(|| ProposerSignerError::Journal("truncated journal record".to_owned()))?;
        self.position = end;
        Ok(value)
    }

    fn array<const N: usize>(&mut self) -> ProposerSignerResult<[u8; N]> {
        self.bytes(N)?
            .try_into()
            .map_err(|_| ProposerSignerError::Journal("invalid journal array".to_owned()))
    }

    fn u8(&mut self) -> ProposerSignerResult<u8> {
        Ok(self.array::<1>()?[0])
    }

    fn u16(&mut self) -> ProposerSignerResult<u16> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    fn u32(&mut self) -> ProposerSignerResult<u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    fn u64(&mut self) -> ProposerSignerResult<u64> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    fn finish(&self) -> ProposerSignerResult<()> {
        if self.position != self.bytes.len() {
            return Err(ProposerSignerError::Journal(
                "journal record has trailing bytes".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ProbeRequest {
    context: BlockSigningContext,
    challenge: [u8; NulsHash::LENGTH],
}

impl ProbeRequest {
    fn signing_preimage(&self) -> Vec<u8> {
        let mut preimage =
            Vec::with_capacity(PROBE_SIGNING_DOMAIN.len() + 1 + 2 + (NulsHash::LENGTH * 2));
        preimage.extend_from_slice(PROBE_SIGNING_DOMAIN);
        preimage.push(SIGNER_PROTOCOL_VERSION);
        preimage.extend_from_slice(&self.context.chain_id.get().to_le_bytes());
        preimage.extend_from_slice(self.context.genesis_commitment.as_bytes());
        preimage.extend_from_slice(&self.challenge);
        preimage
    }
}

fn block_signing_preimage(context: BlockSigningContext, header_hash: NulsHash) -> Vec<u8> {
    let mut preimage =
        Vec::with_capacity(BLOCK_PROPOSER_SIGNING_DOMAIN.len() + 1 + 2 + NulsHash::LENGTH * 2);
    preimage.extend_from_slice(BLOCK_PROPOSER_SIGNING_DOMAIN);
    preimage.push(BLOCK_PROPOSER_SIGNING_VERSION);
    preimage.extend_from_slice(&context.chain_id.get().to_le_bytes());
    preimage.extend_from_slice(context.genesis_commitment.as_bytes());
    preimage.extend_from_slice(header_hash.as_bytes());
    preimage
}

fn validate_client_configuration(
    socket_path: &Path,
    connect_timeout: Duration,
    io_timeout: Duration,
    context: BlockSigningContext,
    expected_packing_address: Address,
) -> ProposerSignerResult<()> {
    if !socket_path.is_absolute() {
        return Err(ProposerSignerError::Identity(
            "socket path must be absolute".to_owned(),
        ));
    }
    if connect_timeout.is_zero() || io_timeout.is_zero() {
        return Err(ProposerSignerError::Identity(
            "connect and I/O timeouts must be non-zero".to_owned(),
        ));
    }
    if expected_packing_address.chain_id() != context.chain_id {
        return Err(ProposerSignerError::Identity(
            "expected packing address belongs to a different chain".to_owned(),
        ));
    }
    if expected_packing_address.address_type() != AddressType::External {
        return Err(ProposerSignerError::Identity(
            "expected packing address must be external".to_owned(),
        ));
    }
    if !CryptoRegistry::new().is_supported(expected_packing_address.crypto_suite()) {
        return Err(ProposerSignerError::Identity(format!(
            "NPS4 does not support packing address suite {:?}",
            expected_packing_address.crypto_suite()
        )));
    }
    Ok(())
}

fn perform_rpc(
    socket_path: &Path,
    connect_timeout: Duration,
    io_timeout: Duration,
    request: &[u8],
) -> ProposerSignerResult<Vec<u8>> {
    let mut stream = connect_unix_with_timeout(socket_path, connect_timeout)?;
    stream
        .set_read_timeout(Some(io_timeout))
        .map_err(|error| io_error("configure read timeout", error))?;
    stream
        .set_write_timeout(Some(io_timeout))
        .map_err(|error| io_error("configure write timeout", error))?;
    write_frame(&mut stream, request)?;
    read_frame(&mut stream)
}

fn connect_unix_with_timeout(
    socket_path: &Path,
    timeout: Duration,
) -> ProposerSignerResult<UnixStream> {
    let path = socket_path.as_os_str().as_bytes();
    if path.contains(&0) {
        return Err(ProposerSignerError::Identity(
            "socket path contains a NUL byte".to_owned(),
        ));
    }
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if path.len() + 1 > address.sun_path.len() {
        return Err(ProposerSignerError::Identity(format!(
            "socket path is too long: {} bytes, maximum {}",
            path.len(),
            address.sun_path.len().saturating_sub(1)
        )));
    }
    address.sun_family = libc::AF_UNIX as _;
    for (destination, source) in address.sun_path.iter_mut().zip(path.iter().copied()) {
        *destination = source as libc::c_char;
    }
    let address_length = std::mem::offset_of!(libc::sockaddr_un, sun_path) + path.len() + 1;
    #[cfg(any(
        target_os = "dragonfly",
        target_os = "freebsd",
        target_os = "ios",
        target_os = "macos",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    {
        address.sun_len = u8::try_from(address_length).map_err(|_| {
            ProposerSignerError::Identity("socket address length exceeds u8".to_owned())
        })?;
    }

    let raw_fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    if raw_fd < 0 {
        return Err(io_error("connect", io::Error::last_os_error()));
    }
    let owned_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let file_status = unsafe { libc::fcntl(owned_fd.as_raw_fd(), libc::F_GETFL) };
    if file_status < 0 {
        return Err(io_error("connect", io::Error::last_os_error()));
    }
    if unsafe {
        libc::fcntl(
            owned_fd.as_raw_fd(),
            libc::F_SETFL,
            file_status | libc::O_NONBLOCK,
        )
    } < 0
    {
        return Err(io_error("connect", io::Error::last_os_error()));
    }
    let descriptor_flags = unsafe { libc::fcntl(owned_fd.as_raw_fd(), libc::F_GETFD) };
    if descriptor_flags >= 0 {
        let _ = unsafe {
            libc::fcntl(
                owned_fd.as_raw_fd(),
                libc::F_SETFD,
                descriptor_flags | libc::FD_CLOEXEC,
            )
        };
    }

    let connected = unsafe {
        libc::connect(
            owned_fd.as_raw_fd(),
            (&raw const address).cast::<libc::sockaddr>(),
            address_length as libc::socklen_t,
        )
    };
    if connected < 0 {
        let error = io::Error::last_os_error();
        let code = error.raw_os_error().unwrap_or_default();
        if code != libc::EINPROGRESS && code != libc::EWOULDBLOCK && code != libc::EAGAIN {
            return Err(io_error("connect", error));
        }
        wait_until_connected(owned_fd.as_raw_fd(), timeout)?;
    }

    if unsafe { libc::fcntl(owned_fd.as_raw_fd(), libc::F_SETFL, file_status) } < 0 {
        return Err(io_error("connect", io::Error::last_os_error()));
    }
    let raw_fd = owned_fd.into_raw_fd();
    Ok(unsafe { UnixStream::from_raw_fd(raw_fd) })
}

fn wait_until_connected(raw_fd: libc::c_int, timeout: Duration) -> ProposerSignerResult<()> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| ProposerSignerError::Identity("connect timeout is too large".to_owned()))?;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(ProposerSignerError::Timeout {
                operation: "connect",
            });
        }
        let timeout_ms = remaining
            .as_millis()
            .saturating_add(1)
            .min(i32::MAX as u128) as i32;
        let mut poll_fd = libc::pollfd {
            fd: raw_fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        let result = unsafe { libc::poll(&mut poll_fd, 1, timeout_ms) };
        if result == 0 {
            return Err(ProposerSignerError::Timeout {
                operation: "connect",
            });
        }
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(io_error("connect", error));
        }

        let mut socket_error: libc::c_int = 0;
        let mut socket_error_length = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                raw_fd,
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&raw mut socket_error).cast::<libc::c_void>(),
                &mut socket_error_length,
            )
        } < 0
        {
            return Err(io_error("connect", io::Error::last_os_error()));
        }
        if socket_error != 0 {
            return Err(io_error(
                "connect",
                io::Error::from_raw_os_error(socket_error),
            ));
        }
        return Ok(());
    }
}

fn io_error(operation: &'static str, error: io::Error) -> ProposerSignerError {
    if matches!(
        error.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ) {
        ProposerSignerError::Timeout { operation }
    } else {
        ProposerSignerError::Io {
            operation,
            message: error.to_string(),
        }
    }
}

fn write_frame(writer: &mut impl Write, payload: &[u8]) -> ProposerSignerResult<()> {
    if payload.len() > MAX_SIGNER_FRAME_BYTES {
        return Err(ProposerSignerError::FrameTooLarge {
            actual: payload.len(),
            max: MAX_SIGNER_FRAME_BYTES,
        });
    }
    writer
        .write_all(&(payload.len() as u32).to_be_bytes())
        .map_err(|error| io_error("write", error))?;
    writer
        .write_all(payload)
        .map_err(|error| io_error("write", error))?;
    writer.flush().map_err(|error| io_error("write", error))
}

fn read_frame(reader: &mut impl Read) -> ProposerSignerResult<Vec<u8>> {
    let mut length = [0u8; 4];
    reader
        .read_exact(&mut length)
        .map_err(|error| io_error("read", error))?;
    let length = u32::from_be_bytes(length) as usize;
    if length > MAX_SIGNER_FRAME_BYTES {
        return Err(ProposerSignerError::FrameTooLarge {
            actual: length,
            max: MAX_SIGNER_FRAME_BYTES,
        });
    }
    if length == 0 {
        return Err(ProposerSignerError::Protocol(
            "empty frames are not allowed".to_owned(),
        ));
    }
    let mut payload = vec![0u8; length];
    reader
        .read_exact(&mut payload)
        .map_err(|error| io_error("read", error))?;
    Ok(payload)
}

fn encode_common_header(opcode: u8, request_id: u64, capacity: usize) -> Vec<u8> {
    let mut payload = Vec::with_capacity(capacity);
    payload.extend_from_slice(&SIGNER_PROTOCOL_MAGIC);
    payload.push(SIGNER_PROTOCOL_VERSION);
    payload.push(opcode);
    payload.extend_from_slice(&request_id.to_le_bytes());
    payload
}

fn encode_probe_request(request_id: u64, request: &ProbeRequest) -> Vec<u8> {
    let mut payload = encode_common_header(
        PROBE_REQUEST_OPCODE,
        request_id,
        PROBE_REQUEST_PAYLOAD_BYTES,
    );
    payload.extend_from_slice(&request.context.chain_id.get().to_le_bytes());
    payload.extend_from_slice(request.context.genesis_commitment.as_bytes());
    payload.extend_from_slice(&request.challenge);
    payload
}

fn encode_sign_request(request_id: u64, request: &ProposerSignRequest) -> Vec<u8> {
    debug_assert!(request.canonical_unsigned_header.len() <= MAX_UNSIGNED_BLOCK_HEADER_BYTES);
    let payload_length = SIGN_REQUEST_FIXED_PAYLOAD_BYTES
        .checked_add(request.canonical_unsigned_header.len())
        .expect("bounded signer request length");
    debug_assert!(payload_length <= MAX_SIGNER_FRAME_BYTES);
    let mut payload = encode_common_header(SIGN_REQUEST_OPCODE, request_id, payload_length);
    payload.extend_from_slice(&request.context.chain_id.get().to_le_bytes());
    payload.extend_from_slice(request.context.genesis_commitment.as_bytes());
    payload.extend_from_slice(&request.height.to_le_bytes());
    payload.extend_from_slice(&request.round_index.to_le_bytes());
    payload.extend_from_slice(&request.slot_index.to_le_bytes());
    payload.extend_from_slice(request.parent_hash.as_bytes());
    payload.extend_from_slice(request.header_hash.as_bytes());
    payload.extend_from_slice(&(request.canonical_unsigned_header.len() as u16).to_le_bytes());
    payload.extend_from_slice(&request.canonical_unsigned_header);
    payload
}

fn decode_common_header(
    reader: &mut WireReader<'_>,
    expected_opcode: u8,
) -> ProposerSignerResult<u64> {
    if reader.array::<4>()? != SIGNER_PROTOCOL_MAGIC {
        return Err(ProposerSignerError::Protocol(
            "invalid protocol magic".to_owned(),
        ));
    }
    let version = reader.u8()?;
    if version != SIGNER_PROTOCOL_VERSION {
        return Err(ProposerSignerError::Protocol(format!(
            "unsupported protocol version {version}"
        )));
    }
    let opcode = reader.u8()?;
    if opcode != expected_opcode {
        return Err(ProposerSignerError::Protocol(format!(
            "unexpected opcode {opcode:#04x}, expected {expected_opcode:#04x}"
        )));
    }
    reader.u64()
}

fn decode_server_common_header(payload: &[u8]) -> ProposerSignerResult<(u8, u64)> {
    let mut reader = WireReader::new(payload);
    if reader.array::<4>()? != SIGNER_PROTOCOL_MAGIC {
        return Err(ProposerSignerError::Protocol(
            "invalid protocol magic".to_owned(),
        ));
    }
    let version = reader.u8()?;
    if version != SIGNER_PROTOCOL_VERSION {
        return Err(ProposerSignerError::Protocol(format!(
            "unsupported protocol version {version}"
        )));
    }
    Ok((reader.u8()?, reader.u64()?))
}

fn decode_probe_request(payload: &[u8]) -> ProposerSignerResult<(u64, ProbeRequest)> {
    let mut reader = WireReader::new(payload);
    let request_id = decode_common_header(&mut reader, PROBE_REQUEST_OPCODE)?;
    let chain_id = nuls_core::ChainId::new(reader.u16()?)
        .map_err(|error| ProposerSignerError::Protocol(error.to_string()))?;
    let genesis_commitment = NulsHash::from_bytes(reader.array()?);
    let challenge = reader.array()?;
    reader.finish()?;
    Ok((
        request_id,
        ProbeRequest {
            context: BlockSigningContext::new(chain_id, genesis_commitment),
            challenge,
        },
    ))
}

fn decode_sign_request(payload: &[u8]) -> ProposerSignerResult<(u64, ProposerSignRequest)> {
    let mut reader = WireReader::new(payload);
    let request_id = decode_common_header(&mut reader, SIGN_REQUEST_OPCODE)?;
    let chain_id = nuls_core::ChainId::new(reader.u16()?)
        .map_err(|error| ProposerSignerError::Protocol(error.to_string()))?;
    let genesis_commitment = NulsHash::from_bytes(reader.array()?);
    let height = reader.u64()?;
    let round_index = reader.u32()?;
    let slot_index = reader.u16()?;
    let parent_hash = NulsHash::from_bytes(reader.array()?);
    let header_hash = NulsHash::from_bytes(reader.array()?);
    let header_length = reader.u16()? as usize;
    if header_length > MAX_UNSIGNED_BLOCK_HEADER_BYTES {
        return Err(ProposerSignerError::Protocol(format!(
            "unsigned header declares {header_length} bytes, maximum {MAX_UNSIGNED_BLOCK_HEADER_BYTES}"
        )));
    }
    // The declared length is bounded before copying into owned request state.
    let canonical_unsigned_header = reader.bytes(header_length)?.to_vec();
    reader.finish()?;
    let request = ProposerSignRequest::from_wire_claims(
        BlockSigningContext::new(chain_id, genesis_commitment),
        height,
        round_index,
        slot_index,
        parent_hash,
        header_hash,
        canonical_unsigned_header,
    );
    request.validate_header_binding()?;
    Ok((request_id, request))
}

fn encode_probe_success_response(request_id: u64, proof: &SignatureBundle) -> Vec<u8> {
    let capacity = PROBE_RESPONSE_MIN_PAYLOAD_BYTES
        .checked_add(proof.public_key.len())
        .and_then(|length| length.checked_add(proof.signature.len()))
        .expect("bounded probe response length");
    let mut payload = encode_common_header(PROBE_RESPONSE_OPCODE, request_id, capacity);
    payload.push(RESPONSE_STATUS_OK);
    encode_signature_bundle(&mut payload, proof);
    payload
}

fn encode_sign_success_response(
    request_id: u64,
    signature: &SignatureBundle,
    header_hash: NulsHash,
) -> Vec<u8> {
    let capacity = SIGN_RESPONSE_MIN_PAYLOAD_BYTES
        .checked_add(signature.public_key.len())
        .and_then(|length| length.checked_add(signature.signature.len()))
        .expect("bounded sign response length");
    let mut payload = encode_common_header(SIGN_RESPONSE_OPCODE, request_id, capacity);
    payload.push(RESPONSE_STATUS_OK);
    encode_signature_bundle(&mut payload, signature);
    payload.extend_from_slice(header_hash.as_bytes());
    payload
}

fn encode_signature_bundle(out: &mut Vec<u8>, bundle: &SignatureBundle) {
    debug_assert!(validate_signer_signature_bundle(bundle).is_ok());
    out.push(bundle.suite.id());
    out.extend_from_slice(&(bundle.public_key.len() as u16).to_le_bytes());
    out.extend_from_slice(&(bundle.signature.len() as u16).to_le_bytes());
    out.extend_from_slice(&bundle.public_key);
    out.extend_from_slice(&bundle.signature);
}

fn encode_error_response(opcode: u8, request_id: u64, code: u16, message: &str) -> Vec<u8> {
    let mut message_length = message.len().min(MAX_REMOTE_ERROR_MESSAGE_BYTES);
    while !message.is_char_boundary(message_length) {
        message_length -= 1;
    }
    let message = &message.as_bytes()[..message_length];
    let mut payload = encode_common_header(
        opcode,
        request_id,
        COMMON_HEADER_BYTES + 1 + 2 + 2 + message.len(),
    );
    payload.push(RESPONSE_STATUS_ERROR);
    payload.extend_from_slice(&code.to_le_bytes());
    payload.extend_from_slice(&(message.len() as u16).to_le_bytes());
    payload.extend_from_slice(message);
    debug_assert!(payload.len() <= MAX_SIGNER_FRAME_BYTES);
    payload
}

fn decode_probe_response(
    payload: &[u8],
    expected_request_id: u64,
) -> ProposerSignerResult<SignatureBundle> {
    let mut reader = WireReader::new(payload);
    let request_id = decode_common_header(&mut reader, PROBE_RESPONSE_OPCODE)?;
    validate_request_id(request_id, expected_request_id)?;
    decode_response_status(&mut reader)?;
    let signature = decode_signature_bundle(&mut reader)?;
    reader.finish()?;
    Ok(signature)
}

fn decode_sign_response(
    payload: &[u8],
    expected_request_id: u64,
    expected_header_hash: NulsHash,
) -> ProposerSignerResult<SignatureBundle> {
    let mut reader = WireReader::new(payload);
    let request_id = decode_common_header(&mut reader, SIGN_RESPONSE_OPCODE)?;
    validate_request_id(request_id, expected_request_id)?;
    decode_response_status(&mut reader)?;
    let signature = decode_signature_bundle(&mut reader)?;
    let actual_header_hash = NulsHash::from_bytes(reader.array()?);
    if actual_header_hash != expected_header_hash {
        return Err(ProposerSignerError::HeaderHashMismatch {
            expected: expected_header_hash,
            actual: actual_header_hash,
        });
    }
    reader.finish()?;
    Ok(signature)
}

fn validate_request_id(actual: u64, expected: u64) -> ProposerSignerResult<()> {
    if actual != expected {
        return Err(ProposerSignerError::Protocol(format!(
            "response request id {actual} does not match {expected}"
        )));
    }
    Ok(())
}

fn decode_response_status(reader: &mut WireReader<'_>) -> ProposerSignerResult<()> {
    match reader.u8()? {
        RESPONSE_STATUS_OK => Ok(()),
        RESPONSE_STATUS_ERROR => {
            let code = reader.u16()?;
            let message_length = reader.u16()? as usize;
            if message_length > MAX_REMOTE_ERROR_MESSAGE_BYTES {
                return Err(ProposerSignerError::Protocol(format!(
                    "remote error message is too large: {message_length} bytes"
                )));
            }
            let message = std::str::from_utf8(reader.bytes(message_length)?)
                .map_err(|_| {
                    ProposerSignerError::Protocol(
                        "remote error message is not valid UTF-8".to_owned(),
                    )
                })?
                .to_owned();
            reader.finish()?;
            Err(ProposerSignerError::Remote { code, message })
        }
        status => Err(ProposerSignerError::Protocol(format!(
            "unknown response status {status}"
        ))),
    }
}

fn decode_signature_bundle(reader: &mut WireReader<'_>) -> ProposerSignerResult<SignatureBundle> {
    let suite = CryptoSuite::try_from(reader.u8()?)
        .map_err(|error| ProposerSignerError::Protocol(error.to_string()))?;
    if !CryptoRegistry::new().is_supported(suite) {
        return Err(ProposerSignerError::Protocol(format!(
            "NPS4 does not support signer suite {suite:?}"
        )));
    }
    let public_key_length = reader.u16()? as usize;
    let signature_length = reader.u16()? as usize;
    if public_key_length > MAX_SIGNER_PUBLIC_KEY_BYTES {
        return Err(ProposerSignerError::Protocol(format!(
            "signer public key is too large: {public_key_length} bytes"
        )));
    }
    if signature_length > MAX_SIGNER_SIGNATURE_BYTES {
        return Err(ProposerSignerError::Protocol(format!(
            "signer signature is too large: {signature_length} bytes"
        )));
    }
    let bundle = SignatureBundle {
        suite,
        public_key: reader.bytes(public_key_length)?.to_vec(),
        signature: reader.bytes(signature_length)?.to_vec(),
    };
    validate_signer_signature_bundle(&bundle)?;
    Ok(bundle)
}

fn validate_signer_signature_bundle(bundle: &SignatureBundle) -> ProposerSignerResult<()> {
    let registry = CryptoRegistry::new();
    let expected_public_key_length = registry
        .public_key_size(bundle.suite)
        .map_err(|error| ProposerSignerError::Protocol(error.to_string()))?;
    let expected_signature_length = registry
        .signature_max_size(bundle.suite)
        .map_err(|error| ProposerSignerError::Protocol(error.to_string()))?;
    if bundle.public_key.len() != expected_public_key_length
        || bundle.signature.len() != expected_signature_length
    {
        return Err(ProposerSignerError::Protocol(format!(
            "invalid {:?} signer bundle lengths: public key {} (expected {}), signature {} (expected {})",
            bundle.suite,
            bundle.public_key.len(),
            expected_public_key_length,
            bundle.signature.len(),
            expected_signature_length
        )));
    }
    Ok(())
}

struct WireReader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> WireReader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn bytes(&mut self, length: usize) -> ProposerSignerResult<&'a [u8]> {
        let end = self
            .position
            .checked_add(length)
            .ok_or_else(|| ProposerSignerError::Protocol("wire offset overflow".to_owned()))?;
        let value = self
            .bytes
            .get(self.position..end)
            .ok_or_else(|| ProposerSignerError::Protocol("truncated wire payload".to_owned()))?;
        self.position = end;
        Ok(value)
    }

    fn array<const N: usize>(&mut self) -> ProposerSignerResult<[u8; N]> {
        self.bytes(N)?
            .try_into()
            .map_err(|_| ProposerSignerError::Protocol("invalid fixed byte array".to_owned()))
    }

    fn u8(&mut self) -> ProposerSignerResult<u8> {
        Ok(self.array::<1>()?[0])
    }

    fn u16(&mut self) -> ProposerSignerResult<u16> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    fn u32(&mut self) -> ProposerSignerResult<u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    fn u64(&mut self) -> ProposerSignerResult<u64> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    fn finish(&self) -> ProposerSignerResult<()> {
        if self.position != self.bytes.len() {
            return Err(ProposerSignerError::Protocol(format!(
                "{} trailing wire bytes",
                self.bytes.len() - self.position
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) struct FakeProposerSigner {
    context: BlockSigningContext,
    keypair: KeyPair,
    identity: ProposerSignerIdentity,
    requests: std::sync::Mutex<Vec<ProposerSignRequest>>,
}

#[cfg(test)]
impl FakeProposerSigner {
    pub(crate) fn new(context: BlockSigningContext, keypair: KeyPair) -> Self {
        let packing_address = keypair.address(context.chain_id);
        Self {
            context,
            identity: ProposerSignerIdentity {
                suite: keypair.suite(),
                public_key: keypair.public_key(),
                packing_address,
            },
            keypair,
            requests: std::sync::Mutex::new(Vec::new()),
        }
    }

    pub(crate) fn requests(&self) -> Vec<ProposerSignRequest> {
        self.requests.lock().unwrap().clone()
    }
}

#[cfg(test)]
impl ProposerSigner for FakeProposerSigner {
    fn identity(&self) -> &ProposerSignerIdentity {
        &self.identity
    }

    fn sign_block(&self, request: &ProposerSignRequest) -> ProposerSignerResult<SignatureBundle> {
        if request.context != self.context {
            return Err(ProposerSignerError::Protocol(
                "fake signer context mismatch".to_owned(),
            ));
        }
        request.validate_header_binding()?;
        self.requests.lock().unwrap().push(request.clone());
        CryptoRegistry::new()
            .sign(&self.keypair, &request.signing_preimage())
            .map_err(|error| ProposerSignerError::Protocol(error.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use std::fs::{self, OpenOptions};
    use std::io::Cursor;
    use std::io::Write as _;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;
    use std::time::Duration;

    use nuls_block::{
        BlockExtension, BlockHeader, BlockSigningContext, BLOCK_PROPOSER_SIGNING_DOMAIN,
        BLOCK_PROPOSER_SIGNING_VERSION,
    };
    use nuls_core::{ChainId, CryptoSuite, NulsHash};
    use nuls_crypto::{CryptoRegistry, KeyPair, SignatureBundle};

    use super::*;

    static SOCKET_COUNTER: AtomicU64 = AtomicU64::new(1);

    fn context() -> BlockSigningContext {
        BlockSigningContext::new(
            ChainId::new(7).unwrap(),
            NulsHash::digest(b"mainnet-genesis"),
        )
    }

    fn request() -> ProposerSignRequest {
        request_at(42, b"header")
    }

    fn request_at(height: u64, discriminator: &[u8]) -> ProposerSignRequest {
        let header = unsigned_header(NulsHash::digest(b"parent"), height, 9, 3, discriminator);
        ProposerSignRequest::from_header(context(), &header)
    }

    fn unsigned_header(
        parent_hash: NulsHash,
        height: u64,
        round_index: u32,
        slot_index: u16,
        discriminator: &[u8],
    ) -> BlockHeader {
        BlockHeader {
            parent_hash,
            merkle_hash: NulsHash::digest([b"merkle".as_slice(), discriminator].concat()),
            state_root: NulsHash::digest([b"state".as_slice(), discriminator].concat()),
            time: 1_700_000_000 + height,
            height,
            tx_count: 0,
            extension: BlockExtension {
                round_index,
                slot_index_in_round: slot_index,
                ..BlockExtension::default()
            },
            signature: None,
        }
    }

    fn key(seed: u8) -> KeyPair {
        KeyPair::from_ed25519_seed([seed; 32])
    }

    fn pq_key(seed: u8) -> KeyPair {
        KeyPair::from_pq_high_seed([seed; 32])
    }

    fn socket_path(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "nuls-proposer-signer-{label}-{}-{}.sock",
            std::process::id(),
            SOCKET_COUNTER.fetch_add(1, Ordering::Relaxed)
        ))
    }

    fn private_test_directory(label: &str) -> PathBuf {
        let path = PathBuf::from("/tmp").join(format!(
            "nps2-{label}-{}-{}",
            std::process::id(),
            SOCKET_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    fn write_seed_file(path: &Path, seed: u8) {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        file.write_all(&[CryptoSuite::PqHigh.id()]).unwrap();
        file.write_all(&[seed; ED25519_SEED_BYTES]).unwrap();
        file.sync_all().unwrap();
    }

    fn write_pq_seed_file(path: &Path, seed: u8) {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        file.write_all(&[CryptoSuite::PqHigh.id()]).unwrap();
        file.write_all(&[seed; ED25519_SEED_BYTES]).unwrap();
        file.sync_all().unwrap();
    }

    fn server_config(directory: &Path) -> ProposerSignerServerConfig {
        let seed_path = directory.join("proposer.seed");
        if !seed_path.exists() {
            write_seed_file(&seed_path, 21);
        }
        ProposerSignerServerConfig {
            socket_path: directory.join("proposer.sock"),
            seed_path,
            journal_directory: directory.join("journal"),
            context: context(),
            // Journal tests perform several fsync+rename boundaries. Keep the
            // socket deadline comfortably above transient parallel-test disk
            // contention so an I/O timeout cannot masquerade as a safety
            // assertion failure.
            io_timeout: Duration::from_secs(2),
        }
    }

    fn pq_server_config(directory: &Path) -> ProposerSignerServerConfig {
        let seed_path = directory.join("proposer-pq.seed");
        if !seed_path.exists() {
            write_pq_seed_file(&seed_path, 22);
        }
        ProposerSignerServerConfig {
            socket_path: directory.join("proposer-pq.sock"),
            seed_path,
            journal_directory: directory.join("pq-journal"),
            context: context(),
            io_timeout: Duration::from_secs(2),
        }
    }

    fn connect_to_server(
        config: &ProposerSignerServerConfig,
        identity: &ProposerSignerIdentity,
    ) -> UnixSocketProposerSigner {
        UnixSocketProposerSigner::connect_and_probe_with_challenge(
            &config.socket_path,
            Duration::from_millis(100),
            Duration::from_secs(2),
            config.context,
            identity.packing_address,
            [5; NulsHash::LENGTH],
        )
        .unwrap()
    }

    fn spawn_happy_signer(
        signer: KeyPair,
        connection_count: usize,
    ) -> (PathBuf, thread::JoinHandle<()>) {
        spawn_split_signer(signer.clone(), signer, connection_count)
    }

    fn spawn_split_signer(
        probe_signer: KeyPair,
        block_signer: KeyPair,
        connection_count: usize,
    ) -> (PathBuf, thread::JoinHandle<()>) {
        let path = socket_path("happy");
        let listener = UnixListener::bind(&path).unwrap();
        let handle = thread::spawn(move || {
            let registry = CryptoRegistry::new();
            for _ in 0..connection_count {
                let (mut stream, _) = listener.accept().unwrap();
                let payload = read_frame(&mut stream).unwrap();
                let response = match payload.get(5).copied() {
                    Some(PROBE_REQUEST_OPCODE) => {
                        let (request_id, request) = decode_probe_request(&payload).unwrap();
                        let proof = registry
                            .sign(&probe_signer, &request.signing_preimage())
                            .unwrap();
                        encode_probe_success_response(request_id, &proof)
                    }
                    Some(SIGN_REQUEST_OPCODE) => {
                        let (request_id, request) = decode_sign_request(&payload).unwrap();
                        let signature = registry
                            .sign(&block_signer, &request.signing_preimage())
                            .unwrap();
                        encode_sign_success_response(request_id, &signature, request.header_hash)
                    }
                    opcode => panic!("unexpected request opcode {opcode:?}"),
                };
                write_frame(&mut stream, &response).unwrap();
            }
        });
        (path, handle)
    }

    #[test]
    fn sign_request_carries_complete_journal_metadata_and_exact_preimage() {
        let request = request();
        let payload = encode_sign_request(17, &request);
        assert_eq!(
            payload.len(),
            SIGN_REQUEST_FIXED_PAYLOAD_BYTES + request.canonical_unsigned_header().len()
        );
        assert!(payload.len() <= MAX_SIGN_REQUEST_PAYLOAD_BYTES);
        let (request_id, decoded) = decode_sign_request(&payload).unwrap();
        assert_eq!(request_id, 17);
        assert_eq!(decoded, request);

        let mut expected = Vec::new();
        expected.extend_from_slice(BLOCK_PROPOSER_SIGNING_DOMAIN);
        expected.push(BLOCK_PROPOSER_SIGNING_VERSION);
        expected.extend_from_slice(&request.context.chain_id.get().to_le_bytes());
        expected.extend_from_slice(request.context.genesis_commitment.as_bytes());
        expected.extend_from_slice(request.header_hash.as_bytes());
        assert_eq!(request.signing_preimage(), expected);
    }

    #[test]
    fn sign_request_rejects_unbound_claims_and_noncanonical_or_unbounded_header_bytes() {
        const HEIGHT_OFFSET: usize = COMMON_HEADER_BYTES + 2 + NulsHash::LENGTH;
        const ROUND_OFFSET: usize = HEIGHT_OFFSET + 8;
        const SLOT_OFFSET: usize = ROUND_OFFSET + 4;
        const PARENT_OFFSET: usize = SLOT_OFFSET + 2;
        const HASH_OFFSET: usize = PARENT_OFFSET + NulsHash::LENGTH;
        const HEADER_LENGTH_OFFSET: usize = HASH_OFFSET + NulsHash::LENGTH;
        const HEADER_OFFSET: usize = HEADER_LENGTH_OFFSET + 2;
        // Three hashes, time, height, tx_count, then 63 fixed extension
        // bytes precede the optional seed's canonical 0/1 presence byte.
        const HEADER_SEED_TAG_OFFSET: usize = (NulsHash::LENGTH * 3) + 8 + 8 + 4 + 63;

        let valid = encode_sign_request(17, &request());
        decode_sign_request(&valid).unwrap();

        for offset in [HEIGHT_OFFSET, ROUND_OFFSET, SLOT_OFFSET, PARENT_OFFSET] {
            let mut malicious = valid.clone();
            malicious[offset] ^= 1;
            assert!(decode_sign_request(&malicious).is_err(), "offset {offset}");
        }

        let mut wrong_hash = valid.clone();
        wrong_hash[HASH_OFFSET] ^= 1;
        assert!(matches!(
            decode_sign_request(&wrong_hash),
            Err(ProposerSignerError::HeaderHashMismatch { .. })
        ));

        let mut noncanonical = valid.clone();
        noncanonical[HEADER_OFFSET + HEADER_SEED_TAG_OFFSET] = 2;
        assert!(matches!(
            decode_sign_request(&noncanonical),
            Err(ProposerSignerError::Protocol(_))
        ));

        let original_header_length = u16::from_le_bytes(
            valid[HEADER_LENGTH_OFFSET..HEADER_OFFSET]
                .try_into()
                .unwrap(),
        ) as usize;
        let mut trailing = valid.clone();
        trailing[HEADER_LENGTH_OFFSET..HEADER_OFFSET]
            .copy_from_slice(&((original_header_length + 1) as u16).to_le_bytes());
        trailing.push(0);
        assert!(matches!(
            decode_sign_request(&trailing),
            Err(ProposerSignerError::Protocol(_))
        ));

        let oversized_header_length = MAX_UNSIGNED_BLOCK_HEADER_BYTES + 1;
        let mut oversized = valid[..HEADER_OFFSET].to_vec();
        oversized[HEADER_LENGTH_OFFSET..HEADER_OFFSET]
            .copy_from_slice(&(oversized_header_length as u16).to_le_bytes());
        oversized.resize(HEADER_OFFSET + oversized_header_length, 0);
        assert!(oversized.len() <= MAX_SIGNER_FRAME_BYTES);
        assert!(matches!(
            decode_sign_request(&oversized),
            Err(ProposerSignerError::Protocol(message))
                if message.contains("maximum")
        ));
    }

    #[test]
    fn framed_reader_rejects_payload_above_hard_cap_before_allocation() {
        let mut encoded = Vec::new();
        encoded.extend_from_slice(&((MAX_SIGNER_FRAME_BYTES + 1) as u32).to_be_bytes());
        let error = read_frame(&mut Cursor::new(encoded)).unwrap_err();
        assert!(matches!(
            error,
            ProposerSignerError::FrameTooLarge {
                actual,
                max: MAX_SIGNER_FRAME_BYTES,
            } if actual == MAX_SIGNER_FRAME_BYTES + 1
        ));
    }

    #[test]
    fn sign_response_rejects_wrong_version_opcode_trailing_bytes_and_hash_echo() {
        let signature = SignatureBundle {
            suite: CryptoSuite::Ed25519,
            public_key: vec![7; ED25519_PUBLIC_KEY_BYTES],
            signature: vec![8; ED25519_SIGNATURE_BYTES],
        };
        let expected_hash = NulsHash::digest(b"expected-header");
        let valid = encode_sign_success_response(11, &signature, expected_hash);
        decode_sign_response(&valid, 11, expected_hash).unwrap();

        let mut wrong_version = valid.clone();
        wrong_version[4] = SIGNER_PROTOCOL_VERSION + 1;
        assert!(matches!(
            decode_sign_response(&wrong_version, 11, expected_hash),
            Err(ProposerSignerError::Protocol(_))
        ));

        let mut wrong_opcode = valid.clone();
        wrong_opcode[5] = PROBE_RESPONSE_OPCODE;
        assert!(matches!(
            decode_sign_response(&wrong_opcode, 11, expected_hash),
            Err(ProposerSignerError::Protocol(_))
        ));

        let mut trailing = valid.clone();
        trailing.push(0);
        assert!(matches!(
            decode_sign_response(&trailing, 11, expected_hash),
            Err(ProposerSignerError::Protocol(_))
        ));

        assert!(matches!(
            decode_sign_response(&valid[..valid.len() - 1], 11, expected_hash),
            Err(ProposerSignerError::Protocol(_))
        ));

        let mut wrong_echo = valid;
        *wrong_echo.last_mut().unwrap() ^= 1;
        assert!(matches!(
            decode_sign_response(&wrong_echo, 11, expected_hash),
            Err(ProposerSignerError::HeaderHashMismatch { .. })
        ));
    }

    #[test]
    fn nps3_wire_round_trips_a_variable_length_mldsa65_bundle() {
        let signer = pq_key(14);
        let signature = CryptoRegistry::new()
            .sign(&signer, &request().signing_preimage())
            .unwrap();
        let header_hash = request().header_hash;
        let encoded = encode_sign_success_response(27, &signature, header_hash);
        assert!(encoded.len() > 512);
        assert!(encoded.len() <= MAX_SIGNER_FRAME_BYTES);
        assert_eq!(
            decode_sign_response(&encoded, 27, header_hash).unwrap(),
            signature
        );
    }

    #[test]
    fn unix_client_probes_identity_and_verifies_signed_response() {
        let signer = key(9);
        let expected_address = signer.address(context().chain_id);
        let (path, server) = spawn_happy_signer(signer, 2);
        let client = UnixSocketProposerSigner::connect_and_probe_with_challenge(
            &path,
            Duration::from_millis(100),
            Duration::from_millis(250),
            context(),
            expected_address,
            [5; NulsHash::LENGTH],
        )
        .unwrap();
        assert_eq!(client.identity().packing_address, expected_address);
        assert_eq!(client.identity().suite, CryptoSuite::Ed25519);

        let request = request();
        let signature = client.sign_block(&request).unwrap();
        CryptoRegistry::new()
            .verify(&request.signing_preimage(), &signature)
            .unwrap();

        server.join().unwrap();
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn unix_client_rejects_sign_response_from_key_other_than_probed_identity() {
        let probe_signer = key(9);
        let expected_address = probe_signer.address(context().chain_id);
        let (path, server) = spawn_split_signer(probe_signer, key(10), 2);
        let client = UnixSocketProposerSigner::connect_and_probe_with_challenge(
            &path,
            Duration::from_millis(100),
            Duration::from_millis(250),
            context(),
            expected_address,
            [5; NulsHash::LENGTH],
        )
        .unwrap();

        assert!(matches!(
            client.sign_block(&request()),
            Err(ProposerSignerError::Identity(_))
        ));

        server.join().unwrap();
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn unix_client_times_out_when_probe_response_stalls() {
        let path = socket_path("timeout");
        let listener = UnixListener::bind(&path).unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_frame(&mut stream).unwrap();
            thread::sleep(Duration::from_millis(100));
        });

        let error = UnixSocketProposerSigner::connect_and_probe_with_challenge(
            &path,
            Duration::from_millis(50),
            Duration::from_millis(20),
            context(),
            key(9).address(context().chain_id),
            [5; NulsHash::LENGTH],
        )
        .unwrap_err();
        assert!(matches!(
            error,
            ProposerSignerError::Timeout { operation: "read" }
        ));

        server.join().unwrap();
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn nps2_server_interoperates_with_client_for_probe_and_sign() {
        let directory = private_test_directory("server-happy");
        let config = server_config(&directory);
        let server = UnixSocketProposerSignerServer::open(config.clone()).unwrap();
        let identity = server.identity().clone();
        let server_thread = thread::spawn(move || server.serve_connections_for_test(2));

        let client = connect_to_server(&config, &identity);
        let signature = client.sign_block(&request()).unwrap();
        CryptoRegistry::new()
            .verify(&request().signing_preimage(), &signature)
            .unwrap();

        server_thread.join().unwrap().unwrap();
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn nps4_pq_signer_persists_and_replays_mldsa87_signature() {
        let directory = private_test_directory("pq-server");
        let config = pq_server_config(&directory);

        let first_server = UnixSocketProposerSignerServer::open(config.clone()).unwrap();
        let identity = first_server.identity().clone();
        assert_eq!(identity.suite, CryptoSuite::PqHigh);
        assert_eq!(identity.public_key.len(), PQ_HIGH_PUBLIC_KEY_BYTES);
        let first_thread = thread::spawn(move || first_server.serve_connections_for_test(2));
        let first_signature = connect_to_server(&config, &identity)
            .sign_block(&request())
            .unwrap();
        assert_eq!(first_signature.suite, CryptoSuite::PqHigh);
        assert_eq!(first_signature.signature.len(), PQ_HIGH_SIGNATURE_BYTES);
        first_thread.join().unwrap().unwrap();

        let restarted_server = UnixSocketProposerSignerServer::open(config.clone()).unwrap();
        let restarted_identity = restarted_server.identity().clone();
        let restarted_thread =
            thread::spawn(move || restarted_server.serve_connections_for_test(2));
        let replayed_signature = connect_to_server(&config, &restarted_identity)
            .sign_block(&request())
            .unwrap();
        restarted_thread.join().unwrap().unwrap();

        assert_eq!(replayed_signature, first_signature);
        CryptoRegistry::new()
            .verify(&request().signing_preimage(), &replayed_signature)
            .unwrap();
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn server_rejects_forged_claimed_height_for_a_second_header_at_the_same_real_height() {
        let directory = private_test_directory("forged-claimed-height");
        let config = server_config(&directory);
        let server = UnixSocketProposerSignerServer::open(config.clone()).unwrap();
        let identity = server.identity().clone();
        let server_thread = thread::spawn(move || server.serve_connections_for_test(3));
        let client = connect_to_server(&config, &identity);

        let first_header = unsigned_header(NulsHash::digest(b"parent-a"), 42, 9, 3, b"a");
        let second_header = unsigned_header(NulsHash::digest(b"parent-b"), 42, 9, 3, b"b");
        let first = ProposerSignRequest::from_header(context(), &first_header);
        let mut forged = ProposerSignRequest::from_header(context(), &second_header);
        forged.height = 43;

        client.sign_block(&first).unwrap();
        assert!(matches!(
            client.sign_block(&forged),
            Err(ProposerSignerError::Protocol(_))
        ));

        // Bypass the validating client to prove the server independently
        // rejects the same forged wire request before journaling or signing.
        let raw_response = perform_rpc(
            &config.socket_path,
            Duration::from_millis(100),
            Duration::from_millis(250),
            &encode_sign_request(99, &forged),
        )
        .unwrap();
        assert!(matches!(
            decode_sign_response(&raw_response, 99, forged.header_hash),
            Err(ProposerSignerError::Remote {
                code: SERVER_ERROR_INVALID_REQUEST,
                ..
            })
        ));

        server_thread.join().unwrap().unwrap();
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn durable_journal_returns_identical_signature_after_restart() {
        let directory = private_test_directory("journal-restart");
        let config = server_config(&directory);

        let first_server = UnixSocketProposerSignerServer::open(config.clone()).unwrap();
        let identity = first_server.identity().clone();
        let first_thread = thread::spawn(move || first_server.serve_connections_for_test(2));
        let first_signature = connect_to_server(&config, &identity)
            .sign_block(&request())
            .unwrap();
        first_thread.join().unwrap().unwrap();

        let restarted_server = UnixSocketProposerSignerServer::open(config.clone()).unwrap();
        let restarted_identity = restarted_server.identity().clone();
        let restarted_thread =
            thread::spawn(move || restarted_server.serve_connections_for_test(2));
        let replayed_signature = connect_to_server(&config, &restarted_identity)
            .sign_block(&request())
            .unwrap();
        restarted_thread.join().unwrap().unwrap();

        assert_eq!(replayed_signature, first_signature);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn journal_manifest_detects_deleted_middle_and_latest_entries() {
        for (label, deleted_height) in [("delete-middle", 43), ("delete-latest", 44)] {
            let directory = private_test_directory(label);
            let config = server_config(&directory);
            let mut server = UnixSocketProposerSignerServer::open(config.clone()).unwrap();
            let keypair = server.keypair.clone();
            for (height, discriminator) in [(42, b"a".as_slice()), (43, b"b"), (44, b"c")] {
                server
                    .journal
                    .sign_or_replay(&keypair, &request_at(height, discriminator))
                    .unwrap();
            }
            drop(server);

            fs::remove_file(journal_entry_path(
                &config.journal_directory,
                deleted_height,
            ))
            .unwrap();
            assert!(matches!(
                UnixSocketProposerSignerServer::open(config),
                Err(ProposerSignerError::Journal(_))
            ));
            fs::remove_dir_all(directory).unwrap();
        }
    }

    #[test]
    fn startup_rolls_a_stale_manifest_forward_over_a_complete_entry() {
        let directory = private_test_directory("manifest-roll-forward");
        let config = server_config(&directory);
        let server = UnixSocketProposerSignerServer::open(config.clone()).unwrap();
        let identity = server.identity().clone();
        drop(server);

        let manifest_path = config.journal_directory.join(JOURNAL_MANIFEST_FILE);
        let stale_manifest = fs::read(&manifest_path).unwrap();
        let reservation = JournalEntry {
            projection: request().projection(),
            signature: JournalSignature::Reserved,
        };
        let key_id = NulsHash::digest(&identity.public_key).into_bytes();
        atomic_publish_journal_file(
            &config.journal_directory,
            &journal_entry_path(&config.journal_directory, request().height),
            &encode_journal_entry(key_id, &reservation),
        )
        .unwrap();

        drop(UnixSocketProposerSignerServer::open(config.clone()).unwrap());
        assert_ne!(fs::read(&manifest_path).unwrap(), stale_manifest);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn startup_removes_only_well_formed_owner_only_orphan_publication_temps() {
        let directory = private_test_directory("journal-orphan-temp");
        let config = server_config(&directory);
        drop(UnixSocketProposerSignerServer::open(config.clone()).unwrap());
        let orphan = config.journal_directory.join(".tmp-1234-5678");
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&orphan)
            .unwrap();
        file.write_all(b"partial publication").unwrap();
        file.sync_all().unwrap();
        drop(file);

        drop(UnixSocketProposerSignerServer::open(config.clone()).unwrap());
        assert!(!orphan.exists());

        let forged = config.journal_directory.join(".tmp-not-canonical");
        write_seed_file(&forged, 7);
        assert!(matches!(
            UnixSocketProposerSignerServer::open(config.clone()),
            Err(ProposerSignerError::Journal(_))
        ));
        fs::remove_file(forged).unwrap();

        let wrong_mode = config.journal_directory.join(".tmp-1234-5679");
        write_seed_file(&wrong_mode, 8);
        fs::set_permissions(&wrong_mode, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(matches!(
            UnixSocketProposerSignerServer::open(config),
            Err(ProposerSignerError::Journal(_))
        ));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn runtime_journal_limit_is_rejected_before_entry_publication() {
        let directory = private_test_directory("journal-runtime-limit");
        let config = server_config(&directory);
        let mut server = UnixSocketProposerSignerServer::open(config.clone()).unwrap();
        let keypair = server.keypair.clone();
        server.journal.manifest.entry_count = MAX_JOURNAL_ENTRIES as u64;
        server.journal.manifest.max_height = 41;

        assert!(matches!(
            server.journal.sign_or_replay(&keypair, &request()),
            Err(ProposerSignerError::Journal(message))
                if message.contains("runtime limit")
        ));
        assert!(!journal_entry_path(&config.journal_directory, request().height).exists());

        drop(server);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn durable_journal_rejects_any_same_height_difference() {
        let directory = private_test_directory("journal-conflict");
        let config = server_config(&directory);
        let server = UnixSocketProposerSignerServer::open(config.clone()).unwrap();
        let identity = server.identity().clone();
        let server_thread = thread::spawn(move || server.serve_connections_for_test(6));
        let client = connect_to_server(&config, &identity);
        client.sign_block(&request()).unwrap();

        let changed_round = ProposerSignRequest::from_header(
            context(),
            &unsigned_header(NulsHash::digest(b"parent"), 42, 10, 3, b"header"),
        );
        let changed_slot = ProposerSignRequest::from_header(
            context(),
            &unsigned_header(NulsHash::digest(b"parent"), 42, 9, 4, b"header"),
        );
        let changed_parent = ProposerSignRequest::from_header(
            context(),
            &unsigned_header(NulsHash::digest(b"conflicting-parent"), 42, 9, 3, b"header"),
        );
        let changed_header = ProposerSignRequest::from_header(
            context(),
            &unsigned_header(NulsHash::digest(b"parent"), 42, 9, 3, b"conflict"),
        );
        for conflicting in [changed_round, changed_slot, changed_parent, changed_header] {
            assert!(matches!(
                client.sign_block(&conflicting),
                Err(ProposerSignerError::Remote {
                    code: SERVER_ERROR_DOUBLE_SIGN,
                    ..
                })
            ));
        }

        server_thread.join().unwrap().unwrap();
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn server_refuses_corrupt_journal_on_startup() {
        let directory = private_test_directory("journal-corrupt");
        let config = server_config(&directory);
        let server = UnixSocketProposerSignerServer::open(config.clone()).unwrap();
        drop(server);

        let manifest_path = config.journal_directory.join(JOURNAL_MANIFEST_FILE);
        let mut manifest = fs::read(&manifest_path).unwrap();
        *manifest.last_mut().unwrap() ^= 1;
        fs::write(&manifest_path, manifest).unwrap();

        assert!(matches!(
            UnixSocketProposerSignerServer::open(config),
            Err(ProposerSignerError::Journal(_))
        ));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn server_socket_is_owned_by_current_user_and_mode_0600() {
        let directory = private_test_directory("socket-mode");
        let config = server_config(&directory);
        let server = UnixSocketProposerSignerServer::open(config.clone()).unwrap();

        let metadata = fs::symlink_metadata(&config.socket_path).unwrap();
        assert_eq!(metadata.mode() & 0o777, 0o600);
        assert_eq!(metadata.uid(), unsafe { libc::geteuid() });

        drop(server);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn server_refuses_seed_file_that_is_not_mode_0600() {
        let directory = private_test_directory("seed-mode");
        let config = server_config(&directory);
        fs::set_permissions(&config.seed_path, fs::Permissions::from_mode(0o640)).unwrap();

        assert!(matches!(
            UnixSocketProposerSignerServer::open(config),
            Err(ProposerSignerError::Configuration(_))
        ));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn journal_lock_refuses_a_second_live_signer_instance() {
        let directory = private_test_directory("journal-lock");
        let config = server_config(&directory);
        let first = UnixSocketProposerSignerServer::open(config.clone()).unwrap();

        assert!(matches!(
            UnixSocketProposerSignerServer::open(config),
            Err(ProposerSignerError::Journal(_))
        ));

        drop(first);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn restart_recovers_an_exact_durable_reservation_before_signing() {
        let directory = private_test_directory("journal-reserved");
        let config = server_config(&directory);
        let server = UnixSocketProposerSignerServer::open(config.clone()).unwrap();
        let identity = server.identity().clone();
        drop(server);

        let reservation = JournalEntry {
            projection: request().projection(),
            signature: JournalSignature::Reserved,
        };
        let key_id = NulsHash::digest(&identity.public_key).into_bytes();
        let entry_path = journal_entry_path(&config.journal_directory, request().height);
        atomic_publish_journal_file(
            &config.journal_directory,
            &entry_path,
            &encode_journal_entry(key_id, &reservation),
        )
        .unwrap();

        let restarted = UnixSocketProposerSignerServer::open(config.clone()).unwrap();
        let server_thread = thread::spawn(move || restarted.serve_connections_for_test(2));
        let signature = connect_to_server(&config, &identity)
            .sign_block(&request())
            .unwrap();
        CryptoRegistry::new()
            .verify(&request().signing_preimage(), &signature)
            .unwrap();
        server_thread.join().unwrap().unwrap();
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn oversized_protocol_frame_is_closed_without_stopping_server() {
        let directory = private_test_directory("oversized-frame");
        let config = server_config(&directory);
        let server = UnixSocketProposerSignerServer::open(config.clone()).unwrap();
        let identity = server.identity().clone();
        let server_thread = thread::spawn(move || server.serve_connections_for_test(3));

        let mut malformed = UnixStream::connect(&config.socket_path).unwrap();
        malformed
            .write_all(&((MAX_SIGNER_FRAME_BYTES + 1) as u32).to_be_bytes())
            .unwrap();
        drop(malformed);

        let signature = connect_to_server(&config, &identity)
            .sign_block(&request())
            .unwrap();
        CryptoRegistry::new()
            .verify(&request().signing_preimage(), &signature)
            .unwrap();
        server_thread.join().unwrap().unwrap();
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn fake_signer_records_request_and_returns_a_verifiable_bundle() {
        let signer = FakeProposerSigner::new(context(), key(12));
        let request = request();
        let signature = signer.sign_block(&request).unwrap();

        assert_eq!(signer.requests(), vec![request.clone()]);
        CryptoRegistry::new()
            .verify(&request.signing_preimage(), &signature)
            .unwrap();
    }
}
