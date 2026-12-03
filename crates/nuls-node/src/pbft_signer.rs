//! External PBFT signer over a bounded, owner-only Unix socket.
//!
//! The node sends only the structured PBFT reservation. The signer process
//! owns the ML-DSA seed and its durable anti-equivocation journal; the node
//! never receives or parses private key material.

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use nuls_consensus_pbft::{PbftControlProof, PbftPhase, PbftProtocolMessage};
use nuls_core::serialize::{write_u16, write_u64, NulsDecode, NulsEncode, NulsReader};
use nuls_core::{CryptoSuite, NulsHash};
use nuls_crypto::{CryptoRegistry, KeyPair, SignatureBundle};
use thiserror::Error;

use crate::block_signer::load_owner_only_seed;
use crate::pbft_safety::{
    DurablePbftSafetyStore, PbftReservationOutcome, PbftSafetyContext, PbftSafetyError,
    PbftSafetyReservation, PbftSafetyStore,
};

const MAGIC: [u8; 4] = *b"NPB1";
const VERSION: u8 = 2;
const STATUS_OK: u8 = 0;
const STATUS_ERROR: u8 = 1;
/// A quorum of ML-DSA-87 ViewChange messages can legitimately exceed the old
/// fixed 32KiB frame. Keep an explicit bound below the PBFT wire payload cap.
const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024 + 64 * 1024;
static REQUEST_ID: AtomicU64 = AtomicU64::new(1);

pub type PbftSignerResult<T> = Result<T, PbftSignerError>;

#[derive(Debug, Error)]
pub enum PbftSignerError {
    #[error("PBFT signer I/O failed: {0}")]
    Io(String),
    #[error("PBFT signer protocol violation: {0}")]
    Protocol(String),
    #[error("PBFT signer identity mismatch: {0}")]
    Identity(String),
    #[error("PBFT signer rejected request: {0}")]
    Rejected(String),
    #[error("PBFT signer safety journal failed: {0}")]
    Safety(String),
}

#[derive(Debug, Clone)]
pub struct UnixSocketPbftSigner {
    socket_path: PathBuf,
    chain_id: u16,
    genesis_commitment: NulsHash,
    validator_public_key: Vec<u8>,
    io_timeout: Duration,
}

impl UnixSocketPbftSigner {
    pub fn connect(
        socket_path: impl AsRef<Path>,
        chain_id: u16,
        genesis_commitment: NulsHash,
        validator_public_key: Vec<u8>,
        io_timeout: Duration,
    ) -> PbftSignerResult<Self> {
        let socket_path = socket_path.as_ref().to_path_buf();
        validate_socket_path(&socket_path)?;
        if genesis_commitment == NulsHash::default() || validator_public_key.len() != 2_592 {
            return Err(PbftSignerError::Identity(
                "invalid PBFT signer identity binding".to_owned(),
            ));
        }
        if io_timeout.is_zero() || io_timeout > Duration::from_secs(60) {
            return Err(PbftSignerError::Protocol(
                "PBFT signer I/O timeout must be between 1ms and 60s".to_owned(),
            ));
        }
        Ok(Self {
            socket_path,
            chain_id,
            genesis_commitment,
            validator_public_key,
            io_timeout,
        })
    }

    pub fn sign(
        &self,
        reservation: PbftSafetyReservation,
        control_proof: PbftControlProof,
        registry: &CryptoRegistry,
    ) -> PbftSignerResult<PbftProtocolMessage> {
        if reservation.sender_index == u16::MAX || reservation.height == 0 {
            return Err(PbftSignerError::Protocol(
                "PBFT signer reservation has an invalid height or sender".to_owned(),
            ));
        }
        let request_id = REQUEST_ID.fetch_add(1, Ordering::Relaxed);
        let control_proof_bytes =
            PbftProtocolMessage::control_proof_bytes_for_phase(reservation.phase, &control_proof)
                .map_err(|error| PbftSignerError::Protocol(error.to_string()))?;
        let request = encode_request(
            request_id,
            self.chain_id,
            self.genesis_commitment,
            reservation,
            &control_proof_bytes,
        );
        let response = rpc(&self.socket_path, self.io_timeout, &request)?;
        let (actual_request_id, signature) = decode_response(&response)?;
        if actual_request_id != request_id {
            return Err(PbftSignerError::Protocol(
                "PBFT signer response request id mismatch".to_owned(),
            ));
        }
        if signature.suite != CryptoSuite::PqHigh
            || signature.public_key != self.validator_public_key
        {
            return Err(PbftSignerError::Identity(
                "PBFT signer response does not match the pinned validator key".to_owned(),
            ));
        }
        PbftProtocolMessage::new_external_signed_for_genesis_with_control_proof(
            self.chain_id,
            self.genesis_commitment,
            reservation.validator_set_id,
            reservation.height,
            reservation.view,
            reservation.phase,
            reservation.value_hash,
            reservation.sender_index,
            control_proof,
            signature,
            registry,
        )
        .map_err(|error| PbftSignerError::Protocol(error.to_string()))
    }
}

#[derive(Debug, Clone)]
pub struct PbftSignerServerConfig {
    pub socket_path: PathBuf,
    pub seed_path: PathBuf,
    pub journal_directory: PathBuf,
    pub chain_id: u16,
    pub genesis_commitment: NulsHash,
    pub validator_index: u16,
    pub io_timeout: Duration,
}

pub struct UnixSocketPbftSignerServer {
    config: PbftSignerServerConfig,
    listener: UnixListener,
    socket_device: u64,
    socket_inode: u64,
    keypair: KeyPair,
    safety_store: DurablePbftSafetyStore,
}

impl UnixSocketPbftSignerServer {
    pub fn open(config: PbftSignerServerConfig) -> PbftSignerResult<Self> {
        validate_server_config(&config)?;
        let keypair = load_owner_only_seed(&config.seed_path)
            .map_err(|error| PbftSignerError::Identity(error.to_string()))?;
        if keypair.suite() != CryptoSuite::PqHigh {
            return Err(PbftSignerError::Identity(
                "PBFT external signer requires ML-DSA-87".to_owned(),
            ));
        }
        let validator_public_key: [u8; 2_592] =
            keypair.public_key().as_slice().try_into().map_err(|_| {
                PbftSignerError::Identity("invalid ML-DSA-87 public key".to_owned())
            })?;
        let safety_store = DurablePbftSafetyStore::open(
            &config.journal_directory,
            PbftSafetyContext {
                chain_id: config.chain_id,
                genesis_commitment: config.genesis_commitment,
                validator_public_key,
            },
        )
        .map_err(|error| PbftSignerError::Safety(error.to_string()))?;
        let (listener, socket_device, socket_inode) = bind_socket(&config.socket_path)?;
        Ok(Self {
            config,
            listener,
            socket_device,
            socket_inode,
            keypair,
            safety_store,
        })
    }

    pub fn public_key(&self) -> Vec<u8> {
        self.keypair.public_key()
    }

    pub fn serve_until(mut self, shutdown: &AtomicBool) -> PbftSignerResult<()> {
        self.listener
            .set_nonblocking(true)
            .map_err(|error| PbftSignerError::Io(error.to_string()))?;
        while !shutdown.load(Ordering::Acquire) {
            match self.listener.accept() {
                Ok((stream, _)) => self.handle_connection(stream)?,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => return Err(PbftSignerError::Io(error.to_string())),
            }
        }
        Ok(())
    }

    fn handle_connection(&mut self, mut stream: UnixStream) -> PbftSignerResult<()> {
        stream
            .set_read_timeout(Some(self.config.io_timeout))
            .and_then(|()| stream.set_write_timeout(Some(self.config.io_timeout)))
            .map_err(|error| PbftSignerError::Io(error.to_string()))?;
        let request = read_frame(&mut stream)?;
        let response = match self.process_request(&request) {
            Ok((request_id, signature)) => encode_success(request_id, &signature),
            Err(error) => encode_error(request_id_from_frame(&request), &error.to_string()),
        };
        write_frame(&mut stream, &response)
    }

    fn process_request(&mut self, frame: &[u8]) -> PbftSignerResult<(u64, SignatureBundle)> {
        let (request_id, reservation, control_proof) =
            decode_request(frame, self.config.chain_id, self.config.genesis_commitment)?;
        if reservation.sender_index != self.config.validator_index {
            return Err(PbftSignerError::Identity(
                "request sender index does not match the fixed signer".to_owned(),
            ));
        }
        if reservation.phase == PbftPhase::ViewChange
            && matches!(&control_proof, PbftControlProof::ViewChange(None))
            && self
                .safety_store
                .requires_view_change_lock(reservation.height, reservation.view)
        {
            return Err(PbftSignerError::Rejected(
                "refusing unlocked ViewChange after durable Commit; recover a prepared certificate first"
                    .to_owned(),
            ));
        }
        match self.safety_store.reserve(reservation) {
            Ok(PbftReservationOutcome::NewlyReserved | PbftReservationOutcome::AlreadyReserved) => {
            }
            Err(PbftSafetyError::DoubleSign(_)) => {
                return Err(PbftSignerError::Rejected(
                    "durable PBFT reservation conflicts with an earlier request".to_owned(),
                ));
            }
            Err(error) => return Err(PbftSignerError::Safety(error.to_string())),
        }
        let preimage = PbftProtocolMessage::external_signing_preimage_for_genesis(
            self.config.chain_id,
            self.config.genesis_commitment,
            reservation.validator_set_id,
            reservation.height,
            reservation.view,
            reservation.phase,
            reservation.value_hash,
            reservation.sender_index,
            control_proof,
        )
        .map_err(|error| PbftSignerError::Protocol(error.to_string()))?;
        let signature = CryptoRegistry::new()
            .sign(&self.keypair, &preimage)
            .map_err(|error| PbftSignerError::Protocol(error.to_string()))?;
        Ok((request_id, signature))
    }
}

impl Drop for UnixSocketPbftSignerServer {
    fn drop(&mut self) {
        if let Ok(metadata) = fs::symlink_metadata(&self.config.socket_path) {
            if metadata.file_type().is_socket()
                && metadata.dev() == self.socket_device
                && metadata.ino() == self.socket_inode
            {
                let _ = fs::remove_file(&self.config.socket_path);
            }
        }
    }
}

fn encode_request(
    request_id: u64,
    chain_id: u16,
    genesis_commitment: NulsHash,
    reservation: PbftSafetyReservation,
    control_proof: &[u8],
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(96usize.saturating_add(control_proof.len()));
    payload.extend_from_slice(&MAGIC);
    payload.push(VERSION);
    write_u64(&mut payload, request_id);
    write_u16(&mut payload, chain_id);
    genesis_commitment.encode(&mut payload);
    write_u64(&mut payload, reservation.validator_set_id);
    write_u64(&mut payload, reservation.height);
    write_u64(&mut payload, reservation.view);
    payload.push(reservation.phase.as_u8());
    reservation.value_hash.encode(&mut payload);
    write_u16(&mut payload, reservation.sender_index);
    nuls_core::serialize::write_var_bytes(&mut payload, control_proof);
    payload
}

fn decode_request(
    frame: &[u8],
    expected_chain_id: u16,
    expected_genesis: NulsHash,
) -> PbftSignerResult<(u64, PbftSafetyReservation, PbftControlProof)> {
    if frame.len() > MAX_FRAME_BYTES {
        return Err(PbftSignerError::Protocol(
            "PBFT signer request length is invalid".to_owned(),
        ));
    }
    let mut reader = NulsReader::new(frame);
    let magic = reader
        .read_array::<4>()
        .map_err(|error| PbftSignerError::Protocol(error.to_string()))?;
    if magic != MAGIC
        || reader
            .read_u8()
            .map_err(|error| PbftSignerError::Protocol(error.to_string()))?
            != VERSION
    {
        return Err(PbftSignerError::Protocol(
            "PBFT signer request version is invalid".to_owned(),
        ));
    }
    let request_id = reader
        .read_u64()
        .map_err(|error| PbftSignerError::Protocol(error.to_string()))?;
    let chain_id = reader
        .read_u16()
        .map_err(|error| PbftSignerError::Protocol(error.to_string()))?;
    let genesis = NulsHash::decode(&mut reader)
        .map_err(|error| PbftSignerError::Protocol(error.to_string()))?;
    if chain_id != expected_chain_id || genesis != expected_genesis {
        return Err(PbftSignerError::Identity(
            "PBFT signer request context mismatch".to_owned(),
        ));
    }
    let validator_set_id = reader
        .read_u64()
        .map_err(|error| PbftSignerError::Protocol(error.to_string()))?;
    let height = reader
        .read_u64()
        .map_err(|error| PbftSignerError::Protocol(error.to_string()))?;
    let view = reader
        .read_u64()
        .map_err(|error| PbftSignerError::Protocol(error.to_string()))?;
    let phase = PbftPhase::from_u8(
        reader
            .read_u8()
            .map_err(|error| PbftSignerError::Protocol(error.to_string()))?,
    )
    .map_err(|error| PbftSignerError::Protocol(error.to_string()))?;
    let value_hash = NulsHash::decode(&mut reader)
        .map_err(|error| PbftSignerError::Protocol(error.to_string()))?;
    let sender_index = reader
        .read_u16()
        .map_err(|error| PbftSignerError::Protocol(error.to_string()))?;
    let control_proof_bytes = reader
        .read_var_bytes(MAX_FRAME_BYTES)
        .map_err(|error| PbftSignerError::Protocol(error.to_string()))?;
    if !reader.is_finished() {
        return Err(PbftSignerError::Protocol(
            "PBFT signer request has trailing bytes".to_owned(),
        ));
    }
    let control_proof = PbftProtocolMessage::control_proof_from_bytes(phase, &control_proof_bytes)
        .map_err(|error| PbftSignerError::Protocol(error.to_string()))?;
    Ok((
        request_id,
        PbftSafetyReservation {
            validator_set_id,
            sender_index,
            height,
            view,
            phase,
            value_hash,
        },
        control_proof,
    ))
}

fn encode_success(request_id: u64, signature: &SignatureBundle) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&MAGIC);
    payload.push(VERSION);
    write_u64(&mut payload, request_id);
    payload.push(STATUS_OK);
    signature.encode(&mut payload);
    payload
}

fn encode_error(request_id: u64, message: &str) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&MAGIC);
    payload.push(VERSION);
    write_u64(&mut payload, request_id);
    payload.push(STATUS_ERROR);
    let message = message
        .as_bytes()
        .get(..message.len().min(256))
        .unwrap_or_default();
    nuls_core::serialize::write_var_bytes(&mut payload, message);
    payload
}

fn decode_response(frame: &[u8]) -> PbftSignerResult<(u64, SignatureBundle)> {
    let mut reader = NulsReader::new(frame);
    if reader
        .read_array::<4>()
        .map_err(|error| PbftSignerError::Protocol(error.to_string()))?
        != MAGIC
        || reader
            .read_u8()
            .map_err(|error| PbftSignerError::Protocol(error.to_string()))?
            != VERSION
    {
        return Err(PbftSignerError::Protocol(
            "PBFT signer response version is invalid".to_owned(),
        ));
    }
    let request_id = reader
        .read_u64()
        .map_err(|error| PbftSignerError::Protocol(error.to_string()))?;
    let status = reader
        .read_u8()
        .map_err(|error| PbftSignerError::Protocol(error.to_string()))?;
    if status == STATUS_ERROR {
        let message = reader
            .read_var_bytes(256)
            .map_err(|error| PbftSignerError::Protocol(error.to_string()))?;
        return Err(PbftSignerError::Rejected(
            String::from_utf8_lossy(&message).into_owned(),
        ));
    }
    if status != STATUS_OK {
        return Err(PbftSignerError::Protocol(
            "unknown PBFT signer response status".to_owned(),
        ));
    }
    let signature = SignatureBundle::decode(&mut reader)
        .map_err(|error| PbftSignerError::Protocol(error.to_string()))?;
    if !reader.is_finished() {
        return Err(PbftSignerError::Protocol(
            "PBFT signer response has trailing bytes".to_owned(),
        ));
    }
    Ok((request_id, signature))
}

fn request_id_from_frame(frame: &[u8]) -> u64 {
    frame
        .get(5..13)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u64::from_le_bytes)
        .unwrap_or(0)
}

fn rpc(path: &Path, timeout: Duration, payload: &[u8]) -> PbftSignerResult<Vec<u8>> {
    let mut stream =
        UnixStream::connect(path).map_err(|error| PbftSignerError::Io(error.to_string()))?;
    stream
        .set_read_timeout(Some(timeout))
        .and_then(|()| stream.set_write_timeout(Some(timeout)))
        .map_err(|error| PbftSignerError::Io(error.to_string()))?;
    write_frame(&mut stream, payload)?;
    read_frame(&mut stream)
}

fn write_frame(stream: &mut UnixStream, payload: &[u8]) -> PbftSignerResult<()> {
    if payload.len() > MAX_FRAME_BYTES {
        return Err(PbftSignerError::Protocol(
            "PBFT signer frame exceeds limit".to_owned(),
        ));
    }
    let mut length = [0u8; 4];
    length.copy_from_slice(&(payload.len() as u32).to_le_bytes());
    stream
        .write_all(&length)
        .and_then(|()| stream.write_all(payload))
        .map_err(|error| PbftSignerError::Io(error.to_string()))
}

fn read_frame(stream: &mut UnixStream) -> PbftSignerResult<Vec<u8>> {
    let mut length = [0u8; 4];
    stream
        .read_exact(&mut length)
        .map_err(|error| PbftSignerError::Io(error.to_string()))?;
    let length = u32::from_le_bytes(length) as usize;
    if length > MAX_FRAME_BYTES {
        return Err(PbftSignerError::Protocol(
            "PBFT signer frame exceeds limit".to_owned(),
        ));
    }
    let mut payload = vec![0u8; length];
    stream
        .read_exact(&mut payload)
        .map_err(|error| PbftSignerError::Io(error.to_string()))?;
    Ok(payload)
}

fn validate_socket_path(path: &Path) -> PbftSignerResult<()> {
    if !path.is_absolute() || path.as_os_str().len() > 104 {
        return Err(PbftSignerError::Protocol(
            "PBFT signer socket path is invalid".to_owned(),
        ));
    }
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_socket() => {}
        Ok(_) => {
            return Err(PbftSignerError::Protocol(
                "PBFT signer path exists but is not a Unix socket".to_owned(),
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(PbftSignerError::Io(error.to_string())),
    }
    let parent = path.parent().ok_or_else(|| {
        PbftSignerError::Protocol("PBFT signer socket parent is missing".to_owned())
    })?;
    let metadata = fs::metadata(parent).map_err(|error| PbftSignerError::Io(error.to_string()))?;
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o777 != 0o700
    {
        return Err(PbftSignerError::Identity(
            "PBFT signer socket parent must be owner-only".to_owned(),
        ));
    }
    Ok(())
}

fn bind_socket(path: &Path) -> PbftSignerResult<(UnixListener, u64, u64)> {
    if path.exists() {
        return Err(PbftSignerError::Protocol(
            "PBFT signer socket already exists".to_owned(),
        ));
    }
    validate_socket_path(path)?;
    let listener =
        UnixListener::bind(path).map_err(|error| PbftSignerError::Io(error.to_string()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|error| PbftSignerError::Io(error.to_string()))?;
    let metadata =
        fs::symlink_metadata(path).map_err(|error| PbftSignerError::Io(error.to_string()))?;
    Ok((listener, metadata.dev(), metadata.ino()))
}

fn validate_server_config(config: &PbftSignerServerConfig) -> PbftSignerResult<()> {
    validate_socket_path(&config.socket_path)?;
    if config.genesis_commitment == NulsHash::default() || config.io_timeout.is_zero() {
        return Err(PbftSignerError::Protocol(
            "PBFT signer server context is invalid".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn signer_request_binds_typed_view_change_control_proof() {
        let reservation = PbftSafetyReservation {
            validator_set_id: 7,
            sender_index: 1,
            height: 42,
            view: 3,
            phase: PbftPhase::ViewChange,
            value_hash: NulsHash::default(),
        };
        let proof = PbftControlProof::ViewChange(None);
        let proof_bytes =
            PbftProtocolMessage::control_proof_bytes_for_phase(reservation.phase, &proof).unwrap();
        let request = encode_request(
            9,
            1,
            NulsHash::digest(b"genesis"),
            reservation,
            &proof_bytes,
        );
        let (request_id, decoded_reservation, decoded_proof) =
            decode_request(&request, 1, NulsHash::digest(b"genesis")).unwrap();
        assert_eq!(request_id, 9);
        assert_eq!(decoded_reservation, reservation);
        assert_eq!(decoded_proof, proof);
    }

    #[test]
    fn client_accepts_existing_owner_only_socket() {
        let root = std::env::temp_dir().join(format!(
            "nuls-pbft-signer-path-{}-{}",
            std::process::id(),
            REQUEST_ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).expect("create signer test directory");
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700))
            .expect("lock signer test directory");
        let socket_path = root.join("pbft.sock");
        let listener = UnixListener::bind(&socket_path).expect("bind signer test socket");
        fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600))
            .expect("lock signer test socket");
        let signer = UnixSocketPbftSigner::connect(
            &socket_path,
            1,
            NulsHash::digest(b"genesis"),
            vec![0; 2_592],
            Duration::from_secs(1),
        )
        .expect("connect to existing owner-only socket");
        assert_eq!(signer.chain_id, 1);
        drop(listener);
        fs::remove_file(&socket_path).expect("remove signer test socket");
        fs::remove_dir(&root).expect("remove signer test directory");
    }
}
