//! P2P network protocol primitives for NULS-Mars.
//!
//! This crate intentionally starts below the socket layer. It fixes the wire
//! message envelope, application handshake validation, and peer/address book
//! rules before async transports are introduced.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nuls_core::serialize::{write_var_bytes, NulsDecode, NulsEncode, NulsReader};
use nuls_core::{CoreError, CryptoSuite, NulsHash};
use nuls_crypto::CryptoRegistry;
use thiserror::Error;

mod inbound_work;

pub type Result<T> = std::result::Result<T, NetworkError>;

pub const MESSAGE_HEADER_SIZE: usize = 24;
pub const COMMAND_LENGTH: usize = 12;
pub const DEFAULT_MAGIC_NUMBER: u32 = 0x4d41_5253;
/// Protocol v3 commits to SHA3-512 identifiers and the ML-DSA-87 /
/// ML-KEM-1024 transport. Earlier peers cannot decode its fixed-width
/// hashes or security profile safely.
pub const DEFAULT_PROTOCOL_VERSION: u32 = 3;
pub const MAX_PAYLOAD_SIZE: usize = 4 * 1024 * 1024;
pub const MAX_HOST_LEN: usize = 255;
pub const MAX_ADDR_RESPONSE: usize = 200;
/// Keep peer discovery state finite even when remote nodes continually rotate
/// identities. This is deliberately larger than the live connection budget
/// while remaining small enough for predictable memory and sort costs.
pub const DEFAULT_PEER_BOOK_CAPACITY: usize = 4_096;
pub const MAX_BLOCK_HEADERS: usize = 2_000;
pub const MAX_TRANSACTION_INVENTORY_HASHES: usize = 4_096;
pub const MAX_COMPACT_BLOCK_TRANSACTIONS: usize = 10_000;
pub const COMPACT_BLOCK_V2_VERSION: u8 = 2;
pub const COMPACT_BLOCK_SHORT_ID_MASK: u64 = 0x0000_ffff_ffff_ffff;
const COMPACT_BLOCK_V2_SENTINEL: u32 = u32::MAX;
// A direct reply to a newblockhash or compactblock announcement.
const BLOCK_ANNOUNCEMENT_ACK_CODE: u32 = 0x4342_4b32;
pub const MAX_EVIDENCE_INVENTORY_HASHES: usize = 1_024;
pub const DEFAULT_INITIAL_PEER_SCORE: i32 = 50;
pub const DEFAULT_SOCKET_TIMEOUT: Duration = Duration::from_secs(3);
/// Bound concurrent inbound handshakes and message loops so a remote peer
/// cannot exhaust the process thread budget with stalled TCP connections.
pub const MAX_INBOUND_CONNECTIONS: usize = 128;
/// Bound simultaneous inbound sockets from one admission key before any
/// handshake work or handler thread is started. Keys are exact for IPv4 and
/// aggregate native IPv6 addresses by /64.
pub const MAX_INBOUND_CONNECTIONS_PER_IP: usize = 8;
/// Allow a short connection burst per IPv4 or IPv6-/64 admission key while
/// bounding reconnect churn.
pub const INBOUND_CONNECTION_TOKEN_CAPACITY_PER_IP: usize = 16;
/// Refill each connection admission key at four tokens per second.
pub const INBOUND_CONNECTION_TOKEN_REFILL_INTERVAL: Duration = Duration::from_millis(250);
/// Bound admission bookkeeping so rotating source addresses cannot grow the
/// tracked-IP map without limit.
pub const MAX_TRACKED_INBOUND_IPS: usize = 4_096;
/// Bound block-store and compact-block lookups performed for one inbound
/// connection, including repeated announcements that probe block existence.
pub const MAX_BLOCK_READ_REQUESTS_PER_CONNECTION: usize = 32;
/// Bound the encoded Block and BlockTxs frames served on one inbound
/// connection. Individual frames remain subject to MAX_PAYLOAD_SIZE as well.
pub const MAX_BLOCK_RESPONSE_BYTES_PER_CONNECTION: usize = 8 * 1024 * 1024;
pub const DEFAULT_TRANSACTION_RELAY_POOL_CAPACITY: usize = 64;
pub const TRANSACTION_RELAY_POOL_KEEPALIVE_AFTER_MS: u64 = 100;
pub const MAX_STATE_CHUNK_ITEMS: usize = 2_000;
pub const MAX_STATE_PROOF_ENTRIES: usize = 8_000;

/// Production-readiness of the transport implementation that actually owns
/// the P2P sockets. This status is deliberately not configurable: a node
/// operator cannot turn an unauthenticated transport into an approved one by
/// setting a flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportAvailability {
    Unavailable,
    Experimental,
    Approved,
}

impl fmt::Display for TransportAvailability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable => f.write_str("unavailable"),
            Self::Experimental => f.write_str("experimental"),
            Self::Approved => f.write_str("approved"),
        }
    }
}

/// Auditable security properties supplied by the active socket transport.
/// Application-level parsing checks are intentionally separated from
/// cryptographic transcript binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportSecurityProfile {
    pub peer_identity_authenticated: bool,
    pub transcript_authenticated: bool,
    pub chain_and_genesis_bound_to_transcript: bool,
    pub protocol_version_bound_to_transcript: bool,
    pub confidentiality: bool,
    pub replay_protected: bool,
    pub downgrade_protected: bool,
    pub plaintext_context_validated: bool,
}

impl TransportSecurityProfile {
    const fn availability(self) -> TransportAvailability {
        if self.peer_identity_authenticated
            && self.transcript_authenticated
            && self.chain_and_genesis_bound_to_transcript
            && self.protocol_version_bound_to_transcript
            && self.confidentiality
            && self.replay_protected
            && self.downgrade_protected
        {
            TransportAvailability::Approved
        } else {
            TransportAvailability::Experimental
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuntimeTransportImplementation {
    NoiseBootstrapMldsa87Mlkem1024V2,
}

const ACTIVE_RUNTIME_TRANSPORT: RuntimeTransportImplementation =
    RuntimeTransportImplementation::NoiseBootstrapMldsa87Mlkem1024V2;

pub const fn transport_implementation_name() -> &'static str {
    match ACTIVE_RUNTIME_TRANSPORT {
        RuntimeTransportImplementation::NoiseBootstrapMldsa87Mlkem1024V2 => {
            "noise_bootstrap_mldsa87_mlkem1024_v2"
        }
    }
}

/// Return the properties of the implementation used by [`NodeRuntime`].
pub const fn transport_security_profile() -> TransportSecurityProfile {
    match ACTIVE_RUNTIME_TRANSPORT {
        RuntimeTransportImplementation::NoiseBootstrapMldsa87Mlkem1024V2 => {
            TransportSecurityProfile {
                peer_identity_authenticated: true,
                transcript_authenticated: true,
                chain_and_genesis_bound_to_transcript: true,
                protocol_version_bound_to_transcript: true,
                confidentiality: true,
                replay_protected: true,
                downgrade_protected: true,
                plaintext_context_validated: false,
            }
        }
    }
}

/// Derive readiness from the active socket implementation, never from node
/// configuration or an operator-provided approval switch.
pub const fn transport_availability() -> TransportAvailability {
    transport_security_profile().availability()
}

/// Refuse production startup until the active transport supplies every
/// required authenticated-channel property.
pub fn validate_for_production() -> Result<()> {
    let availability = transport_availability();
    if availability != TransportAvailability::Approved {
        return Err(NetworkError::TransportUnavailableForProduction { availability });
    }
    // The active transport is hard-wired to ML-DSA-87/ML-KEM-1024. Keep the
    // immutable crypto admission check at this package boundary as well as
    // in the node config loader so direct production consumers cannot bypass
    // it. Test builds use the experimental fixture implementation and skip
    // this gate deliberately.
    if !cfg!(test) {
        CryptoRegistry::new()
            .validate_for_production(CryptoSuite::PqHigh)
            .map_err(|error| NetworkError::CryptoUnavailableForProduction {
                reason: error.to_string(),
            })?;
    }
    Ok(())
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum NetworkError {
    #[error("message too short: {actual} bytes, minimum {min} bytes")]
    MessageTooShort { actual: usize, min: usize },
    #[error("payload too large: {actual} bytes, maximum {max} bytes")]
    PayloadTooLarge { actual: usize, max: usize },
    #[error("incomplete payload: expected {expected} bytes, got {actual} bytes")]
    IncompletePayload { expected: usize, actual: usize },
    #[error("payload length mismatch: expected total {expected} bytes, got {actual} bytes")]
    PayloadLengthMismatch { expected: usize, actual: usize },
    #[error("magic number mismatch: expected {expected:#010x}, got {got:#010x}")]
    MagicMismatch { expected: u32, got: u32 },
    #[error("checksum mismatch: expected {expected:#010x}, got {got:#010x}")]
    ChecksumMismatch { expected: u32, got: u32 },
    #[error("invalid command: {0}")]
    InvalidCommand(String),
    #[error("unknown command: {0}")]
    UnknownCommand(String),
    #[error("payload type {payload:?} does not match header command {header}")]
    PayloadTypeMismatch {
        header: String,
        payload: MessageType,
    },
    #[error("invalid transport id: {0}")]
    InvalidTransport(u8),
    #[error("invalid bool byte: {0}")]
    InvalidBool(u8),
    #[error("invalid peer address: {0}")]
    InvalidPeerAddress(String),
    #[error("private or reserved peer address is not accepted: {0}")]
    PrivateOrReservedAddress(String),
    #[error("source {source_peer} exceeded announced address quota {max}")]
    AddressSourceQuotaExceeded { source_peer: PeerId, max: usize },
    #[error("address book is full: {max} entries")]
    AddressBookFull { max: usize },
    #[error("peer book is full: {max} entries")]
    PeerBookFull { max: usize },
    #[error("inbound block read request budget exceeded: maximum {max} per connection")]
    BlockReadRequestBudgetExceeded { max: usize },
    #[error(
        "inbound block response byte budget exceeded: attempted {attempted} bytes, maximum {max} per connection"
    )]
    BlockResponseByteBudgetExceeded { attempted: usize, max: usize },
    #[error("too many addresses: {actual}, maximum {max}")]
    TooManyAddresses { actual: usize, max: usize },
    #[error("too many block headers: {actual}, maximum {max}")]
    TooManyBlockHeaders { actual: usize, max: usize },
    #[error("too many transaction inventory hashes: {actual}, maximum {max}")]
    TooManyTransactionInventoryHashes { actual: usize, max: usize },
    #[error("too many evidence inventory hashes: {actual}, maximum {max}")]
    TooManyEvidenceInventoryHashes { actual: usize, max: usize },
    #[error("too many state chunk items: {actual}, maximum {max}")]
    TooManyStateChunkItems { actual: usize, max: usize },
    #[error("too many state proof entries: {actual}, maximum {max}")]
    TooManyStateProofEntries { actual: usize, max: usize },
    #[error("state chunk keys and values length mismatch: keys {keys}, values {values}")]
    StateChunkLengthMismatch { keys: usize, values: usize },
    #[error("unsupported protocol version: actual {actual}, minimum {minimum}")]
    UnsupportedProtocolVersion { minimum: u32, actual: u32 },
    #[error("peer chain id {actual} does not match local chain id {expected}")]
    WrongChainId { expected: u16, actual: u16 },
    #[error("peer genesis hash does not match local genesis hash")]
    GenesisMismatch,
    #[error("peer id matches local peer id")]
    SelfHandshake,
    #[error("peer identity mismatch: expected {expected}, got {got}")]
    PeerIdentityMismatch { expected: PeerId, got: PeerId },
    #[error("Tor-only peer cannot advertise consensus producer support")]
    TorOnlyConsensusPeer,
    #[error("active P2P transport is {availability}, not approved for production")]
    TransportUnavailableForProduction { availability: TransportAvailability },
    #[error("transport cryptography is not approved for production: {reason}")]
    CryptoUnavailableForProduction { reason: String },
    #[error("trailing bytes after payload decode")]
    TrailingBytes,
    #[error("invalid UTF-8 in network payload")]
    InvalidUtf8,
    #[error("I/O operation failed: {0}")]
    Io(String),
    #[error("unexpected message type: expected {expected:?}, got {actual:?}")]
    UnexpectedMessageType {
        expected: MessageType,
        actual: MessageType,
    },
    #[error("peer book lock poisoned")]
    PeerBookLockPoisoned,
    #[error("core decode failed: {0}")]
    Core(#[from] CoreError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PeerId(pub [u8; NulsHash::LENGTH]);

impl PeerId {
    pub fn from_public_key(public_key: impl AsRef<[u8]>) -> Self {
        Self(NulsHash::digest(public_key).into_bytes())
    }

    pub const fn as_bytes(&self) -> &[u8; NulsHash::LENGTH] {
        &self.0
    }
}

impl Default for PeerId {
    fn default() -> Self {
        Self([0u8; NulsHash::LENGTH])
    }
}

impl fmt::Display for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl NulsEncode for PeerId {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0);
    }
}

impl NulsDecode for PeerId {
    fn decode(reader: &mut NulsReader<'_>) -> nuls_core::Result<Self> {
        Ok(Self(reader.read_array()?))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportType {
    Tcp,
    Tor,
}

impl TransportType {
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Tcp => 1,
            Self::Tor => 2,
        }
    }

    pub fn from_u8(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::Tcp),
            2 => Ok(Self::Tor),
            other => Err(NetworkError::InvalidTransport(other)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PeerAddr {
    pub transport: TransportType,
    pub host: String,
    pub port: u16,
}

impl PeerAddr {
    pub fn new(transport: TransportType, host: impl Into<String>, port: u16) -> Result<Self> {
        if port == 0 {
            return Err(NetworkError::InvalidPeerAddress(
                "port must be non-zero".to_owned(),
            ));
        }

        let host = host.into();
        if host.is_empty() || host.len() > MAX_HOST_LEN || host.trim() != host {
            return Err(NetworkError::InvalidPeerAddress(host));
        }

        match transport {
            TransportType::Tcp => {
                let ip = host
                    .parse::<IpAddr>()
                    .map_err(|_| NetworkError::InvalidPeerAddress(host.clone()))?;
                Ok(Self {
                    transport,
                    host: canonical_peer_ip(ip).to_string(),
                    port,
                })
            }
            TransportType::Tor => {
                let host = host.to_ascii_lowercase();
                validate_onion_host(&host)?;
                Ok(Self {
                    transport,
                    host,
                    port,
                })
            }
        }
    }

    pub fn tcp(ip: IpAddr, port: u16) -> Result<Self> {
        Self::new(TransportType::Tcp, ip.to_string(), port)
    }

    pub fn tor(onion_host: impl Into<String>, port: u16) -> Result<Self> {
        Self::new(TransportType::Tor, onion_host, port)
    }

    pub fn from_addr_string(transport: TransportType, addr: &str) -> Result<Self> {
        match transport {
            TransportType::Tcp => {
                let socket = addr
                    .parse::<SocketAddr>()
                    .map_err(|_| NetworkError::InvalidPeerAddress(addr.to_owned()))?;
                Self::tcp(socket.ip(), socket.port())
            }
            TransportType::Tor => {
                let (host, port) = addr
                    .rsplit_once(':')
                    .ok_or_else(|| NetworkError::InvalidPeerAddress(addr.to_owned()))?;
                let port = port
                    .parse::<u16>()
                    .map_err(|_| NetworkError::InvalidPeerAddress(addr.to_owned()))?;
                Self::tor(host, port)
            }
        }
    }

    pub fn addr_string(&self) -> String {
        if let Some(socket) = self.socket_addr() {
            return socket.to_string();
        }
        match self.transport {
            TransportType::Tcp => {
                if self.host.contains(':') {
                    format!("[{}]:{}", self.host, self.port)
                } else {
                    format!("{}:{}", self.host, self.port)
                }
            }
            TransportType::Tor => format!("{}:{}", self.host, self.port),
        }
    }

    pub fn socket_addr(&self) -> Option<SocketAddr> {
        match self.transport {
            TransportType::Tcp => self
                .host
                .parse::<IpAddr>()
                .ok()
                .map(|ip| SocketAddr::new(canonical_peer_ip(ip), self.port)),
            TransportType::Tor => None,
        }
    }

    pub fn validate_routable(&self) -> Result<()> {
        match self.transport {
            TransportType::Tcp => {
                let ip = self
                    .host
                    .parse::<IpAddr>()
                    .map_err(|_| NetworkError::InvalidPeerAddress(self.addr_string()))?;
                if is_routable_ip(&ip) {
                    Ok(())
                } else {
                    Err(NetworkError::PrivateOrReservedAddress(self.addr_string()))
                }
            }
            TransportType::Tor => {
                validate_onion_host(&self.host)?;
                Ok(())
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MessageType {
    Version,
    Verack,
    Ping,
    Pong,
    GetAddr,
    Addr,
    Bye,
    GetTime,
    RespTime,
    GetBlockHeaders,
    BlockHeaders,
    GetBlock,
    Block,
    GetBlockTxs,
    BlockTxs,
    Transaction,
    TransactionInventory,
    GetTransaction,
    Evidence,
    EvidenceInventory,
    GetEvidence,
    Pbft,
    NewBlockHash,
    CompactBlock,
    GetBlocks,
    GetStateRoot,
    StateRoot,
    GetStateChunk,
    StateChunk,
    GetStateMetadata,
    StateMetadata,
    CrossChain,
    AiModelInventory,
    GetAiModels,
    AiModels,
}

impl MessageType {
    pub const fn command_name(self) -> &'static str {
        match self {
            Self::Version => "version",
            Self::Verack => "verack",
            Self::Ping => "ping",
            Self::Pong => "pong",
            Self::GetAddr => "getaddr",
            Self::Addr => "addr",
            Self::Bye => "bye",
            Self::GetTime => "gettime",
            Self::RespTime => "resptime",
            Self::GetBlockHeaders => "getheaders",
            Self::BlockHeaders => "blockheaders",
            Self::GetBlock => "getblock",
            Self::Block => "block",
            Self::GetBlockTxs => "getblocktxs",
            Self::BlockTxs => "blocktxs",
            Self::Transaction => "tx",
            Self::TransactionInventory => "txinv",
            Self::GetTransaction => "gettx",
            Self::Evidence => "evidence",
            Self::EvidenceInventory => "evidinv",
            Self::GetEvidence => "getevid",
            Self::Pbft => "pbft",
            Self::NewBlockHash => "newblockhash",
            Self::CompactBlock => "compactblock",
            Self::GetBlocks => "getblocks",
            Self::GetStateRoot => "getstateroot",
            Self::StateRoot => "stateroot",
            Self::GetStateChunk => "getstchunk",
            Self::StateChunk => "statechunk",
            Self::GetStateMetadata => "getstatemeta",
            Self::StateMetadata => "statemeta",
            Self::CrossChain => "crosschain",
            Self::AiModelInventory => "aimodelinv",
            Self::GetAiModels => "getaimodels",
            Self::AiModels => "aimodels",
        }
    }

    pub fn from_command(command: &str) -> Result<Self> {
        match command {
            "version" => Ok(Self::Version),
            "verack" => Ok(Self::Verack),
            "ping" => Ok(Self::Ping),
            "pong" => Ok(Self::Pong),
            "getaddr" => Ok(Self::GetAddr),
            "addr" => Ok(Self::Addr),
            "bye" => Ok(Self::Bye),
            "gettime" | "getTime" => Ok(Self::GetTime),
            "resptime" | "respTime" => Ok(Self::RespTime),
            "getheaders" | "getblockhdrs" | "getblockhead" | "getblockheaders" => {
                Ok(Self::GetBlockHeaders)
            }
            "blockheaders" => Ok(Self::BlockHeaders),
            "getblock" => Ok(Self::GetBlock),
            "block" => Ok(Self::Block),
            "getblocktxs" => Ok(Self::GetBlockTxs),
            "blocktxs" => Ok(Self::BlockTxs),
            "tx" | "transaction" => Ok(Self::Transaction),
            "txinv" => Ok(Self::TransactionInventory),
            "gettx" | "gettransaction" => Ok(Self::GetTransaction),
            "evidence" => Ok(Self::Evidence),
            "evidinv" | "evidenceinv" => Ok(Self::EvidenceInventory),
            "getevid" | "getevidence" => Ok(Self::GetEvidence),
            "pbft" => Ok(Self::Pbft),
            "newblockhash" => Ok(Self::NewBlockHash),
            "compactblock" => Ok(Self::CompactBlock),
            "getblocks" => Ok(Self::GetBlocks),
            "getstateroot" => Ok(Self::GetStateRoot),
            "stateroot" => Ok(Self::StateRoot),
            "getstchunk" | "getstatechunk" => Ok(Self::GetStateChunk),
            "statechunk" => Ok(Self::StateChunk),
            "getstatemeta" | "getstatemetadata" => Ok(Self::GetStateMetadata),
            "statemeta" | "statemetadata" => Ok(Self::StateMetadata),
            "crosschain" => Ok(Self::CrossChain),
            "aimodelinv" => Ok(Self::AiModelInventory),
            "getaimodels" => Ok(Self::GetAiModels),
            "aimodels" => Ok(Self::AiModels),
            other => Err(NetworkError::UnknownCommand(other.to_owned())),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageHeader {
    pub magic_number: u32,
    pub payload_length: u32,
    pub command: [u8; COMMAND_LENGTH],
    pub checksum: u32,
}

impl MessageHeader {
    pub fn new(magic_number: u32, command: &str, payload: &[u8]) -> Result<Self> {
        Ok(Self {
            magic_number,
            payload_length: payload.len() as u32,
            command: encode_command(command)?,
            checksum: compute_payload_checksum(payload),
        })
    }

    pub fn encode(&self) -> [u8; MESSAGE_HEADER_SIZE] {
        let mut out = [0u8; MESSAGE_HEADER_SIZE];
        out[0..4].copy_from_slice(&self.magic_number.to_le_bytes());
        out[4..8].copy_from_slice(&self.payload_length.to_le_bytes());
        out[8..20].copy_from_slice(&self.command);
        out[20..24].copy_from_slice(&self.checksum.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < MESSAGE_HEADER_SIZE {
            return Err(NetworkError::MessageTooShort {
                actual: bytes.len(),
                min: MESSAGE_HEADER_SIZE,
            });
        }

        let mut command = [0u8; COMMAND_LENGTH];
        command.copy_from_slice(&bytes[8..20]);
        validate_command_bytes(&command)?;

        Ok(Self {
            magic_number: u32::from_le_bytes(bytes[0..4].try_into().expect("4 byte slice")),
            payload_length: u32::from_le_bytes(bytes[4..8].try_into().expect("4 byte slice")),
            command,
            checksum: u32::from_le_bytes(bytes[20..24].try_into().expect("4 byte slice")),
        })
    }

    pub fn command_name(&self) -> Result<&str> {
        let len = self
            .command
            .iter()
            .position(|byte| *byte == 0xff)
            .unwrap_or(COMMAND_LENGTH);
        std::str::from_utf8(&self.command[..len]).map_err(|_| NetworkError::InvalidUtf8)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkMessage {
    pub header: MessageHeader,
    pub payload: MessagePayload,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MessagePayload {
    Version(VersionMessage),
    Verack(VerackMessage),
    Ping(PingMessage),
    Pong(PongMessage),
    GetAddr(GetAddrMessage),
    Addr(AddrMessage),
    Bye(ByeMessage),
    GetTime(GetTimeMessage),
    RespTime(RespTimeMessage),
    GetBlockHeaders(GetBlockHeadersMessage),
    BlockHeaders(BlockHeadersMessage),
    GetBlock(GetBlockMessage),
    Block(BlockMessage),
    GetBlockTxs(GetBlockTxsMessage),
    BlockTxs(BlockTxsMessage),
    Transaction(TransactionMessage),
    TransactionInventory(TransactionInventoryMessage),
    GetTransaction(GetTransactionMessage),
    Evidence(EvidenceMessage),
    EvidenceInventory(EvidenceInventoryMessage),
    GetEvidence(GetEvidenceMessage),
    Pbft(PbftMessage),
    CompactBlock(CompactBlockMessage),
    NewBlockHash(NewBlockHashMessage),
    GetBlocks(GetBlocksMessage),
    GetStateRoot(GetStateRootMessage),
    StateRoot(StateRootMessage),
    GetStateChunk(GetStateChunkMessage),
    StateChunk(StateChunkMessage),
    GetStateMetadata(GetStateMetadataMessage),
    StateMetadata(StateMetadataMessage),
    /// Opaque, bounded cross-chain protocol bytes. The cross-chain crate owns
    /// the authenticated payload format; the network crate only transports it.
    CrossChain(CrossChainMessage),
    AiModelInventory(AiModelInventoryMessage),
    GetAiModels(GetAiModelsMessage),
    AiModels(AiModelsMessage),
}

impl MessagePayload {
    pub const fn message_type(&self) -> MessageType {
        match self {
            Self::Version(_) => MessageType::Version,
            Self::Verack(_) => MessageType::Verack,
            Self::Ping(_) => MessageType::Ping,
            Self::Pong(_) => MessageType::Pong,
            Self::GetAddr(_) => MessageType::GetAddr,
            Self::Addr(_) => MessageType::Addr,
            Self::Bye(_) => MessageType::Bye,
            Self::GetTime(_) => MessageType::GetTime,
            Self::RespTime(_) => MessageType::RespTime,
            Self::GetBlockHeaders(_) => MessageType::GetBlockHeaders,
            Self::BlockHeaders(_) => MessageType::BlockHeaders,
            Self::GetBlock(_) => MessageType::GetBlock,
            Self::Block(_) => MessageType::Block,
            Self::GetBlockTxs(_) => MessageType::GetBlockTxs,
            Self::BlockTxs(_) => MessageType::BlockTxs,
            Self::Transaction(_) => MessageType::Transaction,
            Self::TransactionInventory(_) => MessageType::TransactionInventory,
            Self::GetTransaction(_) => MessageType::GetTransaction,
            Self::Evidence(_) => MessageType::Evidence,
            Self::EvidenceInventory(_) => MessageType::EvidenceInventory,
            Self::GetEvidence(_) => MessageType::GetEvidence,
            Self::Pbft(_) => MessageType::Pbft,
            Self::CompactBlock(_) => MessageType::CompactBlock,
            Self::NewBlockHash(_) => MessageType::NewBlockHash,
            Self::GetBlocks(_) => MessageType::GetBlocks,
            Self::GetStateRoot(_) => MessageType::GetStateRoot,
            Self::StateRoot(_) => MessageType::StateRoot,
            Self::GetStateChunk(_) => MessageType::GetStateChunk,
            Self::StateChunk(_) => MessageType::StateChunk,
            Self::GetStateMetadata(_) => MessageType::GetStateMetadata,
            Self::StateMetadata(_) => MessageType::StateMetadata,
            Self::CrossChain(_) => MessageType::CrossChain,
            Self::AiModelInventory(_) => MessageType::AiModelInventory,
            Self::GetAiModels(_) => MessageType::GetAiModels,
            Self::AiModels(_) => MessageType::AiModels,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionMessage {
    pub protocol_version: u32,
    pub chain_id: u16,
    pub node_id: PeerId,
    pub best_height: u64,
    pub best_hash: NulsHash,
    pub genesis_hash: NulsHash,
    pub addr_me: PeerAddr,
    pub timestamp_ms: u64,
    pub supports_consensus: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerackMessage {
    pub ack_code: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PingMessage {
    pub random_code: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PongMessage {
    pub random_code: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GetAddrMessage {
    pub chain_id: u16,
    pub is_cross: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddrMessage {
    pub chain_id: u16,
    pub addresses: Vec<PeerAddr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByeMessage {
    pub bye_code: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GetTimeMessage {
    pub message_id: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RespTimeMessage {
    pub message_id: u64,
    pub time_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GetBlockHeadersMessage {
    pub start_height: u64,
    pub count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockHeadersMessage {
    pub headers: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GetBlockMessage {
    pub block_hash: NulsHash,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockMessage {
    pub block_data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetBlockTxsMessage {
    pub block_hash: NulsHash,
    pub tx_hashes: Vec<NulsHash>,
    pub transaction_indices: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockTxsMessage {
    pub block_hash: NulsHash,
    pub tx_hashes: Vec<NulsHash>,
    pub transaction_indices: Vec<u32>,
    pub transactions: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionMessage {
    pub transaction_data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionInventoryMessage {
    pub tx_hashes: Vec<NulsHash>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetTransactionMessage {
    pub tx_hashes: Vec<NulsHash>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceMessage {
    pub evidence_data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PbftMessage {
    pub message_data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceInventoryMessage {
    pub evidence_hashes: Vec<NulsHash>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetEvidenceMessage {
    pub evidence_hashes: Vec<NulsHash>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewBlockHashMessage {
    pub block_hash: NulsHash,
    pub height: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactBlockMessage {
    pub block_hash: NulsHash,
    pub height: u64,
    pub block_header: Vec<u8>,
    /// Legacy v1 full transaction hashes. New producers leave this empty.
    pub tx_hashes: Vec<NulsHash>,
    /// A v2 compact nonce; `None` denotes the legacy full-hash encoding.
    pub nonce: Option<u64>,
    pub short_ids: Vec<u64>,
    pub prefilled_transactions: Vec<CompactBlockPrefilledTransaction>,
}

impl CompactBlockMessage {
    pub const fn is_v2(&self) -> bool {
        self.nonce.is_some()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactBlockPrefilledTransaction {
    pub transaction_index: u32,
    pub transaction_data: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GetBlocksMessage {
    pub start_height: u64,
    pub end_height: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GetStateRootMessage {
    pub block_height: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StateRootMessage {
    pub block_height: u64,
    pub root: NulsHash,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GetStateMetadataMessage;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StateMetadataMessage {
    pub latest_height: u64,
    pub state_size: u64,
    pub chunk_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrossChainMessage {
    pub message_data: Vec<u8>,
}

pub const MAX_AI_MODEL_SYNC_ITEMS: usize = 256;
pub const MAX_AI_MODEL_RECORD_BYTES: usize = 256 * 1024;
pub type AiModelId = [u8; 32];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiModelInventoryMessage {
    pub model_ids: Vec<AiModelId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetAiModelsMessage {
    pub model_ids: Vec<AiModelId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiModelsMessage {
    pub models: Vec<Vec<u8>>,
}

pub trait AiModelMessageHandler: Send + Sync {
    fn missing_model_ids(&self, model_ids: &[AiModelId]) -> Result<Vec<AiModelId>>;
    fn model_records(&self, model_ids: &[AiModelId]) -> Result<Vec<Vec<u8>>>;
    fn receive_model_records(&self, model_records: &[Vec<u8>]) -> Result<()>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetStateChunkMessage {
    /// Versioned immutable manifest identity expected by the requester.
    pub manifest_version: u16,
    pub snapshot_height: u64,
    pub snapshot_block_hash: NulsHash,
    pub snapshot_state_root: NulsHash,
    pub manifest_chunk_count: u32,
    pub manifest_max_chunk_bytes: u32,
    pub start_key: Vec<u8>,
    pub limit: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateChunkMessage {
    pub manifest_version: u16,
    pub snapshot_height: u64,
    pub snapshot_block_hash: NulsHash,
    pub snapshot_state_root: NulsHash,
    pub manifest_chunk_count: u32,
    pub manifest_max_chunk_bytes: u32,
    pub keys: Vec<Vec<u8>>,
    pub values: Vec<Vec<u8>>,
    pub proof_entries: Vec<(Vec<u8>, Vec<u8>)>,
    pub next_key: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageCodec {
    magic_number: u32,
    max_payload_size: usize,
}

impl MessageCodec {
    pub const fn new(magic_number: u32) -> Self {
        Self {
            magic_number,
            max_payload_size: MAX_PAYLOAD_SIZE,
        }
    }

    pub const fn with_max_payload_size(magic_number: u32, max_payload_size: usize) -> Self {
        Self {
            magic_number,
            max_payload_size,
        }
    }

    pub fn encode(&self, payload: &MessagePayload) -> Result<Vec<u8>> {
        self.checked_payload_len(encoded_payload_len(payload)?)?;
        let payload_bytes = encode_payload(payload)?;
        if payload_bytes.len() > self.max_payload_size {
            return Err(NetworkError::PayloadTooLarge {
                actual: payload_bytes.len(),
                max: self.max_payload_size,
            });
        }

        let header = MessageHeader::new(
            self.magic_number,
            payload.message_type().command_name(),
            &payload_bytes,
        )?;
        let mut out = Vec::with_capacity(MESSAGE_HEADER_SIZE + payload_bytes.len());
        out.extend_from_slice(&header.encode());
        out.extend_from_slice(&payload_bytes);
        Ok(out)
    }

    fn checked_payload_len(&self, payload_len: usize) -> Result<usize> {
        if payload_len > self.max_payload_size {
            return Err(NetworkError::PayloadTooLarge {
                actual: payload_len,
                max: self.max_payload_size,
            });
        }
        Ok(payload_len)
    }

    pub fn decode(&self, bytes: &[u8]) -> Result<NetworkMessage> {
        let header = MessageHeader::decode(bytes)?;
        if header.magic_number != self.magic_number {
            return Err(NetworkError::MagicMismatch {
                expected: self.magic_number,
                got: header.magic_number,
            });
        }

        let payload_len = header.payload_length as usize;
        if payload_len > self.max_payload_size {
            return Err(NetworkError::PayloadTooLarge {
                actual: payload_len,
                max: self.max_payload_size,
            });
        }

        let expected_total =
            MESSAGE_HEADER_SIZE
                .checked_add(payload_len)
                .ok_or(NetworkError::PayloadTooLarge {
                    actual: payload_len,
                    max: self.max_payload_size,
                })?;
        if bytes.len() < expected_total {
            return Err(NetworkError::IncompletePayload {
                expected: payload_len,
                actual: bytes.len().saturating_sub(MESSAGE_HEADER_SIZE),
            });
        }
        if bytes.len() != expected_total {
            return Err(NetworkError::PayloadLengthMismatch {
                expected: expected_total,
                actual: bytes.len(),
            });
        }

        let payload_bytes = &bytes[MESSAGE_HEADER_SIZE..expected_total];
        let expected_checksum = compute_payload_checksum(payload_bytes);
        if header.checksum != expected_checksum {
            return Err(NetworkError::ChecksumMismatch {
                expected: expected_checksum,
                got: header.checksum,
            });
        }

        let command = header.command_name()?.to_owned();
        let message_type = MessageType::from_command(&command)?;
        let payload = decode_payload(message_type, payload_bytes)?;
        if payload.message_type() != message_type {
            return Err(NetworkError::PayloadTypeMismatch {
                header: command,
                payload: payload.message_type(),
            });
        }

        Ok(NetworkMessage { header, payload })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScoringEvent {
    HandshakeSuccess,
    ValidBlock,
    ValidTransaction,
    ValidEvidence,
    PingSuccess,
    ValidAddress,
    ValidShred,
    FastResponse,
    InvalidMessage,
    InvalidBlock,
    InvalidTransaction,
    PingTimeout,
    RateLimitViolation,
    DuplicateData,
    ProtocolViolation,
    OversizedMessage,
    InconsistentHeight,
    Idle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerScore {
    pub base_score: i32,
    pub latency_score: i32,
    pub reliability_score: i32,
    pub protocol_score: i32,
    pub contribution_score: i32,
}

impl PeerScore {
    pub const fn new() -> Self {
        Self {
            base_score: DEFAULT_INITIAL_PEER_SCORE,
            latency_score: 0,
            reliability_score: 0,
            protocol_score: 0,
            contribution_score: 0,
        }
    }

    pub fn total(&self) -> i32 {
        (self.base_score
            + self.latency_score
            + self.reliability_score
            + self.protocol_score
            + self.contribution_score)
            .clamp(-100, 100)
    }

    pub fn is_preferred(&self) -> bool {
        self.total() >= 80
    }

    pub fn should_disconnect(&self) -> bool {
        self.total() <= 0
    }

    pub fn should_ban(&self) -> bool {
        self.total() <= -50
    }

    pub fn update_latency(&mut self, rtt_ms: u32) {
        self.latency_score = match rtt_ms {
            0..=50 => 20,
            51..=100 => 10,
            101..=300 => 0,
            301..=1000 => -5,
            _ => -20,
        };
    }

    pub fn update_reliability(&mut self, success_rate: f64) {
        self.reliability_score = if success_rate >= 0.99 {
            30
        } else if success_rate >= 0.95 {
            20
        } else if success_rate >= 0.90 {
            10
        } else if success_rate >= 0.80 {
            0
        } else if success_rate >= 0.50 {
            -15
        } else {
            -30
        };
    }

    pub fn record_event(&mut self, event: ScoringEvent) {
        match event {
            ScoringEvent::ValidBlock => {
                self.contribution_score = (self.contribution_score + 3).min(50)
            }
            ScoringEvent::ValidTransaction => {
                self.contribution_score = (self.contribution_score + 1).min(50)
            }
            ScoringEvent::ValidEvidence => {
                self.contribution_score = (self.contribution_score + 1).min(50)
            }
            ScoringEvent::ValidShred => {
                self.contribution_score = (self.contribution_score + 2).min(50)
            }
            ScoringEvent::ValidAddress => {
                self.contribution_score = (self.contribution_score + 1).min(50)
            }
            ScoringEvent::ProtocolViolation => {
                self.protocol_score = (self.protocol_score - 20).max(-50)
            }
            ScoringEvent::InvalidMessage => {
                self.protocol_score = (self.protocol_score - 5).max(-50)
            }
            ScoringEvent::InvalidBlock => self.protocol_score = (self.protocol_score - 10).max(-50),
            ScoringEvent::InvalidTransaction => {
                self.protocol_score = (self.protocol_score - 3).max(-50)
            }
            ScoringEvent::OversizedMessage => {
                self.protocol_score = (self.protocol_score - 10).max(-50)
            }
            ScoringEvent::InconsistentHeight => {
                self.protocol_score = (self.protocol_score - 15).max(-50)
            }
            ScoringEvent::PingSuccess => {
                self.reliability_score = (self.reliability_score + 1).min(30)
            }
            ScoringEvent::PingTimeout => {
                self.reliability_score = (self.reliability_score - 5).max(-30)
            }
            ScoringEvent::RateLimitViolation => {
                self.reliability_score = (self.reliability_score - 10).max(-30)
            }
            ScoringEvent::DuplicateData => {
                self.reliability_score = (self.reliability_score - 2).max(-30)
            }
            ScoringEvent::Idle => self.reliability_score = (self.reliability_score - 3).max(-30),
            ScoringEvent::HandshakeSuccess => self.base_score = (self.base_score + 5).min(100),
            ScoringEvent::FastResponse => self.base_score = (self.base_score + 1).min(100),
        }
    }
}

impl Default for PeerScore {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerInfo {
    pub id: PeerId,
    pub addr: PeerAddr,
    pub reachable_addr: Option<SocketAddr>,
    pub chain_id: u16,
    pub magic_number: u32,
    pub protocol_version: u32,
    pub best_height: u64,
    pub best_hash: NulsHash,
    pub supports_consensus: bool,
    pub score: PeerScore,
}

impl PeerInfo {
    pub fn transport(&self) -> TransportType {
        self.addr.transport
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandshakeValidator {
    pub magic_number: u32,
    pub chain_id: u16,
    pub genesis_hash: NulsHash,
    pub local_peer_id: PeerId,
    pub min_protocol_version: u32,
    pub allow_private_peer_addrs: bool,
}

impl HandshakeValidator {
    pub const fn new(
        magic_number: u32,
        chain_id: u16,
        genesis_hash: NulsHash,
        local_peer_id: PeerId,
    ) -> Self {
        Self {
            magic_number,
            chain_id,
            genesis_hash,
            local_peer_id,
            min_protocol_version: DEFAULT_PROTOCOL_VERSION,
            allow_private_peer_addrs: false,
        }
    }

    pub const fn with_min_protocol_version(mut self, min_protocol_version: u32) -> Self {
        self.min_protocol_version = min_protocol_version;
        self
    }

    pub const fn with_private_peer_addrs(mut self, allow_private_peer_addrs: bool) -> Self {
        self.allow_private_peer_addrs = allow_private_peer_addrs;
        self
    }

    pub fn validate_version(&self, message: &VersionMessage) -> Result<PeerInfo> {
        self.validate_version_with_peer_id(message, &message.node_id)
    }

    pub fn validate_version_with_peer_id(
        &self,
        message: &VersionMessage,
        noise_peer_id: &PeerId,
    ) -> Result<PeerInfo> {
        if message.protocol_version < self.min_protocol_version {
            return Err(NetworkError::UnsupportedProtocolVersion {
                minimum: self.min_protocol_version,
                actual: message.protocol_version,
            });
        }
        if message.chain_id != self.chain_id {
            return Err(NetworkError::WrongChainId {
                expected: self.chain_id,
                actual: message.chain_id,
            });
        }
        if message.genesis_hash != self.genesis_hash {
            return Err(NetworkError::GenesisMismatch);
        }
        if message.node_id == self.local_peer_id {
            return Err(NetworkError::SelfHandshake);
        }
        if &message.node_id != noise_peer_id {
            return Err(NetworkError::PeerIdentityMismatch {
                expected: *noise_peer_id,
                got: message.node_id,
            });
        }
        if message.addr_me.transport == TransportType::Tor && message.supports_consensus {
            return Err(NetworkError::TorOnlyConsensusPeer);
        }
        if !self.allow_private_peer_addrs {
            message.addr_me.validate_routable()?;
        }

        let mut score = PeerScore::new();
        score.record_event(ScoringEvent::HandshakeSuccess);
        Ok(PeerInfo {
            id: message.node_id,
            addr: message.addr_me.clone(),
            reachable_addr: None,
            chain_id: message.chain_id,
            magic_number: self.magic_number,
            protocol_version: message.protocol_version,
            best_height: message.best_height,
            best_hash: message.best_hash,
            supports_consensus: message.supports_consensus,
            score,
        })
    }
}

#[derive(Debug, Clone)]
pub struct PeerBook {
    peers: HashMap<PeerId, PeerInfo>,
    peer_sources: HashMap<PeerId, PeerId>,
    source_counts: HashMap<PeerId, usize>,
    max_addresses_per_source: usize,
    max_peers: usize,
    allow_private_peer_addrs: bool,
}

impl PeerBook {
    pub fn new(max_addresses_per_source: usize) -> Self {
        Self::new_with_policy_and_capacity(
            max_addresses_per_source,
            false,
            DEFAULT_PEER_BOOK_CAPACITY,
        )
    }

    pub fn new_with_capacity(max_addresses_per_source: usize, max_peers: usize) -> Self {
        Self::new_with_policy_and_capacity(max_addresses_per_source, false, max_peers)
    }

    pub fn new_with_policy(
        max_addresses_per_source: usize,
        allow_private_peer_addrs: bool,
    ) -> Self {
        Self::new_with_policy_and_capacity(
            max_addresses_per_source,
            allow_private_peer_addrs,
            DEFAULT_PEER_BOOK_CAPACITY,
        )
    }

    pub fn new_with_policy_and_capacity(
        max_addresses_per_source: usize,
        allow_private_peer_addrs: bool,
        max_peers: usize,
    ) -> Self {
        Self {
            peers: HashMap::new(),
            peer_sources: HashMap::new(),
            source_counts: HashMap::new(),
            max_addresses_per_source,
            max_peers,
            allow_private_peer_addrs,
        }
    }

    pub fn len(&self) -> usize {
        self.peers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }

    pub fn get(&self, peer_id: &PeerId) -> Option<&PeerInfo> {
        self.peers.get(peer_id)
    }

    pub fn all(&self) -> Vec<PeerInfo> {
        let mut peers = self.peers.values().cloned().collect::<Vec<_>>();
        peers.sort_by(|a, b| {
            b.score
                .total()
                .cmp(&a.score.total())
                .then_with(|| b.best_height.cmp(&a.best_height))
                .then_with(|| a.id.0.cmp(&b.id.0))
        });
        peers
    }

    pub fn add_peer(&mut self, source: Option<PeerId>, mut peer: PeerInfo) -> Result<bool> {
        if !self.allow_private_peer_addrs {
            peer.addr.validate_routable()?;
        }
        if peer.addr.transport == TransportType::Tor && peer.supports_consensus {
            return Err(NetworkError::TorOnlyConsensusPeer);
        }

        if let Some(existing) = self.peers.get(&peer.id) {
            peer.score = existing.score;
            if peer.reachable_addr.is_none() {
                peer.reachable_addr = existing.reachable_addr;
            }
            self.peers.insert(peer.id, peer);
            return Ok(false);
        }

        if let Some(source) = source {
            self.check_source_quota(source)?;
        }
        self.make_room_for(&peer)?;

        if let Some(source) = source {
            self.peer_sources.insert(peer.id, source);
            *self.source_counts.entry(source).or_default() += 1;
        }
        self.peers.insert(peer.id, peer);
        debug_assert!(self.peers.len() <= self.max_peers);
        Ok(true)
    }

    pub fn remove(&mut self, peer_id: &PeerId) -> Option<PeerInfo> {
        let removed = self.peers.remove(peer_id)?;
        if let Some(source) = self.peer_sources.remove(peer_id) {
            let remove_source = if let Some(count) = self.source_counts.get_mut(&source) {
                debug_assert!(*count > 0);
                *count = count.saturating_sub(1);
                *count == 0
            } else {
                false
            };
            if remove_source {
                self.source_counts.remove(&source);
            }
        }
        Some(removed)
    }

    pub fn peers_by_transport(&self, transport: TransportType) -> Vec<PeerInfo> {
        self.all()
            .into_iter()
            .filter(|peer| peer.addr.transport == transport)
            .collect()
    }

    pub fn best_height(&self) -> Option<(u64, NulsHash)> {
        self.peers
            .values()
            .max_by_key(|peer| peer.best_height)
            .map(|peer| (peer.best_height, peer.best_hash))
    }

    pub fn record_event(&mut self, peer_id: &PeerId, event: ScoringEvent) -> Option<i32> {
        let peer = self.peers.get_mut(peer_id)?;
        peer.score.record_event(event);
        Some(peer.score.total())
    }

    fn check_source_quota(&self, source: PeerId) -> Result<()> {
        let count = self.source_counts.get(&source).copied().unwrap_or_default();
        if count >= self.max_addresses_per_source {
            Err(NetworkError::AddressSourceQuotaExceeded {
                source_peer: source,
                max: self.max_addresses_per_source,
            })
        } else {
            Ok(())
        }
    }

    fn make_room_for(&mut self, peer: &PeerInfo) -> Result<()> {
        if self.peers.len() < self.max_peers {
            return Ok(());
        }

        let Some(eviction_id) = self
            .peers
            .values()
            .min_by(|left, right| Self::retention_cmp(left, right))
            .filter(|incumbent| Self::retention_cmp(peer, incumbent).is_gt())
            .map(|incumbent| incumbent.id)
        else {
            return Err(NetworkError::PeerBookFull {
                max: self.max_peers,
            });
        };

        self.remove(&eviction_id);
        Ok(())
    }

    fn retention_cmp(left: &PeerInfo, right: &PeerInfo) -> std::cmp::Ordering {
        left.reachable_addr
            .is_some()
            .cmp(&right.reachable_addr.is_some())
            .then_with(|| left.score.total().cmp(&right.score.total()))
            // Lower peer IDs win otherwise-equal ties. This makes the retained
            // set deterministic regardless of insertion order.
            .then_with(|| right.id.0.cmp(&left.id.0))
    }
}

impl Default for PeerBook {
    fn default() -> Self {
        Self::new(MAX_ADDR_RESPONSE)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TransactionRelayPoolStats {
    pub connection_count: usize,
    pub opened_connection_count: u64,
    pub reused_connection_count: u64,
    pub dropped_connection_count: u64,
    pub keepalive_ping_count: u64,
    pub keepalive_failure_count: u64,
}

trait RuntimePeerIo: Read + Write + Send {
    fn deadline(&self) -> Option<Instant>;
    fn set_deadline(&mut self, deadline: Option<Instant>);
    fn check_deadline(&self) -> std::io::Result<()> {
        if self
            .deadline()
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "peer operation deadline expired",
            ));
        }
        Ok(())
    }
}

impl RuntimePeerIo for deadline_io::DeadlineTcpStream {
    fn deadline(&self) -> Option<Instant> {
        self.deadline()
    }

    fn set_deadline(&mut self, deadline: Option<Instant>) {
        self.set_deadline(deadline);
    }
}

impl RuntimePeerIo for secure_transport::SecureSocket {
    fn deadline(&self) -> Option<Instant> {
        self.deadline()
    }

    fn set_deadline(&mut self, deadline: Option<Instant>) {
        self.set_deadline(deadline);
    }
}

impl<T: RuntimePeerIo + ?Sized> RuntimePeerIo for Box<T> {
    fn deadline(&self) -> Option<Instant> {
        (**self).deadline()
    }

    fn set_deadline(&mut self, deadline: Option<Instant>) {
        (**self).set_deadline(deadline);
    }
}

#[cfg(test)]
impl RuntimePeerIo for std::io::Cursor<Vec<u8>> {
    fn deadline(&self) -> Option<Instant> {
        None
    }
    fn set_deadline(&mut self, _deadline: Option<Instant>) {}
}

#[cfg(test)]
impl RuntimePeerIo for TcpStream {
    fn deadline(&self) -> Option<Instant> {
        None
    }
    fn set_deadline(&mut self, _deadline: Option<Instant>) {}
}

struct OutboundConnectionPermit {
    active_connections: Arc<AtomicUsize>,
}

impl OutboundConnectionPermit {
    fn acquire(active_connections: Arc<AtomicUsize>) -> Self {
        active_connections.fetch_add(1, Ordering::AcqRel);
        Self { active_connections }
    }
}

impl Drop for OutboundConnectionPermit {
    fn drop(&mut self) {
        let released =
            self.active_connections
                .fetch_update(Ordering::AcqRel, Ordering::Relaxed, |current| {
                    current.checked_sub(1)
                });
        debug_assert!(released.is_ok());
    }
}

/// A runtime stream owns the outbound live-connection lease for its lifetime.
/// This includes pooled transaction-relay streams, so the metric reflects
/// actual open sockets rather than the number of successful handshakes.
struct RuntimePeerStream {
    io: Box<dyn RuntimePeerIo>,
    _outbound_permit: Option<OutboundConnectionPermit>,
}

impl RuntimePeerStream {
    fn inbound(io: Box<dyn RuntimePeerIo>) -> Self {
        Self {
            io,
            _outbound_permit: None,
        }
    }

    fn outbound(io: Box<dyn RuntimePeerIo>, active_connections: Arc<AtomicUsize>) -> Self {
        Self {
            io,
            _outbound_permit: Some(OutboundConnectionPermit::acquire(active_connections)),
        }
    }
}

impl Read for RuntimePeerStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.io.read(buf)
    }
}

impl RuntimePeerIo for RuntimePeerStream {
    fn deadline(&self) -> Option<Instant> {
        self.io.deadline()
    }

    fn set_deadline(&mut self, deadline: Option<Instant>) {
        self.io.set_deadline(deadline);
    }
}

impl Write for RuntimePeerStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.io.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.io.flush()
    }
}

struct TransactionRelayPooledConnection {
    stream: RuntimePeerStream,
    codec: MessageCodec,
    peer: PeerInfo,
    last_used_ms: u64,
}

impl TransactionRelayPooledConnection {
    fn new(stream: RuntimePeerStream, codec: MessageCodec, peer: PeerInfo) -> Self {
        Self {
            stream,
            codec,
            peer,
            last_used_ms: now_millis(),
        }
    }
}

struct TransactionRelayConnectionPool {
    connections: HashMap<SocketAddr, TransactionRelayPooledConnection>,
    order: Vec<SocketAddr>,
    capacity: usize,
    opened_connection_count: u64,
    reused_connection_count: u64,
    dropped_connection_count: u64,
    keepalive_ping_count: u64,
    keepalive_failure_count: u64,
}

impl TransactionRelayConnectionPool {
    fn new(capacity: usize) -> Self {
        Self {
            connections: HashMap::new(),
            order: Vec::new(),
            capacity: capacity.max(1),
            opened_connection_count: 0,
            reused_connection_count: 0,
            dropped_connection_count: 0,
            keepalive_ping_count: 0,
            keepalive_failure_count: 0,
        }
    }

    fn take(&mut self, addr: &SocketAddr) -> Option<TransactionRelayPooledConnection> {
        let connection = self.connections.remove(addr)?;
        self.order.retain(|candidate| candidate != addr);
        Some(connection)
    }

    fn insert(&mut self, addr: SocketAddr, connection: TransactionRelayPooledConnection) {
        if self.connections.insert(addr, connection).is_none() {
            self.order.push(addr);
        }
        while self.connections.len() > self.capacity {
            if let Some(evicted) = self.order.first().copied() {
                self.order.remove(0);
                if self.connections.remove(&evicted).is_some() {
                    self.dropped_connection_count = self.dropped_connection_count.saturating_add(1);
                }
            } else {
                break;
            }
        }
    }

    fn record_opened(&mut self) {
        self.opened_connection_count = self.opened_connection_count.saturating_add(1);
    }

    fn record_reused(&mut self) {
        self.reused_connection_count = self.reused_connection_count.saturating_add(1);
    }

    fn record_dropped(&mut self) {
        self.dropped_connection_count = self.dropped_connection_count.saturating_add(1);
    }

    fn record_keepalive_ping(&mut self) {
        self.keepalive_ping_count = self.keepalive_ping_count.saturating_add(1);
    }

    fn record_keepalive_failure(&mut self) {
        self.keepalive_failure_count = self.keepalive_failure_count.saturating_add(1);
    }

    fn stats(&self) -> TransactionRelayPoolStats {
        TransactionRelayPoolStats {
            connection_count: self.connections.len(),
            opened_connection_count: self.opened_connection_count,
            reused_connection_count: self.reused_connection_count,
            dropped_connection_count: self.dropped_connection_count,
            keepalive_ping_count: self.keepalive_ping_count,
            keepalive_failure_count: self.keepalive_failure_count,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressEntry {
    pub addr: PeerAddr,
    pub chain_id: u16,
    pub source: PeerId,
    pub score: i32,
    pub fail_count: u32,
}

#[derive(Debug, Clone)]
pub struct AddressBook {
    entries: HashMap<PeerAddr, AddressEntry>,
    source_counts: HashMap<PeerId, usize>,
    max_addresses_per_source: usize,
    max_entries: usize,
}

impl AddressBook {
    pub fn new(max_addresses_per_source: usize, max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            source_counts: HashMap::new(),
            max_addresses_per_source,
            max_entries,
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn get(&self, addr: &PeerAddr) -> Option<&AddressEntry> {
        self.entries.get(addr)
    }

    pub fn add(&mut self, source: PeerId, chain_id: u16, addr: PeerAddr) -> Result<bool> {
        addr.validate_routable()?;
        if self.entries.contains_key(&addr) {
            return Ok(false);
        }
        if self.entries.len() >= self.max_entries {
            return Err(NetworkError::AddressBookFull {
                max: self.max_entries,
            });
        }

        let count = self.source_counts.get(&source).copied().unwrap_or_default();
        if count >= self.max_addresses_per_source {
            return Err(NetworkError::AddressSourceQuotaExceeded {
                source_peer: source,
                max: self.max_addresses_per_source,
            });
        }

        self.source_counts.insert(source, count + 1);
        self.entries.insert(
            addr.clone(),
            AddressEntry {
                addr,
                chain_id,
                source,
                score: 1,
                fail_count: 0,
            },
        );
        Ok(true)
    }

    pub fn add_many(&mut self, source: PeerId, message: &AddrMessage) -> Result<usize> {
        let mut added = 0;
        for addr in &message.addresses {
            if self.add(source, message.chain_id, addr.clone())? {
                added += 1;
            }
        }
        Ok(added)
    }

    pub fn addresses(&self, limit: usize, transport: Option<TransportType>) -> Vec<PeerAddr> {
        let mut entries = self
            .entries
            .values()
            .filter(|entry| match transport {
                Some(expected) => entry.addr.transport == expected,
                None => true,
            })
            .cloned()
            .collect::<Vec<_>>();
        entries.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| a.fail_count.cmp(&b.fail_count))
                .then_with(|| a.addr.host.cmp(&b.addr.host))
                .then_with(|| a.addr.port.cmp(&b.addr.port))
        });
        entries
            .into_iter()
            .take(limit)
            .map(|entry| entry.addr)
            .collect()
    }

    pub fn mark_failure(&mut self, addr: &PeerAddr) -> Option<u32> {
        let entry = self.entries.get_mut(addr)?;
        entry.fail_count = entry.fail_count.saturating_add(1);
        entry.score = (entry.score - 2).max(-100);
        Some(entry.fail_count)
    }

    pub fn record_valid(&mut self, addr: &PeerAddr) -> Option<i32> {
        let entry = self.entries.get_mut(addr)?;
        entry.score = (entry.score + 1).min(100);
        Some(entry.score)
    }
}

pub trait SnapSyncProvider: Send + Sync {
    fn state_root(&self, block_height: u64) -> Result<NulsHash> {
        let _ = block_height;
        Err(NetworkError::InvalidCommand(
            "state root query is not supported".to_owned(),
        ))
    }
    fn state_metadata(&self) -> Result<StateMetadataMessage>;
    fn state_chunk(&self, request: &GetStateChunkMessage) -> Result<StateChunkMessage>;
}

pub trait BlockMessageHandler: Send + Sync {
    fn receive_block(&self, block_data: &[u8]) -> Result<()>;

    fn receive_block_from(&self, _source_peer: Option<PeerId>, block_data: &[u8]) -> Result<()> {
        self.receive_block(block_data)
    }

    fn block_by_hash(&self, _block_hash: &NulsHash) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }

    fn block_transactions_by_indices(
        &self,
        _block_hash: &NulsHash,
        _transaction_indices: &[u32],
    ) -> Result<Option<Vec<Vec<u8>>>> {
        Ok(None)
    }

    fn receive_compact_block(
        &self,
        _source_peer: Option<PeerId>,
        _compact_block: &CompactBlockMessage,
    ) -> Result<bool> {
        let _ = (_source_peer, _compact_block);
        Ok(false)
    }

    fn receive_pbft_message(
        &self,
        _source_peer: Option<PeerId>,
        _message_data: &[u8],
    ) -> Result<()> {
        Err(NetworkError::InvalidCommand(
            "PBFT message handling is not configured".to_owned(),
        ))
    }
}

pub trait TransactionMessageHandler: Send + Sync {
    fn receive_transaction(&self, transaction_data: &[u8]) -> Result<()>;

    fn contains_transaction(&self, tx_hash: &NulsHash) -> Result<bool> {
        let _ = tx_hash;
        Ok(false)
    }

    fn transaction_data(&self, _tx_hash: &NulsHash) -> Result<Option<Vec<u8>>> {
        let _ = _tx_hash;
        Ok(None)
    }

    fn should_request_transaction_from(
        &self,
        source_peer: Option<PeerId>,
        tx_hash: &NulsHash,
    ) -> Result<bool> {
        Ok(!self
            .missing_transactions_from(source_peer, &[*tx_hash])?
            .is_empty())
    }

    fn missing_transactions_from(
        &self,
        source_peer: Option<PeerId>,
        tx_hashes: &[NulsHash],
    ) -> Result<Vec<NulsHash>> {
        let _ = source_peer;
        validate_transaction_inventory_hash_count(tx_hashes.len())?;
        let mut seen = HashSet::new();
        let mut missing = Vec::new();
        for tx_hash in tx_hashes {
            if seen.insert(*tx_hash) && !self.contains_transaction(tx_hash)? {
                missing.push(*tx_hash);
            }
        }
        Ok(missing)
    }

    fn receive_transaction_from(
        &self,
        source_peer: Option<PeerId>,
        transaction_data: &[u8],
    ) -> Result<()> {
        let _ = source_peer;
        self.receive_transaction(transaction_data)
    }
}

pub trait EvidenceMessageHandler: Send + Sync {
    fn receive_evidence(&self, evidence_data: &[u8]) -> Result<()>;

    fn contains_evidence(&self, evidence_hash: &NulsHash) -> Result<bool> {
        let _ = evidence_hash;
        Ok(false)
    }

    fn missing_evidence_from(
        &self,
        source_peer: Option<PeerId>,
        evidence_hashes: &[NulsHash],
    ) -> Result<Vec<NulsHash>> {
        let _ = source_peer;
        validate_evidence_inventory_hash_count(evidence_hashes.len())?;
        let mut seen = HashSet::new();
        let mut missing = Vec::new();
        for evidence_hash in evidence_hashes {
            if seen.insert(*evidence_hash) && !self.contains_evidence(evidence_hash)? {
                missing.push(*evidence_hash);
            }
        }
        Ok(missing)
    }

    fn receive_evidence_from(
        &self,
        source_peer: Option<PeerId>,
        evidence_data: &[u8],
    ) -> Result<()> {
        let _ = source_peer;
        self.receive_evidence(evidence_data)
    }

    fn evidence_by_hash(&self, _evidence_hash: &NulsHash) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }
}

#[derive(Clone)]
pub struct NodeRuntimeConfig {
    pub magic_number: u32,
    pub chain_id: u16,
    pub genesis_hash: NulsHash,
    pub node_id: PeerId,
    pub protocol_version: u32,
    pub best_height: u64,
    pub best_hash: NulsHash,
    pub advertised_addr: PeerAddr,
    pub supports_consensus: bool,
    pub bind_addr: SocketAddr,
    pub max_addresses_per_source: usize,
    pub snap_sync_provider: Option<Arc<dyn SnapSyncProvider>>,
    pub block_message_handler: Option<Arc<dyn BlockMessageHandler>>,
    pub transaction_message_handler: Option<Arc<dyn TransactionMessageHandler>>,
    pub evidence_message_handler: Option<Arc<dyn EvidenceMessageHandler>>,
}

impl NodeRuntimeConfig {
    pub fn version_message(&self) -> VersionMessage {
        self.version_message_with_tip(self.best_height, self.best_hash)
    }

    fn version_message_with_tip(&self, best_height: u64, best_hash: NulsHash) -> VersionMessage {
        VersionMessage {
            protocol_version: self.protocol_version,
            chain_id: self.chain_id,
            node_id: self.node_id,
            best_height,
            best_hash,
            genesis_hash: self.genesis_hash,
            addr_me: self.advertised_addr.clone(),
            timestamp_ms: now_millis(),
            supports_consensus: self.supports_consensus,
        }
    }

    pub fn transport_context(&self) -> secure_transport::TransportContext {
        secure_transport::TransportContext::new(
            self.magic_number,
            self.chain_id,
            self.genesis_hash,
            self.protocol_version,
            self.protocol_version,
            secure_transport::SECURE_TRANSPORT_VERSION,
        )
    }

    pub fn handshake_validator(&self) -> HandshakeValidator {
        HandshakeValidator::new(
            self.magic_number,
            self.chain_id,
            self.genesis_hash,
            self.node_id,
        )
        .with_min_protocol_version(self.protocol_version)
        .with_private_peer_addrs(self.permits_private_peer_addrs())
    }

    // A node bound to a private interface is an explicitly private mesh
    // participant (for example an isolated Docker validator network).  Its
    // authenticated peers legitimately advertise RFC1918 addresses.  Public
    // and wildcard-bound nodes keep the stricter routable-address policy.
    fn permits_private_peer_addrs(&self) -> bool {
        match canonical_peer_ip(self.bind_addr.ip()) {
            IpAddr::V4(ip) => ip.is_loopback() || ip.is_private(),
            IpAddr::V6(ip) => ip.is_loopback() || ip.is_unique_local(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RuntimeChainTip {
    best_height: u64,
    best_hash: NulsHash,
}

impl RuntimeChainTip {
    const fn new(best_height: u64, best_hash: NulsHash) -> Self {
        Self {
            best_height,
            best_hash,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct InboundIpAdmissionLimits {
    max_tracked_ips: usize,
    max_concurrent_per_ip: usize,
    token_capacity: usize,
    token_refill_interval: Duration,
}

impl Default for InboundIpAdmissionLimits {
    fn default() -> Self {
        Self {
            max_tracked_ips: MAX_TRACKED_INBOUND_IPS,
            max_concurrent_per_ip: MAX_INBOUND_CONNECTIONS_PER_IP,
            token_capacity: INBOUND_CONNECTION_TOKEN_CAPACITY_PER_IP,
            token_refill_interval: INBOUND_CONNECTION_TOKEN_REFILL_INTERVAL,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InboundIpAdmissionRejection {
    ConcurrentLimit { max: usize },
    RateLimit,
    TrackingCapacity { max: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct InboundIpAdmissionEntry {
    active_connections: usize,
    tokens: usize,
    last_refill: Duration,
    last_seen: Duration,
}

#[derive(Debug)]
struct InboundIpAdmissionLimiter {
    limits: InboundIpAdmissionLimits,
    entries: HashMap<IpAddr, InboundIpAdmissionEntry>,
}

impl InboundIpAdmissionLimiter {
    fn new(limits: InboundIpAdmissionLimits) -> Self {
        Self {
            limits,
            entries: HashMap::new(),
        }
    }

    fn try_acquire(
        &mut self,
        remote_ip: IpAddr,
        now: Duration,
    ) -> std::result::Result<(), InboundIpAdmissionRejection> {
        let remote_ip = canonical_inbound_ip(remote_ip);
        if self.limits.max_concurrent_per_ip == 0 {
            return Err(InboundIpAdmissionRejection::ConcurrentLimit { max: 0 });
        }
        if self.limits.token_capacity == 0 {
            return Err(InboundIpAdmissionRejection::RateLimit);
        }

        if let Some(entry) = self.entries.get_mut(&remote_ip) {
            Self::refill_tokens(entry, self.limits, now);
            if entry.active_connections >= self.limits.max_concurrent_per_ip {
                return Err(InboundIpAdmissionRejection::ConcurrentLimit {
                    max: self.limits.max_concurrent_per_ip,
                });
            }
            if entry.tokens == 0 {
                return Err(InboundIpAdmissionRejection::RateLimit);
            }
            entry.tokens -= 1;
            entry.active_connections += 1;
            entry.last_seen = now;
            return Ok(());
        }

        self.make_tracking_room()?;
        self.entries.insert(
            remote_ip,
            InboundIpAdmissionEntry {
                active_connections: 1,
                tokens: self.limits.token_capacity - 1,
                last_refill: now,
                last_seen: now,
            },
        );
        debug_assert!(self.entries.len() <= self.limits.max_tracked_ips);
        Ok(())
    }

    fn release(&mut self, remote_ip: IpAddr, now: Duration) {
        let remote_ip = canonical_inbound_ip(remote_ip);
        let Some(entry) = self.entries.get_mut(&remote_ip) else {
            return;
        };
        debug_assert!(entry.active_connections > 0);
        if entry.active_connections > 0 {
            entry.active_connections -= 1;
            entry.last_seen = now;
        }
    }

    fn make_tracking_room(&mut self) -> std::result::Result<(), InboundIpAdmissionRejection> {
        if self.entries.len() < self.limits.max_tracked_ips {
            return Ok(());
        }

        let eviction_ip = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.active_connections == 0)
            .min_by(|(left_ip, left), (right_ip, right)| {
                left.last_seen
                    .cmp(&right.last_seen)
                    .then_with(|| left_ip.cmp(right_ip))
            })
            .map(|(ip, _)| *ip);
        let Some(eviction_ip) = eviction_ip else {
            return Err(InboundIpAdmissionRejection::TrackingCapacity {
                max: self.limits.max_tracked_ips,
            });
        };
        self.entries.remove(&eviction_ip);
        Ok(())
    }

    fn refill_tokens(
        entry: &mut InboundIpAdmissionEntry,
        limits: InboundIpAdmissionLimits,
        now: Duration,
    ) {
        if limits.token_refill_interval.is_zero() {
            entry.tokens = limits.token_capacity;
            entry.last_refill = now;
            return;
        }
        let elapsed = now.saturating_sub(entry.last_refill);
        let refill_count = elapsed.as_nanos() / limits.token_refill_interval.as_nanos();
        if refill_count == 0 {
            return;
        }
        let refill_count = refill_count.min(usize::MAX as u128) as usize;
        entry.tokens = entry
            .tokens
            .saturating_add(refill_count)
            .min(limits.token_capacity);
        // Conservatively discard a partial interval. This keeps refill math
        // deterministic and never grants more than the configured rate.
        entry.last_refill = now;
    }

    #[cfg(test)]
    fn tracked_ip_count(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    fn is_tracking(&self, remote_ip: IpAddr) -> bool {
        self.entries.contains_key(&canonical_inbound_ip(remote_ip))
    }
}

fn canonical_inbound_ip(remote_ip: IpAddr) -> IpAddr {
    match remote_ip {
        IpAddr::V6(ipv6) => {
            if let Some(ipv4) = ipv6.to_ipv4_mapped() {
                return IpAddr::V4(ipv4);
            }
            let segments = ipv6.segments();
            IpAddr::V6(Ipv6Addr::new(
                segments[0],
                segments[1],
                segments[2],
                segments[3],
                0,
                0,
                0,
                0,
            ))
        }
        ip => ip,
    }
}

struct GlobalInboundConnectionPermit {
    active_connections: Arc<AtomicUsize>,
}

impl GlobalInboundConnectionPermit {
    fn try_acquire(active_connections: Arc<AtomicUsize>) -> Option<Self> {
        active_connections
            .fetch_update(Ordering::AcqRel, Ordering::Relaxed, |current| {
                (current < MAX_INBOUND_CONNECTIONS).then_some(current.saturating_add(1))
            })
            .ok()?;
        Some(Self { active_connections })
    }
}

impl Drop for GlobalInboundConnectionPermit {
    fn drop(&mut self) {
        let released =
            self.active_connections
                .fetch_update(Ordering::AcqRel, Ordering::Relaxed, |current| {
                    current.checked_sub(1)
                });
        debug_assert!(released.is_ok());
    }
}

struct InboundConnectionPermit {
    remote_ip: IpAddr,
    ip_limiter: Option<Arc<Mutex<InboundIpAdmissionLimiter>>>,
    clock_origin: Instant,
    _global: GlobalInboundConnectionPermit,
}

impl InboundConnectionPermit {
    fn try_acquire(
        active_connections: &Arc<AtomicUsize>,
        ip_limiter: &Arc<Mutex<InboundIpAdmissionLimiter>>,
        remote_ip: IpAddr,
        clock_origin: Instant,
    ) -> Option<Self> {
        let global = GlobalInboundConnectionPermit::try_acquire(Arc::clone(active_connections))?;
        // A loopback address is reachable only from this host.  Exempt it
        // from the untrusted-peer per-IP burst limiter so a local multi-node
        // cluster does not treat every validator as one hostile remote IP.
        // The global connection cap remains in force in both cases.
        if remote_ip.is_loopback() {
            return Some(Self {
                remote_ip,
                ip_limiter: None,
                clock_origin,
                _global: global,
            });
        }
        let remote_ip = canonical_inbound_ip(remote_ip);
        let admitted = ip_limiter
            .lock()
            .ok()?
            .try_acquire(remote_ip, clock_origin.elapsed())
            .is_ok();
        admitted.then(|| Self {
            remote_ip,
            ip_limiter: Some(Arc::clone(ip_limiter)),
            clock_origin,
            _global: global,
        })
    }
}

impl Drop for InboundConnectionPermit {
    fn drop(&mut self) {
        let Some(ip_limiter) = &self.ip_limiter else {
            return;
        };
        let mut limiter = match ip_limiter.lock() {
            Ok(limiter) => limiter,
            Err(poisoned) => poisoned.into_inner(),
        };
        limiter.release(self.remote_ip, self.clock_origin.elapsed());
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RuntimeTransportStats {
    pub authenticated_handshake_success_count: usize,
    pub handshake_rejection_count: usize,
    pub inbound_active_connection_count: usize,
    pub outbound_active_connection_count: usize,
    pub active_connection_count: usize,
}

struct RuntimeTransportMetrics {
    authenticated_handshake_success_count: AtomicUsize,
    handshake_rejection_count: AtomicUsize,
    inbound_active_connections: Arc<AtomicUsize>,
    outbound_active_connections: Arc<AtomicUsize>,
}

impl Default for RuntimeTransportMetrics {
    fn default() -> Self {
        Self {
            authenticated_handshake_success_count: AtomicUsize::new(0),
            handshake_rejection_count: AtomicUsize::new(0),
            inbound_active_connections: Arc::new(AtomicUsize::new(0)),
            outbound_active_connections: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl RuntimeTransportMetrics {
    fn snapshot(&self) -> RuntimeTransportStats {
        let inbound_active_connection_count =
            self.inbound_active_connections.load(Ordering::Acquire);
        let outbound_active_connection_count =
            self.outbound_active_connections.load(Ordering::Acquire);
        RuntimeTransportStats {
            authenticated_handshake_success_count: self
                .authenticated_handshake_success_count
                .load(Ordering::Relaxed),
            handshake_rejection_count: self.handshake_rejection_count.load(Ordering::Relaxed),
            inbound_active_connection_count,
            outbound_active_connection_count,
            active_connection_count: inbound_active_connection_count
                .saturating_add(outbound_active_connection_count),
        }
    }
}

pub struct NodeRuntime {
    config: NodeRuntimeConfig,
    transport_identity: Option<Arc<secure_transport::TransportIdentity>>,
    local_addr: SocketAddr,
    peer_book: Arc<Mutex<PeerBook>>,
    transaction_relay_pool: Arc<Mutex<TransactionRelayConnectionPool>>,
    chain_tip: Arc<Mutex<RuntimeChainTip>>,
    transport_metrics: Arc<RuntimeTransportMetrics>,
    ai_model_message_handler: Arc<Mutex<Option<Arc<dyn AiModelMessageHandler>>>>,
    shutdown: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
}

#[derive(Clone)]
pub struct NodeRuntimeClient {
    config: NodeRuntimeConfig,
    transport_identity: Option<Arc<secure_transport::TransportIdentity>>,
    peer_book: Arc<Mutex<PeerBook>>,
    transaction_relay_pool: Arc<Mutex<TransactionRelayConnectionPool>>,
    chain_tip: Arc<Mutex<RuntimeChainTip>>,
    transport_metrics: Arc<RuntimeTransportMetrics>,
    ai_model_message_handler: Arc<Mutex<Option<Arc<dyn AiModelMessageHandler>>>>,
}

impl NodeRuntime {
    pub fn start(config: NodeRuntimeConfig) -> Result<Self> {
        Self::start_with_optional_transport_identity(config, None)
    }

    pub fn start_with_transport_identity(
        config: NodeRuntimeConfig,
        transport_identity: Arc<secure_transport::TransportIdentity>,
    ) -> Result<Self> {
        if config.node_id != transport_identity.peer_id() {
            return Err(NetworkError::InvalidCommand(format!(
                "transport identity peer ID {} does not match runtime node ID {}",
                transport_identity.peer_id(),
                config.node_id
            )));
        }
        Self::start_with_optional_transport_identity(config, Some(transport_identity))
    }

    fn start_with_optional_transport_identity(
        config: NodeRuntimeConfig,
        transport_identity: Option<Arc<secure_transport::TransportIdentity>>,
    ) -> Result<Self> {
        let listener = TcpListener::bind(config.bind_addr).map_err(io_error_to_network)?;
        listener
            .set_nonblocking(true)
            .map_err(io_error_to_network)?;
        let local_addr = listener.local_addr().map_err(io_error_to_network)?;
        log::info!(
            target: "nuls-network",
            "p2p runtime listening chain_id={} magic_number={} node_id={} requested_bind={} local_addr={} transport_mode={}",
            config.chain_id,
            config.magic_number,
            config.node_id,
            config.bind_addr,
            local_addr,
            if transport_identity.is_some() {
                transport_implementation_name()
            } else {
                "plaintext_tcp_v2"
            },
        );

        let peer_book = Arc::new(Mutex::new(PeerBook::new_with_policy(
            config.max_addresses_per_source,
            config.permits_private_peer_addrs(),
        )));
        let transaction_relay_pool = Arc::new(Mutex::new(TransactionRelayConnectionPool::new(
            DEFAULT_TRANSACTION_RELAY_POOL_CAPACITY,
        )));
        let chain_tip = Arc::new(Mutex::new(RuntimeChainTip::new(
            config.best_height,
            config.best_hash,
        )));
        let transport_metrics = Arc::new(RuntimeTransportMetrics::default());
        let ai_model_message_handler = Arc::new(Mutex::new(None));
        let shutdown = Arc::new(AtomicBool::new(false));
        let inbound_ip_limiter = Arc::new(Mutex::new(InboundIpAdmissionLimiter::new(
            InboundIpAdmissionLimits::default(),
        )));
        let inbound_admission_clock = Instant::now();
        let inbound_work_limiter = Arc::new(inbound_work::InboundWorkLimiter::new());

        let accept_shutdown = shutdown.clone();
        let accept_peer_book = peer_book.clone();
        let accept_chain_tip = chain_tip.clone();
        let accept_config = config.clone();
        let accept_transport_identity = transport_identity.clone();
        let accept_transport_metrics = Arc::clone(&transport_metrics);
        let accept_ai_model_message_handler = Arc::clone(&ai_model_message_handler);
        let accept_local_addr = local_addr;
        let accept_thread = thread::spawn(move || {
            while !accept_shutdown.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, remote_addr)) => {
                        log::debug!(
                            target: "nuls-network",
                            "inbound TCP connection accepted local_addr={} remote_addr={}",
                            accept_local_addr,
                            remote_addr
                        );
                        let Some(connection_permit) = InboundConnectionPermit::try_acquire(
                            &accept_transport_metrics.inbound_active_connections,
                            &inbound_ip_limiter,
                            remote_addr.ip(),
                            inbound_admission_clock,
                        ) else {
                            drop(stream);
                            continue;
                        };
                        let handler_config = accept_config.clone();
                        let handler_peer_book = accept_peer_book.clone();
                        let handler_chain_tip = accept_chain_tip.clone();
                        let handler_transport_identity = accept_transport_identity.clone();
                        let handler_transport_metrics = Arc::clone(&accept_transport_metrics);
                        let handler_ai_model_message_handler =
                            Arc::clone(&accept_ai_model_message_handler);
                        let handler_work_limiter = Arc::clone(&inbound_work_limiter);
                        thread::spawn(move || {
                            let _connection_permit = connection_permit;
                            if let Err(error) = handle_inbound_connection(
                                stream,
                                &handler_config,
                                &handler_peer_book,
                                &handler_chain_tip,
                                handler_transport_identity.as_deref(),
                                &handler_transport_metrics,
                                &handler_ai_model_message_handler,
                                &handler_work_limiter,
                            ) {
                                log::warn!(
                                    target: "nuls-network",
                                    "inbound connection closed with error remote_addr={} error={}",
                                    remote_addr,
                                    error
                                );
                            }
                        });
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => {
                        log::warn!(
                            target: "nuls-network",
                            "p2p listener accept failed local_addr={} error={}",
                            accept_local_addr,
                            error
                        );
                        thread::sleep(Duration::from_millis(10));
                    }
                }
            }
        });

        Ok(Self {
            config,
            transport_identity,
            local_addr,
            peer_book,
            transaction_relay_pool,
            chain_tip,
            transport_metrics,
            ai_model_message_handler,
            shutdown,
            accept_thread: Some(accept_thread),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn transport_peer_id(&self) -> Option<PeerId> {
        self.transport_identity
            .as_ref()
            .map(|identity| identity.peer_id())
    }

    pub fn transport_mode(&self) -> &'static str {
        if self.transport_identity.is_some() {
            transport_implementation_name()
        } else {
            "plaintext_tcp_v2"
        }
    }

    pub fn transport_stats(&self) -> RuntimeTransportStats {
        self.transport_metrics.snapshot()
    }

    pub fn is_running(&self) -> bool {
        self.accept_thread.is_some()
    }

    pub fn known_peers(&self) -> Result<Vec<PeerInfo>> {
        let book = self
            .peer_book
            .lock()
            .map_err(|_| NetworkError::PeerBookLockPoisoned)?;
        Ok(book.all())
    }

    pub fn update_chain_tip(&self, best_height: u64, best_hash: NulsHash) -> Result<()> {
        self.client().update_chain_tip(best_height, best_hash)
    }

    pub fn chain_tip(&self) -> Result<(u64, NulsHash)> {
        self.client().chain_tip()
    }

    pub fn reachable_peer_addrs(&self) -> Result<Vec<SocketAddr>> {
        self.client().reachable_peer_addrs()
    }

    pub fn client(&self) -> NodeRuntimeClient {
        NodeRuntimeClient {
            config: self.config.clone(),
            transport_identity: self.transport_identity.clone(),
            peer_book: Arc::clone(&self.peer_book),
            transaction_relay_pool: Arc::clone(&self.transaction_relay_pool),
            chain_tip: Arc::clone(&self.chain_tip),
            transport_metrics: Arc::clone(&self.transport_metrics),
            ai_model_message_handler: Arc::clone(&self.ai_model_message_handler),
        }
    }

    pub fn connect_and_ping(
        &self,
        remote_socket_addr: SocketAddr,
        random_code: u32,
    ) -> Result<PeerInfo> {
        self.client()
            .connect_and_ping(remote_socket_addr, random_code)
    }

    pub fn send_block(
        &self,
        remote_socket_addr: SocketAddr,
        block_data: Vec<u8>,
    ) -> Result<PeerInfo> {
        self.client().send_block(remote_socket_addr, block_data)
    }

    pub fn send_pbft_message(
        &self,
        remote_socket_addr: SocketAddr,
        message_data: Vec<u8>,
    ) -> Result<PeerInfo> {
        self.client()
            .send_pbft_message(remote_socket_addr, message_data)
    }

    pub fn request_block(
        &self,
        remote_socket_addr: SocketAddr,
        block_hash: NulsHash,
    ) -> Result<Vec<u8>> {
        self.client().request_block(remote_socket_addr, block_hash)
    }

    pub fn request_block_txs(
        &self,
        remote_socket_addr: SocketAddr,
        block_hash: NulsHash,
        tx_hashes: Vec<NulsHash>,
    ) -> Result<BlockTxsMessage> {
        self.client()
            .request_block_txs(remote_socket_addr, block_hash, tx_hashes)
    }

    pub fn send_compact_block(
        &self,
        remote_socket_addr: SocketAddr,
        compact_block: CompactBlockMessage,
        block_data: Vec<u8>,
    ) -> Result<PeerInfo> {
        self.client()
            .send_compact_block(remote_socket_addr, compact_block, block_data)
    }

    pub fn send_new_block_hash(
        &self,
        remote_socket_addr: SocketAddr,
        block_hash: NulsHash,
        height: u64,
        block_data: Vec<u8>,
    ) -> Result<PeerInfo> {
        self.client()
            .send_new_block_hash(remote_socket_addr, block_hash, height, block_data)
    }

    pub fn send_transaction(
        &self,
        remote_socket_addr: SocketAddr,
        transaction_data: Vec<u8>,
    ) -> Result<PeerInfo> {
        self.client()
            .send_transaction(remote_socket_addr, transaction_data)
    }

    pub fn send_transaction_with_hash(
        &self,
        remote_socket_addr: SocketAddr,
        tx_hash: NulsHash,
        transaction_data: Vec<u8>,
    ) -> Result<PeerInfo> {
        self.client()
            .send_transaction_with_hash(remote_socket_addr, tx_hash, transaction_data)
    }

    pub fn send_transactions_with_hashes(
        &self,
        remote_socket_addr: SocketAddr,
        transactions: Vec<(NulsHash, Vec<u8>)>,
    ) -> Result<PeerInfo> {
        self.client()
            .send_transactions_with_hashes(remote_socket_addr, transactions)
    }

    pub fn send_evidence_with_hash(
        &self,
        remote_socket_addr: SocketAddr,
        evidence_hash: NulsHash,
        evidence_data: Vec<u8>,
    ) -> Result<PeerInfo> {
        self.client()
            .send_evidence_with_hash(remote_socket_addr, evidence_hash, evidence_data)
    }

    pub fn send_evidence_with_hashes(
        &self,
        remote_socket_addr: SocketAddr,
        evidence: Vec<(NulsHash, Vec<u8>)>,
    ) -> Result<PeerInfo> {
        self.client()
            .send_evidence_with_hashes(remote_socket_addr, evidence)
    }

    pub fn request_state_metadata(
        &self,
        remote_socket_addr: SocketAddr,
    ) -> Result<StateMetadataMessage> {
        let (mut stream, codec, _peer) = self
            .client()
            .connect_handshaked_stream(remote_socket_addr)?;
        write_message(
            &mut stream,
            &codec,
            &MessagePayload::GetStateMetadata(GetStateMetadataMessage),
        )?;
        let metadata = expect_state_metadata(read_message(&mut stream, &codec)?)?;
        write_message(
            &mut stream,
            &codec,
            &MessagePayload::Bye(ByeMessage { bye_code: 0 }),
        )?;
        Ok(metadata)
    }

    pub fn request_peer_addresses(
        &self,
        remote_socket_addr: SocketAddr,
        chain_id: u16,
    ) -> Result<Vec<PeerAddr>> {
        self.client()
            .request_peer_addresses(remote_socket_addr, chain_id)
    }

    pub fn request_state_root(
        &self,
        remote_socket_addr: SocketAddr,
        block_height: u64,
    ) -> Result<StateRootMessage> {
        let (mut stream, codec, _peer) = self
            .client()
            .connect_handshaked_stream(remote_socket_addr)?;
        write_message(
            &mut stream,
            &codec,
            &MessagePayload::GetStateRoot(GetStateRootMessage { block_height }),
        )?;
        let root = expect_state_root(read_message(&mut stream, &codec)?)?;
        write_message(
            &mut stream,
            &codec,
            &MessagePayload::Bye(ByeMessage { bye_code: 0 }),
        )?;
        Ok(root)
    }

    pub fn request_state_chunk(
        &self,
        remote_socket_addr: SocketAddr,
        request: GetStateChunkMessage,
    ) -> Result<StateChunkMessage> {
        let (mut stream, codec, _peer) = self
            .client()
            .connect_handshaked_stream(remote_socket_addr)?;
        write_message(&mut stream, &codec, &MessagePayload::GetStateChunk(request))?;
        let chunk = expect_state_chunk(read_message(&mut stream, &codec)?)?;
        write_message(
            &mut stream,
            &codec,
            &MessagePayload::Bye(ByeMessage { bye_code: 0 }),
        )?;
        Ok(chunk)
    }

    pub fn stop(&mut self) -> Result<()> {
        let Some(handle) = self.accept_thread.take() else {
            return Ok(());
        };
        log::info!(
            target: "nuls-network",
            "stopping p2p runtime local_addr={} chain_id={}",
            self.local_addr,
            self.config.chain_id
        );
        self.shutdown.store(true, Ordering::Relaxed);
        handle
            .join()
            .map_err(|_| NetworkError::Io("accept thread panicked".to_owned()))?;
        log::info!(
            target: "nuls-network",
            "p2p runtime stopped local_addr={} chain_id={}",
            self.local_addr,
            self.config.chain_id
        );
        Ok(())
    }
}

impl NodeRuntimeClient {
    pub fn transport_peer_id(&self) -> Option<PeerId> {
        self.transport_identity
            .as_ref()
            .map(|identity| identity.peer_id())
    }

    pub fn transport_stats(&self) -> RuntimeTransportStats {
        self.transport_metrics.snapshot()
    }

    pub fn update_chain_tip(&self, best_height: u64, best_hash: NulsHash) -> Result<()> {
        let mut tip = self
            .chain_tip
            .lock()
            .map_err(|_| NetworkError::Io("runtime chain tip lock poisoned".to_owned()))?;
        *tip = RuntimeChainTip::new(best_height, best_hash);
        Ok(())
    }

    pub fn chain_tip(&self) -> Result<(u64, NulsHash)> {
        let tip = self
            .chain_tip
            .lock()
            .map_err(|_| NetworkError::Io("runtime chain tip lock poisoned".to_owned()))?;
        Ok((tip.best_height, tip.best_hash))
    }

    pub fn bind_ai_model_message_handler(
        &self,
        handler: Arc<dyn AiModelMessageHandler>,
    ) -> Result<()> {
        self.ai_model_message_handler
            .lock()
            .map_err(|_| NetworkError::Io("AI model message handler lock poisoned".to_owned()))?
            .replace(handler);
        Ok(())
    }

    fn version_message(&self) -> Result<VersionMessage> {
        let tip = self
            .chain_tip
            .lock()
            .map_err(|_| NetworkError::Io("runtime chain tip lock poisoned".to_owned()))?;
        Ok(self
            .config
            .version_message_with_tip(tip.best_height, tip.best_hash))
    }

    pub fn known_peer_infos(&self) -> Result<Vec<PeerInfo>> {
        let book = self
            .peer_book
            .lock()
            .map_err(|_| NetworkError::PeerBookLockPoisoned)?;
        Ok(book.all())
    }

    pub fn reachable_peer_infos(&self) -> Result<Vec<PeerInfo>> {
        let book = self
            .peer_book
            .lock()
            .map_err(|_| NetworkError::PeerBookLockPoisoned)?;
        Ok(book
            .all()
            .into_iter()
            .filter(|peer| peer.reachable_addr.is_some())
            .collect())
    }

    pub fn reachable_peers(&self) -> Result<Vec<(PeerId, SocketAddr)>> {
        let mut peers = self
            .reachable_peer_infos()?
            .into_iter()
            .filter_map(|peer| peer.reachable_addr.map(|addr| (peer.id, addr)))
            .collect::<Vec<_>>();
        peers.sort_by(|(left_id, left_addr), (right_id, right_addr)| {
            left_addr
                .cmp(right_addr)
                .then_with(|| left_id.0.cmp(&right_id.0))
        });
        peers.dedup();
        Ok(peers)
    }

    pub fn reachable_peer_addrs(&self) -> Result<Vec<SocketAddr>> {
        let mut addrs = self
            .reachable_peers()?
            .into_iter()
            .map(|(_, addr)| addr)
            .collect::<Vec<_>>();
        addrs.sort();
        addrs.dedup();
        Ok(addrs)
    }

    pub fn transaction_relay_pool_stats(&self) -> Result<TransactionRelayPoolStats> {
        let pool = self.lock_transaction_relay_pool()?;
        Ok(pool.stats())
    }

    fn lock_transaction_relay_pool(
        &self,
    ) -> Result<MutexGuard<'_, TransactionRelayConnectionPool>> {
        self.transaction_relay_pool
            .lock()
            .map_err(|_| NetworkError::Io("transaction relay pool lock poisoned".to_owned()))
    }

    pub fn send_block(
        &self,
        remote_socket_addr: SocketAddr,
        block_data: Vec<u8>,
    ) -> Result<PeerInfo> {
        let (mut stream, codec, peer) = self.connect_handshaked_stream(remote_socket_addr)?;
        write_message(
            &mut stream,
            &codec,
            &MessagePayload::Block(BlockMessage { block_data }),
        )?;
        write_message(
            &mut stream,
            &codec,
            &MessagePayload::Bye(ByeMessage { bye_code: 0 }),
        )?;
        Ok(peer)
    }

    pub fn send_pbft_message(
        &self,
        remote_socket_addr: SocketAddr,
        message_data: Vec<u8>,
    ) -> Result<PeerInfo> {
        let (mut stream, codec, peer) = self.connect_handshaked_stream(remote_socket_addr)?;
        write_message(
            &mut stream,
            &codec,
            &MessagePayload::Pbft(PbftMessage { message_data }),
        )?;
        write_message(
            &mut stream,
            &codec,
            &MessagePayload::Bye(ByeMessage { bye_code: 0 }),
        )?;
        Ok(peer)
    }

    pub fn send_compact_block(
        &self,
        remote_socket_addr: SocketAddr,
        compact_block: CompactBlockMessage,
        block_data: Vec<u8>,
    ) -> Result<PeerInfo> {
        self.send_block_announcement(
            remote_socket_addr,
            MessagePayload::CompactBlock(compact_block),
            block_data,
        )
    }

    pub fn request_block(
        &self,
        remote_socket_addr: SocketAddr,
        block_hash: NulsHash,
    ) -> Result<Vec<u8>> {
        let (mut stream, codec, _peer) = self.connect_handshaked_stream(remote_socket_addr)?;
        write_message(
            &mut stream,
            &codec,
            &MessagePayload::GetBlock(GetBlockMessage { block_hash }),
        )?;
        let block = expect_block(read_message(&mut stream, &codec)?)?;
        write_message(
            &mut stream,
            &codec,
            &MessagePayload::Bye(ByeMessage { bye_code: 0 }),
        )?;
        Ok(block.block_data)
    }

    pub fn request_block_txs(
        &self,
        remote_socket_addr: SocketAddr,
        block_hash: NulsHash,
        tx_hashes: Vec<NulsHash>,
    ) -> Result<BlockTxsMessage> {
        let (mut stream, codec, _peer) = self.connect_handshaked_stream(remote_socket_addr)?;
        write_message(
            &mut stream,
            &codec,
            &MessagePayload::GetBlockTxs(GetBlockTxsMessage {
                block_hash,
                tx_hashes,
                transaction_indices: Vec::new(),
            }),
        )?;
        let block_txs = match read_message(&mut stream, &codec)? {
            MessagePayload::BlockTxs(message) => message,
            MessagePayload::Bye(_) => {
                return Err(NetworkError::InvalidCommand(
                    "peer did not provide compact tx data".to_owned(),
                ))
            }
            other => {
                return Err(NetworkError::UnexpectedMessageType {
                    expected: MessageType::BlockTxs,
                    actual: other.message_type(),
                })
            }
        };
        write_message(
            &mut stream,
            &codec,
            &MessagePayload::Bye(ByeMessage { bye_code: 0 }),
        )?;
        Ok(block_txs)
    }

    pub fn request_block_tx_indices(
        &self,
        remote_socket_addr: SocketAddr,
        block_hash: NulsHash,
        transaction_indices: Vec<u32>,
    ) -> Result<BlockTxsMessage> {
        validate_transaction_inventory_hash_count(transaction_indices.len())?;
        if transaction_indices.is_empty() {
            return Err(NetworkError::InvalidCommand(
                "compact block transaction index request must not be empty".to_owned(),
            ));
        }
        let (mut stream, codec, _peer) = self.connect_handshaked_stream(remote_socket_addr)?;
        write_message(
            &mut stream,
            &codec,
            &MessagePayload::GetBlockTxs(GetBlockTxsMessage {
                block_hash,
                tx_hashes: Vec::new(),
                transaction_indices,
            }),
        )?;
        let block_txs = match read_message(&mut stream, &codec)? {
            MessagePayload::BlockTxs(message) => message,
            MessagePayload::Bye(_) => {
                return Err(NetworkError::InvalidCommand(
                    "peer did not provide compact tx data".to_owned(),
                ))
            }
            other => {
                return Err(NetworkError::UnexpectedMessageType {
                    expected: MessageType::BlockTxs,
                    actual: other.message_type(),
                })
            }
        };
        write_message(
            &mut stream,
            &codec,
            &MessagePayload::Bye(ByeMessage { bye_code: 0 }),
        )?;
        Ok(block_txs)
    }

    pub fn send_ai_model_inventory(
        &self,
        remote_socket_addr: SocketAddr,
        model_ids: Vec<AiModelId>,
    ) -> Result<PeerInfo> {
        validate_ai_model_id_count(model_ids.len())?;
        let (mut stream, codec, peer) = self.connect_handshaked_stream(remote_socket_addr)?;
        write_message(
            &mut stream,
            &codec,
            &MessagePayload::AiModelInventory(AiModelInventoryMessage { model_ids }),
        )?;
        match read_message(&mut stream, &codec)? {
            MessagePayload::GetAiModels(request) => {
                let handler = self
                    .ai_model_message_handler
                    .lock()
                    .map_err(|_| {
                        NetworkError::Io("AI model message handler lock poisoned".to_owned())
                    })?
                    .clone()
                    .ok_or_else(|| {
                        NetworkError::InvalidCommand(
                            "AI model message handler is not configured".to_owned(),
                        )
                    })?;
                let models = handler.model_records(&request.model_ids)?;
                write_message(
                    &mut stream,
                    &codec,
                    &MessagePayload::AiModels(AiModelsMessage { models }),
                )?;
                write_message(
                    &mut stream,
                    &codec,
                    &MessagePayload::Bye(ByeMessage { bye_code: 0 }),
                )?;
            }
            MessagePayload::Bye(_) => {}
            other => {
                return Err(NetworkError::UnexpectedMessageType {
                    expected: MessageType::GetAiModels,
                    actual: other.message_type(),
                })
            }
        }
        Ok(peer)
    }

    pub fn request_ai_models(
        &self,
        remote_socket_addr: SocketAddr,
        model_ids: Vec<AiModelId>,
    ) -> Result<AiModelsMessage> {
        validate_ai_model_id_count(model_ids.len())?;
        let (mut stream, codec, _peer) = self.connect_handshaked_stream(remote_socket_addr)?;
        write_message(
            &mut stream,
            &codec,
            &MessagePayload::GetAiModels(GetAiModelsMessage { model_ids }),
        )?;
        let response = match read_message(&mut stream, &codec)? {
            MessagePayload::AiModels(models) => models,
            MessagePayload::Bye(_) => {
                return Err(NetworkError::InvalidCommand(
                    "peer did not provide AI model records".to_owned(),
                ))
            }
            other => {
                return Err(NetworkError::UnexpectedMessageType {
                    expected: MessageType::AiModels,
                    actual: other.message_type(),
                })
            }
        };
        write_message(
            &mut stream,
            &codec,
            &MessagePayload::Bye(ByeMessage { bye_code: 0 }),
        )?;
        Ok(response)
    }

    pub fn send_new_block_hash(
        &self,
        remote_socket_addr: SocketAddr,
        block_hash: NulsHash,
        height: u64,
        block_data: Vec<u8>,
    ) -> Result<PeerInfo> {
        self.send_block_announcement(
            remote_socket_addr,
            MessagePayload::NewBlockHash(NewBlockHashMessage { block_hash, height }),
            block_data,
        )
    }

    fn send_block_announcement(
        &self,
        remote_socket_addr: SocketAddr,
        payload: MessagePayload,
        block_data: Vec<u8>,
    ) -> Result<PeerInfo> {
        let (mut stream, codec, peer) = self.connect_handshaked_stream(remote_socket_addr)?;
        write_message(&mut stream, &codec, &payload)?;
        let requested_hash = match payload {
            MessagePayload::NewBlockHash(message) => Some(message.block_hash),
            MessagePayload::CompactBlock(message) => Some(message.block_hash),
            _ => None,
        };
        if let Some(requested_hash) = requested_hash {
            match read_message(&mut stream, &codec) {
                Ok(MessagePayload::GetBlock(request)) => {
                    if request.block_hash == requested_hash {
                        write_message(
                            &mut stream,
                            &codec,
                            &MessagePayload::Block(BlockMessage {
                                block_data: block_data.clone(),
                            }),
                        )?;
                        expect_block_announcement_ack(read_message(&mut stream, &codec)?)?;
                    } else {
                        return Err(NetworkError::InvalidCommand(
                            "peer requested a different block hash".to_owned(),
                        ));
                    }
                }
                Ok(MessagePayload::Bye(message)) => {
                    return Err(NetworkError::InvalidCommand(format!(
                        "peer rejected block announcement with code {}",
                        message.bye_code
                    )));
                }
                Ok(payload) => expect_block_announcement_ack(payload)?,
                Err(err) => return Err(err),
            }
        }
        write_message(
            &mut stream,
            &codec,
            &MessagePayload::Bye(ByeMessage { bye_code: 0 }),
        )?;
        Ok(peer)
    }

    pub fn send_transaction(
        &self,
        remote_socket_addr: SocketAddr,
        transaction_data: Vec<u8>,
    ) -> Result<PeerInfo> {
        let tx_hash = NulsHash::digest(&transaction_data);
        self.send_transaction_with_hash(remote_socket_addr, tx_hash, transaction_data)
    }

    pub fn send_transaction_with_hash(
        &self,
        remote_socket_addr: SocketAddr,
        tx_hash: NulsHash,
        transaction_data: Vec<u8>,
    ) -> Result<PeerInfo> {
        self.send_transactions_with_hashes(remote_socket_addr, vec![(tx_hash, transaction_data)])
    }

    pub fn send_transactions_with_hashes(
        &self,
        remote_socket_addr: SocketAddr,
        transactions: Vec<(NulsHash, Vec<u8>)>,
    ) -> Result<PeerInfo> {
        validate_transaction_inventory_hash_count(transactions.len())?;
        let mut tx_data_by_hash = HashMap::new();
        let mut tx_hashes = Vec::with_capacity(transactions.len());
        for (tx_hash, transaction_data) in transactions {
            if tx_data_by_hash.insert(tx_hash, transaction_data).is_none() {
                tx_hashes.push(tx_hash);
            }
        }
        validate_transaction_inventory_hash_count(tx_hashes.len())?;

        if let Some(result) = self.send_transactions_with_pooled_connection(
            remote_socket_addr,
            &tx_hashes,
            &tx_data_by_hash,
        )? {
            self.record_peer_event(&result.id, ScoringEvent::ValidTransaction)?;
            return Ok(result);
        }

        let (stream, codec, peer) = self.connect_handshaked_stream(remote_socket_addr)?;
        let mut connection = TransactionRelayPooledConnection::new(stream, codec, peer);
        {
            let mut pool = self.lock_transaction_relay_pool()?;
            pool.record_opened();
        }
        let reusable =
            match send_transactions_on_connection(&mut connection, &tx_hashes, &tx_data_by_hash) {
                Ok(reusable) => reusable,
                Err(err) => {
                    if let Ok(mut pool) = self.transaction_relay_pool.lock() {
                        pool.record_dropped();
                    }
                    return Err(err);
                }
            };
        let peer = connection.peer.clone();
        {
            let mut pool = self.lock_transaction_relay_pool()?;
            if reusable {
                pool.insert(remote_socket_addr, connection);
            } else {
                pool.record_dropped();
            }
        }
        self.record_peer_event(&peer.id, ScoringEvent::ValidTransaction)?;
        Ok(peer)
    }

    pub fn send_evidence_with_hash(
        &self,
        remote_socket_addr: SocketAddr,
        evidence_hash: NulsHash,
        evidence_data: Vec<u8>,
    ) -> Result<PeerInfo> {
        self.send_evidence_with_hashes(remote_socket_addr, vec![(evidence_hash, evidence_data)])
    }

    pub fn send_evidence_with_hashes(
        &self,
        remote_socket_addr: SocketAddr,
        evidence: Vec<(NulsHash, Vec<u8>)>,
    ) -> Result<PeerInfo> {
        validate_evidence_inventory_hash_count(evidence.len())?;
        let mut evidence_data_by_hash = HashMap::new();
        let mut evidence_hashes = Vec::with_capacity(evidence.len());
        for (evidence_hash, evidence_data) in evidence {
            if evidence_data_by_hash
                .insert(evidence_hash, evidence_data)
                .is_none()
            {
                evidence_hashes.push(evidence_hash);
            }
        }
        validate_evidence_inventory_hash_count(evidence_hashes.len())?;

        let (mut stream, codec, peer) = self.connect_handshaked_stream(remote_socket_addr)?;
        send_evidence_on_connection(
            &mut stream,
            &codec,
            &evidence_hashes,
            &evidence_data_by_hash,
        )?;
        write_message(
            &mut stream,
            &codec,
            &MessagePayload::Bye(ByeMessage { bye_code: 0 }),
        )?;
        self.record_peer_event(&peer.id, ScoringEvent::ValidEvidence)?;
        Ok(peer)
    }

    fn send_transactions_with_pooled_connection(
        &self,
        remote_socket_addr: SocketAddr,
        tx_hashes: &[NulsHash],
        tx_data_by_hash: &HashMap<NulsHash, Vec<u8>>,
    ) -> Result<Option<PeerInfo>> {
        let Some(mut connection) = ({
            let mut pool = self.lock_transaction_relay_pool()?;
            pool.take(&remote_socket_addr)
        }) else {
            return Ok(None);
        };

        let now = now_millis();
        if now.saturating_sub(connection.last_used_ms) >= TRANSACTION_RELAY_POOL_KEEPALIVE_AFTER_MS
        {
            {
                let mut pool = self.lock_transaction_relay_pool()?;
                pool.record_keepalive_ping();
            }
            if let Err(err) = send_connection_keepalive(&mut connection) {
                {
                    let mut pool = self.lock_transaction_relay_pool()?;
                    pool.record_keepalive_failure();
                    pool.record_dropped();
                }
                return match err {
                    NetworkError::Io(_) => Ok(None),
                    other => Err(other),
                };
            }
        }

        match send_transactions_on_connection(&mut connection, tx_hashes, tx_data_by_hash) {
            Ok(reusable) => {
                let peer = connection.peer.clone();
                let mut pool = self.lock_transaction_relay_pool()?;
                if reusable {
                    pool.record_reused();
                    pool.insert(remote_socket_addr, connection);
                } else {
                    pool.record_dropped();
                }
                Ok(Some(peer))
            }
            Err(NetworkError::Io(_)) => {
                let mut pool = self.lock_transaction_relay_pool()?;
                pool.record_dropped();
                Ok(None)
            }
            Err(err) => {
                let mut pool = self.lock_transaction_relay_pool()?;
                pool.record_dropped();
                Err(err)
            }
        }
    }

    fn record_peer_event(&self, peer_id: &PeerId, event: ScoringEvent) -> Result<()> {
        let mut book = self
            .peer_book
            .lock()
            .map_err(|_| NetworkError::PeerBookLockPoisoned)?;
        let _ = book.record_event(peer_id, event);
        Ok(())
    }

    pub fn send_raw_transaction(
        &self,
        remote_socket_addr: SocketAddr,
        transaction_data: Vec<u8>,
    ) -> Result<PeerInfo> {
        let (mut stream, codec, peer) = self.connect_handshaked_stream(remote_socket_addr)?;
        write_message(
            &mut stream,
            &codec,
            &MessagePayload::Transaction(TransactionMessage { transaction_data }),
        )?;
        write_message(
            &mut stream,
            &codec,
            &MessagePayload::Bye(ByeMessage { bye_code: 0 }),
        )?;
        Ok(peer)
    }

    pub fn connect_and_ping(
        &self,
        remote_socket_addr: SocketAddr,
        random_code: u32,
    ) -> Result<PeerInfo> {
        let (mut stream, codec, peer) = self.connect_handshaked_stream(remote_socket_addr)?;

        write_message(
            &mut stream,
            &codec,
            &MessagePayload::Ping(PingMessage { random_code }),
        )?;
        let pong = expect_pong(
            read_message(&mut stream, &codec)
                .map_err(|err| NetworkError::Io(format!("read remote pong: {err}")))?,
        )?;
        if pong.random_code != random_code {
            return Err(NetworkError::InvalidCommand(
                "pong random code mismatch".to_owned(),
            ));
        }
        {
            let mut book = self
                .peer_book
                .lock()
                .map_err(|_| NetworkError::PeerBookLockPoisoned)?;
            let _ = book.record_event(&peer.id, ScoringEvent::PingSuccess);
        }

        write_message(
            &mut stream,
            &codec,
            &MessagePayload::Bye(ByeMessage { bye_code: 0 }),
        )?;
        Ok(peer)
    }

    pub fn request_peer_addresses(
        &self,
        remote_socket_addr: SocketAddr,
        chain_id: u16,
    ) -> Result<Vec<PeerAddr>> {
        let (mut stream, codec, _peer) = self.connect_handshaked_stream(remote_socket_addr)?;
        write_message(
            &mut stream,
            &codec,
            &MessagePayload::GetAddr(GetAddrMessage {
                chain_id,
                is_cross: false,
            }),
        )?;
        let addresses = expect_addr(read_message(&mut stream, &codec)?)?;
        if addresses.chain_id != chain_id {
            return Err(NetworkError::WrongChainId {
                expected: chain_id,
                actual: addresses.chain_id,
            });
        }
        write_message(
            &mut stream,
            &codec,
            &MessagePayload::Bye(ByeMessage { bye_code: 0 }),
        )?;
        Ok(addresses.addresses)
    }

    fn connect_handshaked_stream(
        &self,
        remote_socket_addr: SocketAddr,
    ) -> Result<(RuntimePeerStream, MessageCodec, PeerInfo)> {
        let handshake_deadline = deadline_io::operation_deadline(None);
        let tcp_stream = inbound_work::with_callback_io(|| {
            TcpStream::connect_timeout(&remote_socket_addr, DEFAULT_SOCKET_TIMEOUT)
        })
        .map_err(io_error_to_network)?;
        tcp_stream
            .set_read_timeout(Some(DEFAULT_SOCKET_TIMEOUT))
            .map_err(io_error_to_network)?;
        tcp_stream
            .set_write_timeout(Some(DEFAULT_SOCKET_TIMEOUT))
            .map_err(io_error_to_network)?;
        let mut tcp_stream =
            deadline_io::DeadlineTcpStream::new(tcp_stream).map_err(io_error_to_network)?;
        tcp_stream.set_deadline(Some(handshake_deadline));

        let (mut stream, secure_peer_id) = if let Some(identity) = &self.transport_identity {
            let stream = match secure_transport::SecureSocket::connect_with_deadline(
                tcp_stream,
                self.config.transport_context(),
                identity,
            ) {
                Ok(stream) => {
                    self.transport_metrics
                        .authenticated_handshake_success_count
                        .fetch_add(1, Ordering::Relaxed);
                    stream
                }
                Err(err) => {
                    self.transport_metrics
                        .handshake_rejection_count
                        .fetch_add(1, Ordering::Relaxed);
                    log::warn!(
                        target: "nuls-network",
                        "outbound secure handshake rejected remote_addr={} error={}",
                        remote_socket_addr,
                        err
                    );
                    return Err(NetworkError::Io(format!(
                        "secure outbound handshake: {err}"
                    )));
                }
            };
            let peer_id = stream.authenticated_peer_id();
            (Box::new(stream) as Box<dyn RuntimePeerIo>, Some(peer_id))
        } else {
            (Box::new(tcp_stream) as Box<dyn RuntimePeerIo>, None)
        };

        let codec = MessageCodec::new(self.config.magic_number);
        let validator = self.config.handshake_validator();

        write_message(
            &mut stream,
            &codec,
            &MessagePayload::Version(self.version_message()?),
        )?;

        let remote_version = expect_version(
            read_message(&mut stream, &codec)
                .map_err(|err| NetworkError::Io(format!("read remote version: {err}")))?,
        )?;
        let mut peer = match secure_peer_id {
            Some(peer_id) => validator.validate_version_with_peer_id(&remote_version, &peer_id)?,
            None => validator.validate_version(&remote_version)?,
        };
        peer.reachable_addr = Some(remote_socket_addr);
        {
            let mut book = self
                .peer_book
                .lock()
                .map_err(|_| NetworkError::PeerBookLockPoisoned)?;
            let _ = book.add_peer(None, peer.clone())?;
        }
        let mut stream = RuntimePeerStream::outbound(
            stream,
            Arc::clone(&self.transport_metrics.outbound_active_connections),
        );

        write_message(
            &mut stream,
            &codec,
            &MessagePayload::Verack(VerackMessage { ack_code: 1 }),
        )?;
        let _ = expect_verack(
            read_message(&mut stream, &codec)
                .map_err(|err| NetworkError::Io(format!("read remote verack: {err}")))?,
        )?;
        stream.check_deadline().map_err(io_error_to_network)?;
        stream.set_deadline(None);
        log::debug!(
            target: "nuls-network",
            "outbound peer handshake completed remote_addr={} peer_id={} chain_id={}",
            remote_socket_addr,
            peer.id,
            self.config.chain_id
        );
        Ok((stream, codec, peer))
    }
}

fn send_connection_keepalive(connection: &mut TransactionRelayPooledConnection) -> Result<()> {
    let random_code = (now_millis() as u32) ^ 0xa5a5_5a5a;
    write_message(
        &mut connection.stream,
        &connection.codec,
        &MessagePayload::Ping(PingMessage { random_code }),
    )?;
    let pong = expect_pong(read_message(&mut connection.stream, &connection.codec)?)?;
    if pong.random_code != random_code {
        return Err(NetworkError::InvalidCommand(
            "pooled transaction relay pong random code mismatch".to_owned(),
        ));
    }
    connection.last_used_ms = now_millis();
    Ok(())
}

fn send_transactions_on_connection(
    connection: &mut TransactionRelayPooledConnection,
    tx_hashes: &[NulsHash],
    tx_data_by_hash: &HashMap<NulsHash, Vec<u8>>,
) -> Result<bool> {
    write_message(
        &mut connection.stream,
        &connection.codec,
        &MessagePayload::TransactionInventory(TransactionInventoryMessage {
            tx_hashes: tx_hashes.to_vec(),
        }),
    )?;
    let reusable = match read_message(&mut connection.stream, &connection.codec)? {
        MessagePayload::GetTransaction(request) => {
            let mut requested = HashSet::new();
            for tx_hash in request.tx_hashes {
                if !requested.insert(tx_hash) {
                    continue;
                }
                let transaction_data = tx_data_by_hash.get(&tx_hash).ok_or_else(|| {
                    NetworkError::InvalidCommand(
                        "gettx requested hash outside transaction inventory".to_owned(),
                    )
                })?;
                write_message(
                    &mut connection.stream,
                    &connection.codec,
                    &MessagePayload::Transaction(TransactionMessage {
                        transaction_data: transaction_data.clone(),
                    }),
                )?;
            }
            true
        }
        MessagePayload::Bye(_) => false,
        other => {
            return Err(NetworkError::UnexpectedMessageType {
                expected: MessageType::GetTransaction,
                actual: other.message_type(),
            });
        }
    };
    connection.last_used_ms = now_millis();
    Ok(reusable)
}

fn send_evidence_on_connection<S: RuntimePeerIo>(
    stream: &mut S,
    codec: &MessageCodec,
    evidence_hashes: &[NulsHash],
    evidence_data_by_hash: &HashMap<NulsHash, Vec<u8>>,
) -> Result<()> {
    write_message(
        stream,
        codec,
        &MessagePayload::EvidenceInventory(EvidenceInventoryMessage {
            evidence_hashes: evidence_hashes.to_vec(),
        }),
    )?;
    match read_message(stream, codec)? {
        MessagePayload::GetEvidence(request) => {
            let mut requested = HashSet::new();
            for evidence_hash in request.evidence_hashes {
                if !requested.insert(evidence_hash) {
                    continue;
                }
                let evidence_data = evidence_data_by_hash.get(&evidence_hash).ok_or_else(|| {
                    NetworkError::InvalidCommand(
                        "getevid requested hash outside evidence inventory".to_owned(),
                    )
                })?;
                write_message(
                    stream,
                    codec,
                    &MessagePayload::Evidence(EvidenceMessage {
                        evidence_data: evidence_data.clone(),
                    }),
                )?;
            }
            Ok(())
        }
        MessagePayload::Bye(_) => Ok(()),
        other => Err(NetworkError::UnexpectedMessageType {
            expected: MessageType::GetEvidence,
            actual: other.message_type(),
        }),
    }
}

impl Drop for NodeRuntime {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct InboundBlockServiceBudget {
    read_requests: usize,
    response_bytes: usize,
    max_read_requests: usize,
    max_response_bytes: usize,
}

impl InboundBlockServiceBudget {
    const fn new(max_read_requests: usize, max_response_bytes: usize) -> Self {
        Self {
            read_requests: 0,
            response_bytes: 0,
            max_read_requests,
            max_response_bytes,
        }
    }

    fn charge_read_request(&mut self) -> Result<()> {
        if self.read_requests >= self.max_read_requests {
            return Err(NetworkError::BlockReadRequestBudgetExceeded {
                max: self.max_read_requests,
            });
        }
        self.read_requests += 1;
        Ok(())
    }

    fn charge_response_bytes(&mut self, additional_bytes: usize) -> Result<()> {
        let attempted = self.response_bytes.saturating_add(additional_bytes);
        if attempted > self.max_response_bytes {
            return Err(NetworkError::BlockResponseByteBudgetExceeded {
                attempted,
                max: self.max_response_bytes,
            });
        }
        self.response_bytes = attempted;
        Ok(())
    }

    fn check_response_payload_len(&self, codec: &MessageCodec, payload_len: usize) -> Result<()> {
        codec.checked_payload_len(payload_len)?;
        let attempted = self
            .response_bytes
            .saturating_add(MESSAGE_HEADER_SIZE)
            .saturating_add(payload_len);
        if attempted > self.max_response_bytes {
            return Err(NetworkError::BlockResponseByteBudgetExceeded {
                attempted,
                max: self.max_response_bytes,
            });
        }
        Ok(())
    }
}

impl Default for InboundBlockServiceBudget {
    fn default() -> Self {
        Self::new(
            MAX_BLOCK_READ_REQUESTS_PER_CONNECTION,
            MAX_BLOCK_RESPONSE_BYTES_PER_CONNECTION,
        )
    }
}

fn handle_inbound_connection(
    tcp_stream: TcpStream,
    config: &NodeRuntimeConfig,
    peer_book: &Arc<Mutex<PeerBook>>,
    chain_tip: &Arc<Mutex<RuntimeChainTip>>,
    transport_identity: Option<&secure_transport::TransportIdentity>,
    transport_metrics: &RuntimeTransportMetrics,
    ai_model_message_handler: &Arc<Mutex<Option<Arc<dyn AiModelMessageHandler>>>>,
    work_limiter: &inbound_work::InboundWorkLimiter,
) -> Result<()> {
    let remote_addr = Some(tcp_stream.peer_addr().map_err(io_error_to_network)?);
    let handshake_deadline = deadline_io::operation_deadline(None);
    tcp_stream
        .set_nonblocking(false)
        .map_err(io_error_to_network)?;
    tcp_stream
        .set_read_timeout(Some(DEFAULT_SOCKET_TIMEOUT))
        .map_err(io_error_to_network)?;
    tcp_stream
        .set_write_timeout(Some(DEFAULT_SOCKET_TIMEOUT))
        .map_err(io_error_to_network)?;
    let mut tcp_stream =
        deadline_io::DeadlineTcpStream::new(tcp_stream).map_err(io_error_to_network)?;
    tcp_stream.set_deadline(Some(handshake_deadline));
    let (mut stream, secure_peer_id) = if let Some(identity) = transport_identity {
        let stream = match secure_transport::SecureSocket::accept_with_deadline(
            tcp_stream,
            config.transport_context(),
            identity,
        ) {
            Ok(stream) => {
                transport_metrics
                    .authenticated_handshake_success_count
                    .fetch_add(1, Ordering::Relaxed);
                stream
            }
            Err(err) => {
                transport_metrics
                    .handshake_rejection_count
                    .fetch_add(1, Ordering::Relaxed);
                log::warn!(
                    target: "nuls-network",
                    "inbound secure handshake rejected remote_addr={} error={}",
                    remote_addr
                        .map(|addr| addr.to_string())
                        .unwrap_or_else(|| "unknown".to_owned()),
                    err
                );
                return Err(NetworkError::Io(format!("secure inbound handshake: {err}")));
            }
        };
        let peer_id = stream.authenticated_peer_id();
        (Box::new(stream) as Box<dyn RuntimePeerIo>, Some(peer_id))
    } else {
        (Box::new(tcp_stream) as Box<dyn RuntimePeerIo>, None)
    };
    let codec = MessageCodec::new(config.magic_number);
    let validator = config.handshake_validator();
    let snap_sync_provider = config.snap_sync_provider.clone();
    let block_message_handler = config.block_message_handler.clone();
    let transaction_message_handler = config.transaction_message_handler.clone();
    let evidence_message_handler = config.evidence_message_handler.clone();
    let ai_model_message_handler = ai_model_message_handler
        .lock()
        .map_err(|_| NetworkError::Io("AI model message handler lock poisoned".to_owned()))?
        .clone();
    let mut block_service_budget = InboundBlockServiceBudget::default();

    let remote_version = expect_version(read_message(&mut stream, &codec)?)?;
    let peer = match secure_peer_id {
        Some(peer_id) => validator.validate_version_with_peer_id(&remote_version, &peer_id)?,
        None => validator.validate_version(&remote_version)?,
    };
    let source_peer = peer.id;
    {
        let mut book = peer_book
            .lock()
            .map_err(|_| NetworkError::PeerBookLockPoisoned)?;
        let _ = book.add_peer(None, peer)?;
    }
    let mut stream = RuntimePeerStream::inbound(stream);

    write_message(
        &mut stream,
        &codec,
        &MessagePayload::Version(runtime_version_message(config, chain_tip)?),
    )?;
    let _ = expect_verack(read_message(&mut stream, &codec)?)?;
    write_message(
        &mut stream,
        &codec,
        &MessagePayload::Verack(VerackMessage { ack_code: 1 }),
    )?;
    stream.check_deadline().map_err(io_error_to_network)?;
    stream.set_deadline(None);
    log::info!(
        target: "nuls-network",
        "inbound peer handshake completed remote_addr={} peer_id={} chain_id={}",
        remote_addr
            .map(|addr| addr.to_string())
            .unwrap_or_else(|| "unknown".to_owned()),
        source_peer,
        config.chain_id
    );

    loop {
        let payload = match read_message_from_peer(
            &mut stream,
            &codec,
            work_limiter,
            remote_addr.expect("connected TCP peer address").ip(),
            source_peer,
        ) {
            Ok(payload) => payload,
            Err(NetworkError::Io(_)) => break,
            Err(err) => return Err(err),
        };
        let _work_budget = work_limiter.acquire(
            remote_addr.expect("connected TCP peer address").ip(),
            source_peer,
            &payload,
        )?;
        match payload {
            MessagePayload::Ping(ping) => {
                write_message(
                    &mut stream,
                    &codec,
                    &MessagePayload::Pong(PongMessage {
                        random_code: ping.random_code,
                    }),
                )?;
            }
            MessagePayload::GetTime(get_time) => {
                write_message(
                    &mut stream,
                    &codec,
                    &MessagePayload::RespTime(RespTimeMessage {
                        message_id: get_time.message_id,
                        time_ms: now_millis(),
                    }),
                )?;
            }
            MessagePayload::GetAddr(get_addr) => {
                let addresses = {
                    let book = peer_book
                        .lock()
                        .map_err(|_| NetworkError::PeerBookLockPoisoned)?;
                    book.all()
                        .into_iter()
                        .filter(|peer| peer.chain_id == get_addr.chain_id)
                        .map(|peer| peer.addr)
                        .take(MAX_ADDR_RESPONSE)
                        .collect::<Vec<_>>()
                };
                write_message(
                    &mut stream,
                    &codec,
                    &MessagePayload::Addr(AddrMessage {
                        chain_id: get_addr.chain_id,
                        addresses,
                    }),
                )?;
            }
            MessagePayload::GetStateMetadata(_) => {
                let metadata = if let Some(provider) = &snap_sync_provider {
                    run_work_callback(work_limiter, _work_budget.as_ref(), || {
                        provider.state_metadata()
                    })?
                } else {
                    StateMetadataMessage {
                        latest_height: 0,
                        state_size: 0,
                        chunk_count: 0,
                    }
                };
                write_message(
                    &mut stream,
                    &codec,
                    &MessagePayload::StateMetadata(metadata),
                )?;
            }
            MessagePayload::GetStateRoot(request) => {
                let root = if let Some(provider) = &snap_sync_provider {
                    run_work_callback(work_limiter, _work_budget.as_ref(), || {
                        provider.state_root(request.block_height)
                    })?
                } else {
                    NulsHash::default()
                };
                write_message(
                    &mut stream,
                    &codec,
                    &MessagePayload::StateRoot(StateRootMessage {
                        block_height: request.block_height,
                        root,
                    }),
                )?;
            }
            MessagePayload::GetStateChunk(request) => {
                let chunk = if let Some(provider) = &snap_sync_provider {
                    run_work_callback(work_limiter, _work_budget.as_ref(), || {
                        provider.state_chunk(&request)
                    })?
                } else {
                    StateChunkMessage {
                        manifest_version: request.manifest_version,
                        snapshot_height: request.snapshot_height,
                        snapshot_block_hash: request.snapshot_block_hash,
                        snapshot_state_root: request.snapshot_state_root,
                        manifest_chunk_count: request.manifest_chunk_count,
                        manifest_max_chunk_bytes: request.manifest_max_chunk_bytes,
                        keys: Vec::new(),
                        values: Vec::new(),
                        proof_entries: Vec::new(),
                        next_key: None,
                    }
                };
                write_message(&mut stream, &codec, &MessagePayload::StateChunk(chunk))?;
            }
            MessagePayload::GetBlock(request) => {
                block_service_budget.charge_read_request()?;
                let block_data = if let Some(handler) = &block_message_handler {
                    run_work_callback(work_limiter, _work_budget.as_ref(), || {
                        handler.block_by_hash(&request.block_hash)
                    })?
                } else {
                    None
                };
                if let Some(block_data) = block_data {
                    write_budgeted_block_response(
                        &mut stream,
                        &codec,
                        &mut block_service_budget,
                        &MessagePayload::Block(BlockMessage { block_data }),
                    )?;
                } else {
                    write_message(
                        &mut stream,
                        &codec,
                        &MessagePayload::Bye(ByeMessage { bye_code: 4 }),
                    )?;
                }
            }
            MessagePayload::NewBlockHash(request) => {
                if let Some(handler) = &block_message_handler {
                    block_service_budget.charge_read_request()?;
                    if work_limiter
                        .run(|| handler.block_by_hash(&request.block_hash))?
                        .is_some()
                    {
                        write_block_announcement_ack(&mut stream, &codec)?;
                    } else {
                        match request_block_from_connection(&mut stream, &codec, request.block_hash)
                        {
                            Ok(block_data) => {
                                run_work_callback(work_limiter, _work_budget.as_ref(), || {
                                    handler.receive_block_from(Some(source_peer), &block_data)
                                })?;
                                write_block_announcement_ack(&mut stream, &codec)?;
                            }
                            Err(_) => {
                                write_message(
                                    &mut stream,
                                    &codec,
                                    &MessagePayload::Bye(ByeMessage { bye_code: 4 }),
                                )?;
                            }
                        }
                    }
                } else {
                    return Err(NetworkError::InvalidCommand(
                        "block message handler is not configured".to_owned(),
                    ));
                }
            }
            MessagePayload::CompactBlock(request) => {
                if let Some(handler) = &block_message_handler {
                    block_service_budget.charge_read_request()?;
                    if work_limiter
                        .run(|| handler.block_by_hash(&request.block_hash))?
                        .is_some()
                    {
                        write_block_announcement_ack(&mut stream, &codec)?;
                    } else {
                        match work_limiter
                            .run(|| handler.receive_compact_block(Some(source_peer), &request))
                        {
                            Ok(true) => write_block_announcement_ack(&mut stream, &codec)?,
                            Ok(false) => match request_block_from_connection(
                                &mut stream,
                                &codec,
                                request.block_hash,
                            ) {
                                Ok(block_data) => {
                                    run_work_callback(work_limiter, _work_budget.as_ref(), || {
                                        handler.receive_block_from(Some(source_peer), &block_data)
                                    })?;
                                    write_block_announcement_ack(&mut stream, &codec)?;
                                }
                                Err(_) => {
                                    write_message(
                                        &mut stream,
                                        &codec,
                                        &MessagePayload::Bye(ByeMessage { bye_code: 4 }),
                                    )?;
                                }
                            },
                            Err(_) => {
                                write_message(
                                    &mut stream,
                                    &codec,
                                    &MessagePayload::Bye(ByeMessage { bye_code: 4 }),
                                )?;
                            }
                        }
                    }
                } else {
                    return Err(NetworkError::InvalidCommand(
                        "block message handler is not configured".to_owned(),
                    ));
                }
            }
            MessagePayload::GetBlockTxs(request) => {
                if !request.transaction_indices.is_empty() && !request.tx_hashes.is_empty() {
                    return Err(NetworkError::InvalidCommand(
                        "compact block tx request cannot mix hashes and indices".to_owned(),
                    ));
                }
                block_service_budget.charge_read_request()?;
                if !request.transaction_indices.is_empty() {
                    let Some(handler) = &block_message_handler else {
                        return Err(NetworkError::InvalidCommand(
                            "block message handler is not configured".to_owned(),
                        ));
                    };
                    let mut seen_indices = HashSet::new();
                    if request
                        .transaction_indices
                        .iter()
                        .any(|index| !seen_indices.insert(*index))
                    {
                        return Err(NetworkError::InvalidCommand(
                            "compact block transaction index request contains a duplicate"
                                .to_owned(),
                        ));
                    }
                    let Some(transactions) =
                        run_work_callback(work_limiter, _work_budget.as_ref(), || {
                            handler.block_transactions_by_indices(
                                &request.block_hash,
                                &request.transaction_indices,
                            )
                        })?
                    else {
                        write_message(
                            &mut stream,
                            &codec,
                            &MessagePayload::Bye(ByeMessage { bye_code: 4 }),
                        )?;
                        continue;
                    };
                    if transactions.len() != request.transaction_indices.len() {
                        return Err(NetworkError::InvalidCommand(
                            "compact block transaction index response length mismatch".to_owned(),
                        ));
                    }
                    write_budgeted_block_response(
                        &mut stream,
                        &codec,
                        &mut block_service_budget,
                        &MessagePayload::BlockTxs(BlockTxsMessage {
                            block_hash: request.block_hash,
                            tx_hashes: Vec::new(),
                            transaction_indices: request.transaction_indices,
                            transactions,
                        }),
                    )?;
                } else if let Some(handler) = &transaction_message_handler {
                    let (tx_hashes, transactions) =
                        run_work_callback(work_limiter, _work_budget.as_ref(), || {
                            collect_legacy_block_transactions(
                                &request.tx_hashes,
                                handler.as_ref(),
                                &codec,
                                &block_service_budget,
                            )
                        })?;
                    if tx_hashes.is_empty() {
                        write_message(
                            &mut stream,
                            &codec,
                            &MessagePayload::Bye(ByeMessage { bye_code: 4 }),
                        )?;
                    } else {
                        write_budgeted_block_response(
                            &mut stream,
                            &codec,
                            &mut block_service_budget,
                            &MessagePayload::BlockTxs(BlockTxsMessage {
                                block_hash: request.block_hash,
                                tx_hashes,
                                transaction_indices: Vec::new(),
                                transactions,
                            }),
                        )?;
                    }
                } else {
                    return Err(NetworkError::InvalidCommand(
                        "transaction message handler is not configured".to_owned(),
                    ));
                }
            }
            MessagePayload::BlockTxs(_message) => {}
            MessagePayload::Block(block) => {
                if let Some(handler) = &block_message_handler {
                    work_limiter
                        .run(|| handler.receive_block_from(Some(source_peer), &block.block_data))?;
                }
            }
            MessagePayload::TransactionInventory(inventory) => {
                if let Some(handler) = &transaction_message_handler {
                    let missing = run_work_callback(work_limiter, _work_budget.as_ref(), || {
                        handler.missing_transactions_from(Some(source_peer), &inventory.tx_hashes)
                    })?;
                    if missing.is_empty() {
                        write_message(
                            &mut stream,
                            &codec,
                            &MessagePayload::GetTransaction(GetTransactionMessage {
                                tx_hashes: Vec::new(),
                            }),
                        )?;
                    } else {
                        write_message(
                            &mut stream,
                            &codec,
                            &MessagePayload::GetTransaction(GetTransactionMessage {
                                tx_hashes: missing,
                            }),
                        )?;
                    }
                } else {
                    return Err(NetworkError::InvalidCommand(
                        "transaction message handler is not configured".to_owned(),
                    ));
                }
            }
            MessagePayload::Transaction(transaction) => {
                if let Some(handler) = &transaction_message_handler {
                    run_work_callback(work_limiter, _work_budget.as_ref(), || {
                        handler.receive_transaction_from(
                            Some(source_peer),
                            &transaction.transaction_data,
                        )
                    })?;
                } else {
                    return Err(NetworkError::InvalidCommand(
                        "transaction message handler is not configured".to_owned(),
                    ));
                }
            }
            MessagePayload::EvidenceInventory(inventory) => {
                if let Some(handler) = &evidence_message_handler {
                    let missing = run_work_callback(work_limiter, _work_budget.as_ref(), || {
                        handler.missing_evidence_from(Some(source_peer), &inventory.evidence_hashes)
                    })?;
                    write_message(
                        &mut stream,
                        &codec,
                        &MessagePayload::GetEvidence(GetEvidenceMessage {
                            evidence_hashes: missing,
                        }),
                    )?;
                } else {
                    return Err(NetworkError::InvalidCommand(
                        "evidence message handler is not configured".to_owned(),
                    ));
                }
            }
            MessagePayload::GetEvidence(request) => {
                if let Some(handler) = &evidence_message_handler {
                    let mut sent_any = false;
                    let mut requested = HashSet::new();
                    for evidence_hash in request.evidence_hashes {
                        if !requested.insert(evidence_hash) {
                            continue;
                        }
                        if let Some(evidence_data) =
                            run_work_callback(work_limiter, _work_budget.as_ref(), || {
                                handler.evidence_by_hash(&evidence_hash)
                            })?
                        {
                            sent_any = true;
                            write_message(
                                &mut stream,
                                &codec,
                                &MessagePayload::Evidence(EvidenceMessage { evidence_data }),
                            )?;
                        }
                    }
                    if !sent_any {
                        write_message(
                            &mut stream,
                            &codec,
                            &MessagePayload::Bye(ByeMessage { bye_code: 4 }),
                        )?;
                    }
                } else {
                    return Err(NetworkError::InvalidCommand(
                        "evidence message handler is not configured".to_owned(),
                    ));
                }
            }
            MessagePayload::Evidence(evidence) => {
                if let Some(handler) = &evidence_message_handler {
                    run_work_callback(work_limiter, _work_budget.as_ref(), || {
                        handler.receive_evidence_from(Some(source_peer), &evidence.evidence_data)
                    })?;
                } else {
                    return Err(NetworkError::InvalidCommand(
                        "evidence message handler is not configured".to_owned(),
                    ));
                }
            }
            MessagePayload::Pbft(message) => {
                if let Some(handler) = &block_message_handler {
                    run_work_callback(work_limiter, _work_budget.as_ref(), || {
                        handler.receive_pbft_message(Some(source_peer), &message.message_data)
                    })?;
                } else {
                    return Err(NetworkError::InvalidCommand(
                        "block message handler is not configured".to_owned(),
                    ));
                }
            }
            MessagePayload::AiModelInventory(inventory) => {
                let handler = ai_model_message_handler.as_ref().ok_or_else(|| {
                    NetworkError::InvalidCommand(
                        "AI model message handler is not configured".to_owned(),
                    )
                })?;
                let missing = run_work_callback(work_limiter, _work_budget.as_ref(), || {
                    handler.missing_model_ids(&inventory.model_ids)
                })?;
                write_message(
                    &mut stream,
                    &codec,
                    &MessagePayload::GetAiModels(GetAiModelsMessage { model_ids: missing }),
                )?;
            }
            MessagePayload::GetAiModels(request) => {
                let handler = ai_model_message_handler.as_ref().ok_or_else(|| {
                    NetworkError::InvalidCommand(
                        "AI model message handler is not configured".to_owned(),
                    )
                })?;
                let models = run_work_callback(work_limiter, _work_budget.as_ref(), || {
                    handler.model_records(&request.model_ids)
                })?;
                write_message(
                    &mut stream,
                    &codec,
                    &MessagePayload::AiModels(AiModelsMessage { models }),
                )?;
            }
            MessagePayload::AiModels(models) => {
                let handler = ai_model_message_handler.as_ref().ok_or_else(|| {
                    NetworkError::InvalidCommand(
                        "AI model message handler is not configured".to_owned(),
                    )
                })?;
                run_work_callback(work_limiter, _work_budget.as_ref(), || {
                    handler.receive_model_records(&models.models)
                })?;
            }
            MessagePayload::Bye(_) => break,
            _ => {}
        }
    }

    log::debug!(
        target: "nuls-network",
        "inbound peer connection ended remote_addr={} peer_id={} chain_id={}",
        remote_addr
            .map(|addr| addr.to_string())
            .unwrap_or_else(|| "unknown".to_owned()),
        source_peer,
        config.chain_id
    );
    Ok(())
}

fn request_block_from_connection<S: RuntimePeerIo>(
    stream: &mut S,
    codec: &MessageCodec,
    block_hash: NulsHash,
) -> Result<Vec<u8>> {
    write_message(
        stream,
        codec,
        &MessagePayload::GetBlock(GetBlockMessage { block_hash }),
    )?;
    match read_message(stream, codec)? {
        MessagePayload::Block(message) => Ok(message.block_data),
        MessagePayload::Bye(_) => Err(NetworkError::InvalidCommand(
            "block peer responded with no block for hash announcement".to_owned(),
        )),
        other => Err(NetworkError::UnexpectedMessageType {
            expected: MessageType::Block,
            actual: other.message_type(),
        }),
    }
}

fn runtime_version_message(
    config: &NodeRuntimeConfig,
    chain_tip: &Arc<Mutex<RuntimeChainTip>>,
) -> Result<VersionMessage> {
    let tip = chain_tip
        .lock()
        .map_err(|_| NetworkError::Io("runtime chain tip lock poisoned".to_owned()))?;
    Ok(config.version_message_with_tip(tip.best_height, tip.best_hash))
}

fn write_message<W: Write>(
    stream: &mut W,
    codec: &MessageCodec,
    payload: &MessagePayload,
) -> Result<()> {
    let bytes = codec.encode(payload)?;
    stream.write_all(&bytes).map_err(io_error_to_network)
}

fn write_budgeted_block_response<W: Write>(
    stream: &mut W,
    codec: &MessageCodec,
    budget: &mut InboundBlockServiceBudget,
    payload: &MessagePayload,
) -> Result<()> {
    let payload_len = encoded_payload_len(payload)?;
    budget.check_response_payload_len(codec, payload_len)?;
    budget.charge_response_bytes(MESSAGE_HEADER_SIZE.saturating_add(payload_len))?;
    let bytes = codec.encode(payload)?;
    stream.write_all(&bytes).map_err(io_error_to_network)
}

fn collect_legacy_block_transactions(
    requested_hashes: &[NulsHash],
    handler: &dyn TransactionMessageHandler,
    codec: &MessageCodec,
    budget: &InboundBlockServiceBudget,
) -> Result<(Vec<NulsHash>, Vec<Vec<u8>>)> {
    validate_transaction_request_hash_count(requested_hashes.len())?;
    let mut seen = HashSet::with_capacity(requested_hashes.len());
    if requested_hashes.iter().any(|hash| !seen.insert(*hash)) {
        return Err(NetworkError::InvalidCommand(
            "block transaction hash request contains a duplicate".to_owned(),
        ));
    }
    // The block hash and both count fields are present even in an empty reply.
    let mut payload_len = NulsHash::LENGTH + 4 + 4;
    let mut hashes = Vec::new();
    let mut transactions = Vec::new();
    for hash in requested_hashes {
        if let Some(transaction) = handler.transaction_data(hash)? {
            let next_len = payload_len
                .saturating_add(NulsHash::LENGTH)
                .saturating_add(encoded_var_bytes_len(&transaction));
            // Reject before retaining another transaction or building an encoded copy.
            budget.check_response_payload_len(codec, next_len)?;
            payload_len = next_len;
            hashes.push(*hash);
            transactions.push(transaction);
        }
    }
    Ok((hashes, transactions))
}

fn read_message<R: RuntimePeerIo>(stream: &mut R, codec: &MessageCodec) -> Result<MessagePayload> {
    read_message_with_source(stream, codec, |len| {
        inbound_work::charge_callback_frame(len).map_err(io_error_to_network)
    })
}

fn read_message_with_source<R: RuntimePeerIo>(
    stream: &mut R,
    codec: &MessageCodec,
    charge_frame: impl FnOnce(usize) -> Result<()>,
) -> Result<MessagePayload> {
    let outer = stream.deadline();
    stream.set_deadline(Some(deadline_io::operation_deadline(outer)));
    let result = read_message_inner(stream, codec, charge_frame).and_then(|payload| {
        stream.check_deadline().map_err(io_error_to_network)?;
        Ok(payload)
    });
    stream.set_deadline(outer);
    result
}

fn read_message_inner<R: Read>(
    stream: &mut R,
    codec: &MessageCodec,
    charge_frame: impl FnOnce(usize) -> Result<()>,
) -> Result<MessagePayload> {
    let mut header_bytes = [0u8; MESSAGE_HEADER_SIZE];
    stream
        .read_exact(&mut header_bytes)
        .map_err(io_error_to_network)?;
    let header = MessageHeader::decode(&header_bytes)?;
    if header.payload_length as usize > MAX_PAYLOAD_SIZE {
        return Err(NetworkError::PayloadTooLarge {
            actual: header.payload_length as usize,
            max: MAX_PAYLOAD_SIZE,
        });
    }
    charge_frame(header.payload_length as usize)?;
    let mut payload_bytes = vec![0u8; header.payload_length as usize];
    stream
        .read_exact(&mut payload_bytes)
        .map_err(io_error_to_network)?;

    let mut frame = Vec::with_capacity(MESSAGE_HEADER_SIZE + payload_bytes.len());
    frame.extend_from_slice(&header_bytes);
    frame.extend_from_slice(&payload_bytes);
    Ok(codec.decode(&frame)?.payload)
}

fn expect_version(payload: MessagePayload) -> Result<VersionMessage> {
    match payload {
        MessagePayload::Version(message) => Ok(message),
        other => Err(NetworkError::UnexpectedMessageType {
            expected: MessageType::Version,
            actual: other.message_type(),
        }),
    }
}

fn expect_verack(payload: MessagePayload) -> Result<VerackMessage> {
    match payload {
        MessagePayload::Verack(message) if message.ack_code == 1 => Ok(message),
        MessagePayload::Verack(message) => Err(NetworkError::InvalidCommand(format!(
            "handshake rejected by peer with verack code {}",
            message.ack_code
        ))),
        other => Err(NetworkError::UnexpectedMessageType {
            expected: MessageType::Verack,
            actual: other.message_type(),
        }),
    }
}

fn expect_pong(payload: MessagePayload) -> Result<PongMessage> {
    match payload {
        MessagePayload::Pong(message) => Ok(message),
        other => Err(NetworkError::UnexpectedMessageType {
            expected: MessageType::Pong,
            actual: other.message_type(),
        }),
    }
}

fn expect_block_announcement_ack(payload: MessagePayload) -> Result<()> {
    match payload {
        MessagePayload::Pong(message) if message.random_code == BLOCK_ANNOUNCEMENT_ACK_CODE => {
            Ok(())
        }
        MessagePayload::Pong(_) => Err(NetworkError::InvalidCommand(
            "block announcement acknowledgement code mismatch".to_owned(),
        )),
        MessagePayload::Bye(message) => Err(NetworkError::InvalidCommand(format!(
            "peer rejected block announcement with code {}",
            message.bye_code
        ))),
        other => Err(NetworkError::UnexpectedMessageType {
            expected: MessageType::Pong,
            actual: other.message_type(),
        }),
    }
}

fn write_block_announcement_ack<W: Write>(stream: &mut W, codec: &MessageCodec) -> Result<()> {
    write_message(
        stream,
        codec,
        &MessagePayload::Pong(PongMessage {
            random_code: BLOCK_ANNOUNCEMENT_ACK_CODE,
        }),
    )
}

fn expect_addr(payload: MessagePayload) -> Result<AddrMessage> {
    match payload {
        MessagePayload::Addr(message) => Ok(message),
        other => Err(NetworkError::UnexpectedMessageType {
            expected: MessageType::Addr,
            actual: other.message_type(),
        }),
    }
}

fn expect_block(payload: MessagePayload) -> Result<BlockMessage> {
    match payload {
        MessagePayload::Block(message) => Ok(message),
        other => Err(NetworkError::UnexpectedMessageType {
            expected: MessageType::Block,
            actual: other.message_type(),
        }),
    }
}

fn expect_state_metadata(payload: MessagePayload) -> Result<StateMetadataMessage> {
    match payload {
        MessagePayload::StateMetadata(message) => Ok(message),
        other => Err(NetworkError::UnexpectedMessageType {
            expected: MessageType::StateMetadata,
            actual: other.message_type(),
        }),
    }
}

fn expect_state_root(payload: MessagePayload) -> Result<StateRootMessage> {
    match payload {
        MessagePayload::StateRoot(message) => Ok(message),
        other => Err(NetworkError::UnexpectedMessageType {
            expected: MessageType::StateRoot,
            actual: other.message_type(),
        }),
    }
}

fn expect_state_chunk(payload: MessagePayload) -> Result<StateChunkMessage> {
    match payload {
        MessagePayload::StateChunk(message) => Ok(message),
        other => Err(NetworkError::UnexpectedMessageType {
            expected: MessageType::StateChunk,
            actual: other.message_type(),
        }),
    }
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn io_error_to_network(error: std::io::Error) -> NetworkError {
    NetworkError::Io(error.to_string())
}

fn run_work_callback<T>(
    limiter: &inbound_work::InboundWorkLimiter,
    budget: Option<&inbound_work::WorkBudget<'_>>,
    callback: impl FnOnce() -> Result<T>,
) -> Result<T> {
    match budget {
        Some(budget) => budget.run(callback),
        None => limiter.run(callback),
    }
}

fn encoded_var_bytes_len(bytes: &[u8]) -> usize {
    let prefix_len = match bytes.len() {
        0..=0xfc => 1,
        0xfd..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    };
    bytes.len().saturating_add(prefix_len)
}

fn encoded_peer_addr_len(addr: &PeerAddr) -> usize {
    1usize
        .saturating_add(encoded_var_bytes_len(addr.host.as_bytes()))
        .saturating_add(2)
}

fn encoded_byte_vectors_len(vectors: &[Vec<u8>]) -> usize {
    vectors.iter().fold(0usize, |total, bytes| {
        total.saturating_add(encoded_var_bytes_len(bytes))
    })
}

/// Check the complete wire size without copying variable payload data. Keep
/// structural errors aligned with encode_payload, including legacy encodings.
fn encoded_payload_len(payload: &MessagePayload) -> Result<usize> {
    let hash_len = NulsHash::LENGTH;
    let manifest_len = 2 + 8 + hash_len * 2 + 4 + 4;
    Ok(match payload {
        MessagePayload::Version(message) => (4 + 2 + hash_len + 8 + hash_len * 2 + 8 + 1)
            .saturating_add(encoded_peer_addr_len(&message.addr_me)),
        MessagePayload::Verack(_) | MessagePayload::Bye(_) => 1,
        MessagePayload::Ping(_) | MessagePayload::Pong(_) => 4,
        MessagePayload::GetTime(_) => 8,
        MessagePayload::GetAddr(_) => 3,
        MessagePayload::Addr(message) => {
            if message.addresses.len() > MAX_ADDR_RESPONSE {
                return Err(NetworkError::TooManyAddresses {
                    actual: message.addresses.len(),
                    max: MAX_ADDR_RESPONSE,
                });
            }
            message.addresses.iter().fold(6usize, |size, addr| {
                size.saturating_add(encoded_peer_addr_len(addr))
            })
        }
        MessagePayload::RespTime(_) | MessagePayload::GetBlocks(_) => 16,
        MessagePayload::GetBlockHeaders(message) => {
            validate_block_header_count(message.count as usize)?;
            12
        }
        MessagePayload::BlockHeaders(message) => {
            validate_block_header_count(message.headers.len())?;
            4usize.saturating_add(encoded_byte_vectors_len(&message.headers))
        }
        MessagePayload::GetBlock(_) => hash_len,
        MessagePayload::Block(message) => message.block_data.len(),
        MessagePayload::Transaction(message) => message.transaction_data.len(),
        MessagePayload::TransactionInventory(message) => {
            validate_transaction_inventory_hash_count(message.tx_hashes.len())?;
            4usize.saturating_add(message.tx_hashes.len().saturating_mul(hash_len))
        }
        MessagePayload::GetTransaction(message) => {
            validate_transaction_request_hash_count(message.tx_hashes.len())?;
            4usize.saturating_add(message.tx_hashes.len().saturating_mul(hash_len))
        }
        MessagePayload::GetBlockTxs(message) => {
            if !message.transaction_indices.is_empty() {
                if !message.tx_hashes.is_empty() {
                    return Err(NetworkError::InvalidCommand(
                        "compact block tx request cannot mix hashes and indices".to_owned(),
                    ));
                }
                validate_transaction_inventory_hash_count(message.transaction_indices.len())?;
                (hash_len + 4 + 1 + 4)
                    .saturating_add(message.transaction_indices.len().saturating_mul(4))
            } else {
                validate_transaction_request_hash_count(message.tx_hashes.len())?;
                (hash_len + 4).saturating_add(message.tx_hashes.len().saturating_mul(hash_len))
            }
        }
        MessagePayload::BlockTxs(message) => {
            let identifiers_len = if !message.transaction_indices.is_empty() {
                if !message.tx_hashes.is_empty() {
                    return Err(NetworkError::InvalidCommand(
                        "compact block tx response cannot mix hashes and indices".to_owned(),
                    ));
                }
                if message.transaction_indices.len() != message.transactions.len() {
                    return Err(NetworkError::InvalidCommand(
                        "compact block tx index response length mismatch".to_owned(),
                    ));
                }
                validate_transaction_inventory_hash_count(message.transaction_indices.len())?;
                9usize.saturating_add(message.transaction_indices.len().saturating_mul(4))
            } else {
                validate_transaction_request_hash_count(message.tx_hashes.len())?;
                4usize.saturating_add(message.tx_hashes.len().saturating_mul(hash_len))
            };
            hash_len
                .saturating_add(identifiers_len)
                .saturating_add(4)
                .saturating_add(encoded_byte_vectors_len(&message.transactions))
        }
        MessagePayload::Evidence(message) => message.evidence_data.len(),
        MessagePayload::Pbft(message) => message.message_data.len(),
        MessagePayload::CompactBlock(message) => {
            let base_len =
                (hash_len + 8).saturating_add(encoded_var_bytes_len(&message.block_header));
            if message.nonce.is_some() {
                if !message.tx_hashes.is_empty() {
                    return Err(NetworkError::InvalidCommand(
                        "v2 compact block must not include full transaction hashes".to_owned(),
                    ));
                }
                let count = message
                    .short_ids
                    .len()
                    .checked_add(message.prefilled_transactions.len())
                    .ok_or_else(|| {
                        NetworkError::InvalidCommand(
                            "compact block transaction count overflow".to_owned(),
                        )
                    })?;
                validate_compact_block_transaction_count(count)?;
                let size = base_len
                    .saturating_add(4 + 1 + 8 + 4 + 4)
                    .saturating_add(message.short_ids.len().saturating_mul(8));
                message
                    .prefilled_transactions
                    .iter()
                    .fold(size, |size, tx| {
                        size.saturating_add(4)
                            .saturating_add(encoded_var_bytes_len(&tx.transaction_data))
                    })
            } else {
                base_len
                    .saturating_add(4)
                    .saturating_add(message.tx_hashes.len().saturating_mul(hash_len))
            }
        }
        MessagePayload::EvidenceInventory(message) => {
            validate_evidence_inventory_hash_count(message.evidence_hashes.len())?;
            4usize.saturating_add(message.evidence_hashes.len().saturating_mul(hash_len))
        }
        MessagePayload::GetEvidence(message) => {
            validate_evidence_request_hash_count(message.evidence_hashes.len())?;
            4usize.saturating_add(message.evidence_hashes.len().saturating_mul(hash_len))
        }
        MessagePayload::NewBlockHash(_) | MessagePayload::StateRoot(_) => hash_len + 8,
        MessagePayload::GetStateRoot(_) => 8,
        MessagePayload::GetStateChunk(message) => {
            validate_state_chunk_item_count(message.limit as usize)?;
            manifest_len
                .saturating_add(encoded_var_bytes_len(&message.start_key))
                .saturating_add(4)
        }
        MessagePayload::StateChunk(message) => {
            validate_state_chunk_item_count(message.keys.len())?;
            if message.keys.len() != message.values.len() {
                return Err(NetworkError::StateChunkLengthMismatch {
                    keys: message.keys.len(),
                    values: message.values.len(),
                });
            }
            validate_state_proof_entry_count(message.proof_entries.len())?;
            let size = manifest_len
                .saturating_add(4 + 4 + 4 + 1)
                .saturating_add(encoded_byte_vectors_len(&message.keys))
                .saturating_add(encoded_byte_vectors_len(&message.values));
            let size = message
                .proof_entries
                .iter()
                .fold(size, |size, (key, value)| {
                    size.saturating_add(encoded_var_bytes_len(key))
                        .saturating_add(encoded_var_bytes_len(value))
                });
            size.saturating_add(
                message
                    .next_key
                    .as_ref()
                    .map(|key| encoded_var_bytes_len(key))
                    .unwrap_or(0),
            )
        }
        MessagePayload::GetStateMetadata(_) => 0,
        MessagePayload::StateMetadata(_) => 24,
        MessagePayload::CrossChain(message) => message.message_data.len(),
        MessagePayload::AiModelInventory(message) => {
            validate_ai_model_id_count(message.model_ids.len())?;
            4usize.saturating_add(message.model_ids.len().saturating_mul(32))
        }
        MessagePayload::GetAiModels(message) => {
            validate_ai_model_id_count(message.model_ids.len())?;
            4usize.saturating_add(message.model_ids.len().saturating_mul(32))
        }
        MessagePayload::AiModels(message) => {
            validate_ai_model_record_count(message.models.len())?;
            4usize.saturating_add(encoded_byte_vectors_len(&message.models))
        }
    })
}

fn encode_payload(payload: &MessagePayload) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    match payload {
        MessagePayload::Version(message) => {
            message.protocol_version.encode(&mut out);
            message.chain_id.encode(&mut out);
            message.node_id.encode(&mut out);
            message.best_height.encode(&mut out);
            message.best_hash.encode(&mut out);
            message.genesis_hash.encode(&mut out);
            encode_peer_addr(&message.addr_me, &mut out);
            message.timestamp_ms.encode(&mut out);
            encode_bool(message.supports_consensus, &mut out);
        }
        MessagePayload::Verack(message) => message.ack_code.encode(&mut out),
        MessagePayload::Ping(message) => message.random_code.encode(&mut out),
        MessagePayload::Pong(message) => message.random_code.encode(&mut out),
        MessagePayload::GetAddr(message) => {
            message.chain_id.encode(&mut out);
            encode_bool(message.is_cross, &mut out);
        }
        MessagePayload::Addr(message) => {
            if message.addresses.len() > MAX_ADDR_RESPONSE {
                return Err(NetworkError::TooManyAddresses {
                    actual: message.addresses.len(),
                    max: MAX_ADDR_RESPONSE,
                });
            }
            message.chain_id.encode(&mut out);
            (message.addresses.len() as u32).encode(&mut out);
            for addr in &message.addresses {
                encode_peer_addr(addr, &mut out);
            }
        }
        MessagePayload::Bye(message) => message.bye_code.encode(&mut out),
        MessagePayload::GetTime(message) => message.message_id.encode(&mut out),
        MessagePayload::RespTime(message) => {
            message.message_id.encode(&mut out);
            message.time_ms.encode(&mut out);
        }
        MessagePayload::GetBlockHeaders(message) => {
            validate_block_header_count(message.count as usize)?;
            message.start_height.encode(&mut out);
            message.count.encode(&mut out);
        }
        MessagePayload::BlockHeaders(message) => {
            validate_block_header_count(message.headers.len())?;
            (message.headers.len() as u32).encode(&mut out);
            for header in &message.headers {
                write_var_bytes(&mut out, header);
            }
        }
        MessagePayload::GetBlock(message) => message.block_hash.encode(&mut out),
        MessagePayload::Block(message) => out.extend_from_slice(&message.block_data),
        MessagePayload::Transaction(message) => out.extend_from_slice(&message.transaction_data),
        MessagePayload::TransactionInventory(message) => {
            encode_transaction_hashes(&message.tx_hashes, &mut out, false)?
        }
        MessagePayload::GetTransaction(message) => {
            encode_transaction_hashes(&message.tx_hashes, &mut out, true)?
        }
        MessagePayload::GetBlockTxs(message) => {
            message.block_hash.encode(&mut out);
            if !message.transaction_indices.is_empty() {
                if !message.tx_hashes.is_empty() {
                    return Err(NetworkError::InvalidCommand(
                        "compact block tx request cannot mix hashes and indices".to_owned(),
                    ));
                }
                validate_transaction_inventory_hash_count(message.transaction_indices.len())?;
                COMPACT_BLOCK_V2_SENTINEL.encode(&mut out);
                COMPACT_BLOCK_V2_VERSION.encode(&mut out);
                (message.transaction_indices.len() as u32).encode(&mut out);
                for index in &message.transaction_indices {
                    index.encode(&mut out);
                }
            } else {
                encode_transaction_hashes(&message.tx_hashes, &mut out, true)?
            }
        }
        MessagePayload::BlockTxs(message) => {
            message.block_hash.encode(&mut out);
            if !message.transaction_indices.is_empty() {
                if !message.tx_hashes.is_empty() {
                    return Err(NetworkError::InvalidCommand(
                        "compact block tx response cannot mix hashes and indices".to_owned(),
                    ));
                }
                if message.transaction_indices.len() != message.transactions.len() {
                    return Err(NetworkError::InvalidCommand(
                        "compact block tx index response length mismatch".to_owned(),
                    ));
                }
                validate_transaction_inventory_hash_count(message.transaction_indices.len())?;
                COMPACT_BLOCK_V2_SENTINEL.encode(&mut out);
                COMPACT_BLOCK_V2_VERSION.encode(&mut out);
                (message.transaction_indices.len() as u32).encode(&mut out);
                for index in &message.transaction_indices {
                    index.encode(&mut out);
                }
            } else {
                encode_transaction_hashes(&message.tx_hashes, &mut out, true)?;
            }
            (message.transactions.len() as u32).encode(&mut out);
            for tx_data in &message.transactions {
                write_var_bytes(&mut out, tx_data);
            }
        }
        MessagePayload::Evidence(message) => out.extend_from_slice(&message.evidence_data),
        MessagePayload::Pbft(message) => out.extend_from_slice(&message.message_data),
        MessagePayload::CompactBlock(message) => {
            message.block_hash.encode(&mut out);
            message.height.encode(&mut out);
            write_var_bytes(&mut out, &message.block_header);
            if let Some(nonce) = message.nonce {
                if !message.tx_hashes.is_empty() {
                    return Err(NetworkError::InvalidCommand(
                        "v2 compact block must not include full transaction hashes".to_owned(),
                    ));
                }
                let compact_tx_count = message
                    .short_ids
                    .len()
                    .checked_add(message.prefilled_transactions.len())
                    .ok_or_else(|| {
                        NetworkError::InvalidCommand(
                            "compact block transaction count overflow".to_owned(),
                        )
                    })?;
                validate_compact_block_transaction_count(compact_tx_count)?;
                COMPACT_BLOCK_V2_SENTINEL.encode(&mut out);
                COMPACT_BLOCK_V2_VERSION.encode(&mut out);
                nonce.encode(&mut out);
                (message.short_ids.len() as u32).encode(&mut out);
                for short_id in &message.short_ids {
                    short_id.encode(&mut out);
                }
                (message.prefilled_transactions.len() as u32).encode(&mut out);
                for transaction in &message.prefilled_transactions {
                    transaction.transaction_index.encode(&mut out);
                    write_var_bytes(&mut out, &transaction.transaction_data);
                }
            } else {
                (message.tx_hashes.len() as u32).encode(&mut out);
                for tx_hash in &message.tx_hashes {
                    tx_hash.encode(&mut out);
                }
            }
        }
        MessagePayload::EvidenceInventory(message) => {
            encode_evidence_hashes(&message.evidence_hashes, &mut out, false)?
        }
        MessagePayload::GetEvidence(message) => {
            encode_evidence_hashes(&message.evidence_hashes, &mut out, true)?
        }
        MessagePayload::NewBlockHash(message) => {
            message.block_hash.encode(&mut out);
            message.height.encode(&mut out);
        }
        MessagePayload::GetBlocks(message) => {
            message.start_height.encode(&mut out);
            message.end_height.encode(&mut out);
        }
        MessagePayload::GetStateRoot(message) => message.block_height.encode(&mut out),
        MessagePayload::StateRoot(message) => {
            message.block_height.encode(&mut out);
            message.root.encode(&mut out);
        }
        MessagePayload::GetStateChunk(message) => {
            validate_state_chunk_item_count(message.limit as usize)?;
            message.manifest_version.encode(&mut out);
            message.snapshot_height.encode(&mut out);
            message.snapshot_block_hash.encode(&mut out);
            message.snapshot_state_root.encode(&mut out);
            message.manifest_chunk_count.encode(&mut out);
            message.manifest_max_chunk_bytes.encode(&mut out);
            write_var_bytes(&mut out, &message.start_key);
            message.limit.encode(&mut out);
        }
        MessagePayload::StateChunk(message) => {
            validate_state_chunk_item_count(message.keys.len())?;
            if message.keys.len() != message.values.len() {
                return Err(NetworkError::StateChunkLengthMismatch {
                    keys: message.keys.len(),
                    values: message.values.len(),
                });
            }
            validate_state_proof_entry_count(message.proof_entries.len())?;
            message.manifest_version.encode(&mut out);
            message.snapshot_height.encode(&mut out);
            message.snapshot_block_hash.encode(&mut out);
            message.snapshot_state_root.encode(&mut out);
            message.manifest_chunk_count.encode(&mut out);
            message.manifest_max_chunk_bytes.encode(&mut out);
            (message.keys.len() as u32).encode(&mut out);
            for key in &message.keys {
                write_var_bytes(&mut out, key);
            }
            (message.values.len() as u32).encode(&mut out);
            for value in &message.values {
                write_var_bytes(&mut out, value);
            }
            (message.proof_entries.len() as u32).encode(&mut out);
            for (key, value) in &message.proof_entries {
                write_var_bytes(&mut out, key);
                write_var_bytes(&mut out, value);
            }
            encode_bool(message.next_key.is_some(), &mut out);
            if let Some(next_key) = &message.next_key {
                write_var_bytes(&mut out, next_key);
            }
        }
        MessagePayload::GetStateMetadata(_) => {}
        MessagePayload::StateMetadata(message) => {
            message.latest_height.encode(&mut out);
            message.state_size.encode(&mut out);
            message.chunk_count.encode(&mut out);
        }
        MessagePayload::CrossChain(message) => out.extend_from_slice(&message.message_data),
        MessagePayload::AiModelInventory(message) => {
            validate_ai_model_id_count(message.model_ids.len())?;
            (message.model_ids.len() as u32).encode(&mut out);
            for model_id in &message.model_ids {
                out.extend_from_slice(model_id);
            }
        }
        MessagePayload::GetAiModels(message) => {
            validate_ai_model_id_count(message.model_ids.len())?;
            (message.model_ids.len() as u32).encode(&mut out);
            for model_id in &message.model_ids {
                out.extend_from_slice(model_id);
            }
        }
        MessagePayload::AiModels(message) => {
            validate_ai_model_record_count(message.models.len())?;
            (message.models.len() as u32).encode(&mut out);
            for model in &message.models {
                write_var_bytes(&mut out, model);
            }
        }
    }
    Ok(out)
}

fn decode_payload(message_type: MessageType, bytes: &[u8]) -> Result<MessagePayload> {
    if message_type == MessageType::Block {
        return Ok(MessagePayload::Block(BlockMessage {
            block_data: bytes.to_vec(),
        }));
    }
    if message_type == MessageType::Transaction {
        return Ok(MessagePayload::Transaction(TransactionMessage {
            transaction_data: bytes.to_vec(),
        }));
    }
    if message_type == MessageType::Evidence {
        return Ok(MessagePayload::Evidence(EvidenceMessage {
            evidence_data: bytes.to_vec(),
        }));
    }
    if message_type == MessageType::Pbft {
        return Ok(MessagePayload::Pbft(PbftMessage {
            message_data: bytes.to_vec(),
        }));
    }
    if message_type == MessageType::CrossChain {
        return Ok(MessagePayload::CrossChain(CrossChainMessage {
            message_data: bytes.to_vec(),
        }));
    }

    let mut reader = NulsReader::new(bytes);
    let payload = match message_type {
        MessageType::Version => MessagePayload::Version(VersionMessage {
            protocol_version: u32::decode(&mut reader)?,
            chain_id: u16::decode(&mut reader)?,
            node_id: PeerId::decode(&mut reader)?,
            best_height: u64::decode(&mut reader)?,
            best_hash: NulsHash::decode(&mut reader)?,
            genesis_hash: NulsHash::decode(&mut reader)?,
            addr_me: decode_peer_addr(&mut reader)?,
            timestamp_ms: u64::decode(&mut reader)?,
            supports_consensus: decode_bool(&mut reader)?,
        }),
        MessageType::Verack => MessagePayload::Verack(VerackMessage {
            ack_code: u8::decode(&mut reader)?,
        }),
        MessageType::Ping => MessagePayload::Ping(PingMessage {
            random_code: u32::decode(&mut reader)?,
        }),
        MessageType::Pong => MessagePayload::Pong(PongMessage {
            random_code: u32::decode(&mut reader)?,
        }),
        MessageType::GetAddr => MessagePayload::GetAddr(GetAddrMessage {
            chain_id: u16::decode(&mut reader)?,
            is_cross: decode_bool(&mut reader)?,
        }),
        MessageType::Addr => {
            let chain_id = u16::decode(&mut reader)?;
            let count = u32::decode(&mut reader)? as usize;
            if count > MAX_ADDR_RESPONSE {
                return Err(NetworkError::TooManyAddresses {
                    actual: count,
                    max: MAX_ADDR_RESPONSE,
                });
            }
            let mut addresses = Vec::with_capacity(count);
            for _ in 0..count {
                addresses.push(decode_peer_addr(&mut reader)?);
            }
            MessagePayload::Addr(AddrMessage {
                chain_id,
                addresses,
            })
        }
        MessageType::Bye => MessagePayload::Bye(ByeMessage {
            bye_code: u8::decode(&mut reader)?,
        }),
        MessageType::GetTime => MessagePayload::GetTime(GetTimeMessage {
            message_id: u64::decode(&mut reader)?,
        }),
        MessageType::RespTime => MessagePayload::RespTime(RespTimeMessage {
            message_id: u64::decode(&mut reader)?,
            time_ms: u64::decode(&mut reader)?,
        }),
        MessageType::GetBlockHeaders => {
            let start_height = u64::decode(&mut reader)?;
            let count = u32::decode(&mut reader)?;
            validate_block_header_count(count as usize)?;
            MessagePayload::GetBlockHeaders(GetBlockHeadersMessage {
                start_height,
                count,
            })
        }
        MessageType::BlockHeaders => {
            let count = u32::decode(&mut reader)? as usize;
            validate_block_header_count(count)?;
            let mut headers = Vec::with_capacity(count);
            for _ in 0..count {
                headers.push(reader.read_var_bytes(MAX_PAYLOAD_SIZE)?);
            }
            MessagePayload::BlockHeaders(BlockHeadersMessage { headers })
        }
        MessageType::GetBlock => MessagePayload::GetBlock(GetBlockMessage {
            block_hash: NulsHash::decode(&mut reader)?,
        }),
        MessageType::Block => unreachable!("block payload is decoded as raw bytes"),
        MessageType::Transaction => unreachable!("transaction payload is decoded as raw bytes"),
        MessageType::TransactionInventory => {
            MessagePayload::TransactionInventory(TransactionInventoryMessage {
                tx_hashes: decode_transaction_hashes(&mut reader, bytes.len(), false)?,
            })
        }
        MessageType::GetTransaction => MessagePayload::GetTransaction(GetTransactionMessage {
            tx_hashes: decode_transaction_hashes(&mut reader, bytes.len(), true)?,
        }),
        MessageType::GetBlockTxs => {
            let block_hash = NulsHash::decode(&mut reader)?;
            let marker = u32::decode(&mut reader)?;
            if marker == COMPACT_BLOCK_V2_SENTINEL {
                decode_compact_v2_version(&mut reader)?;
                let count = u32::decode(&mut reader)? as usize;
                validate_transaction_inventory_hash_count(count)?;
                let mut transaction_indices = Vec::with_capacity(count);
                for _ in 0..count {
                    transaction_indices.push(u32::decode(&mut reader)?);
                }
                MessagePayload::GetBlockTxs(GetBlockTxsMessage {
                    block_hash,
                    tx_hashes: Vec::new(),
                    transaction_indices,
                })
            } else {
                MessagePayload::GetBlockTxs(GetBlockTxsMessage {
                    block_hash,
                    tx_hashes: decode_transaction_hashes_with_count(
                        &mut reader,
                        marker as usize,
                        true,
                    )?,
                    transaction_indices: Vec::new(),
                })
            }
        }
        MessageType::BlockTxs => {
            let block_hash = NulsHash::decode(&mut reader)?;
            let marker = u32::decode(&mut reader)?;
            let (tx_hashes, transaction_indices) = if marker == COMPACT_BLOCK_V2_SENTINEL {
                decode_compact_v2_version(&mut reader)?;
                let count = u32::decode(&mut reader)? as usize;
                validate_transaction_inventory_hash_count(count)?;
                let mut transaction_indices = Vec::with_capacity(count);
                for _ in 0..count {
                    transaction_indices.push(u32::decode(&mut reader)?);
                }
                (Vec::new(), transaction_indices)
            } else {
                (
                    decode_transaction_hashes_with_count(&mut reader, marker as usize, true)?,
                    Vec::new(),
                )
            };
            let tx_count = u32::decode(&mut reader)? as usize;
            validate_transaction_hash_count(tx_count, false)?;
            let mut transactions = Vec::with_capacity(tx_count);
            for _ in 0..tx_count {
                transactions.push(reader.read_var_bytes(MAX_PAYLOAD_SIZE)?);
            }
            if tx_count != tx_hashes.len() && tx_count != transaction_indices.len() {
                return Err(NetworkError::InvalidCommand(
                    "block tx identifiers count must match tx payload count".to_owned(),
                ));
            }
            MessagePayload::BlockTxs(BlockTxsMessage {
                block_hash,
                tx_hashes,
                transaction_indices,
                transactions,
            })
        }
        MessageType::Evidence => unreachable!("evidence payload is decoded as raw bytes"),
        MessageType::CompactBlock => {
            let block_hash = NulsHash::decode(&mut reader)?;
            let height = u64::decode(&mut reader)?;
            let block_header = reader.read_var_bytes(MAX_PAYLOAD_SIZE)?;
            let marker = u32::decode(&mut reader)?;
            if marker == COMPACT_BLOCK_V2_SENTINEL {
                decode_compact_v2_version(&mut reader)?;
                let nonce = u64::decode(&mut reader)?;
                let short_id_count = u32::decode(&mut reader)? as usize;
                validate_compact_block_transaction_count(short_id_count)?;
                let mut short_ids = Vec::with_capacity(short_id_count);
                for _ in 0..short_id_count {
                    let short_id = u64::decode(&mut reader)?;
                    if short_id & !COMPACT_BLOCK_SHORT_ID_MASK != 0 {
                        return Err(NetworkError::InvalidCommand(
                            "compact block short id exceeds 48 bits".to_owned(),
                        ));
                    }
                    short_ids.push(short_id);
                }
                let prefilled_count = u32::decode(&mut reader)? as usize;
                validate_compact_block_transaction_count(prefilled_count)?;
                let total_count = short_id_count.checked_add(prefilled_count).ok_or_else(|| {
                    NetworkError::InvalidCommand(
                        "compact block transaction count overflow".to_owned(),
                    )
                })?;
                validate_compact_block_transaction_count(total_count)?;
                let mut prefilled_transactions = Vec::with_capacity(prefilled_count);
                for _ in 0..prefilled_count {
                    prefilled_transactions.push(CompactBlockPrefilledTransaction {
                        transaction_index: u32::decode(&mut reader)?,
                        transaction_data: reader.read_var_bytes(MAX_PAYLOAD_SIZE)?,
                    });
                }
                MessagePayload::CompactBlock(CompactBlockMessage {
                    block_hash,
                    height,
                    block_header,
                    tx_hashes: Vec::new(),
                    nonce: Some(nonce),
                    short_ids,
                    prefilled_transactions,
                })
            } else {
                let tx_hashes = decode_compact_block_hashes(&mut reader, marker as usize)?;
                MessagePayload::CompactBlock(CompactBlockMessage {
                    block_hash,
                    height,
                    block_header,
                    tx_hashes,
                    nonce: None,
                    short_ids: Vec::new(),
                    prefilled_transactions: Vec::new(),
                })
            }
        }
        MessageType::EvidenceInventory => {
            MessagePayload::EvidenceInventory(EvidenceInventoryMessage {
                evidence_hashes: decode_evidence_hashes(&mut reader, bytes.len(), false)?,
            })
        }
        MessageType::GetEvidence => MessagePayload::GetEvidence(GetEvidenceMessage {
            evidence_hashes: decode_evidence_hashes(&mut reader, bytes.len(), true)?,
        }),
        MessageType::NewBlockHash => MessagePayload::NewBlockHash(NewBlockHashMessage {
            block_hash: NulsHash::decode(&mut reader)?,
            height: u64::decode(&mut reader)?,
        }),
        MessageType::GetBlocks => MessagePayload::GetBlocks(GetBlocksMessage {
            start_height: u64::decode(&mut reader)?,
            end_height: u64::decode(&mut reader)?,
        }),
        MessageType::GetStateRoot => MessagePayload::GetStateRoot(GetStateRootMessage {
            block_height: u64::decode(&mut reader)?,
        }),
        MessageType::StateRoot => MessagePayload::StateRoot(StateRootMessage {
            block_height: u64::decode(&mut reader)?,
            root: NulsHash::decode(&mut reader)?,
        }),
        MessageType::GetStateChunk => {
            let manifest_version = u16::decode(&mut reader)?;
            let snapshot_height = u64::decode(&mut reader)?;
            let snapshot_block_hash = NulsHash::decode(&mut reader)?;
            let snapshot_state_root = NulsHash::decode(&mut reader)?;
            let manifest_chunk_count = u32::decode(&mut reader)?;
            let manifest_max_chunk_bytes = u32::decode(&mut reader)?;
            let start_key = reader.read_var_bytes(MAX_PAYLOAD_SIZE)?;
            let limit = u32::decode(&mut reader)?;
            validate_state_chunk_item_count(limit as usize)?;
            MessagePayload::GetStateChunk(GetStateChunkMessage {
                manifest_version,
                snapshot_height,
                snapshot_block_hash,
                snapshot_state_root,
                manifest_chunk_count,
                manifest_max_chunk_bytes,
                start_key,
                limit,
            })
        }
        MessageType::StateChunk => {
            let manifest_version = u16::decode(&mut reader)?;
            let snapshot_height = u64::decode(&mut reader)?;
            let snapshot_block_hash = NulsHash::decode(&mut reader)?;
            let snapshot_state_root = NulsHash::decode(&mut reader)?;
            let manifest_chunk_count = u32::decode(&mut reader)?;
            let manifest_max_chunk_bytes = u32::decode(&mut reader)?;
            let key_count = u32::decode(&mut reader)? as usize;
            validate_state_chunk_item_count(key_count)?;
            let mut keys = Vec::with_capacity(key_count);
            for _ in 0..key_count {
                keys.push(reader.read_var_bytes(MAX_PAYLOAD_SIZE)?);
            }
            let value_count = u32::decode(&mut reader)? as usize;
            validate_state_chunk_item_count(value_count)?;
            if key_count != value_count {
                return Err(NetworkError::StateChunkLengthMismatch {
                    keys: key_count,
                    values: value_count,
                });
            }
            let mut values = Vec::with_capacity(value_count);
            for _ in 0..value_count {
                values.push(reader.read_var_bytes(MAX_PAYLOAD_SIZE)?);
            }
            let proof_count = u32::decode(&mut reader)? as usize;
            validate_state_proof_entry_count(proof_count)?;
            let mut proof_entries = Vec::with_capacity(proof_count);
            for _ in 0..proof_count {
                let key = reader.read_var_bytes(MAX_PAYLOAD_SIZE)?;
                let value = reader.read_var_bytes(MAX_PAYLOAD_SIZE)?;
                proof_entries.push((key, value));
            }
            let has_next_key = decode_bool(&mut reader)?;
            let next_key = if has_next_key {
                Some(reader.read_var_bytes(MAX_PAYLOAD_SIZE)?)
            } else {
                None
            };
            MessagePayload::StateChunk(StateChunkMessage {
                manifest_version,
                snapshot_height,
                snapshot_block_hash,
                snapshot_state_root,
                manifest_chunk_count,
                manifest_max_chunk_bytes,
                keys,
                values,
                proof_entries,
                next_key,
            })
        }
        MessageType::GetStateMetadata => MessagePayload::GetStateMetadata(GetStateMetadataMessage),
        MessageType::StateMetadata => MessagePayload::StateMetadata(StateMetadataMessage {
            latest_height: u64::decode(&mut reader)?,
            state_size: u64::decode(&mut reader)?,
            chunk_count: u64::decode(&mut reader)?,
        }),
        MessageType::Pbft => unreachable!("PBFT messages use the raw payload fast path"),
        MessageType::CrossChain => {
            unreachable!("cross-chain messages use the raw payload fast path")
        }
        MessageType::AiModelInventory => {
            MessagePayload::AiModelInventory(AiModelInventoryMessage {
                model_ids: decode_ai_model_ids(&mut reader)?,
            })
        }
        MessageType::GetAiModels => MessagePayload::GetAiModels(GetAiModelsMessage {
            model_ids: decode_ai_model_ids(&mut reader)?,
        }),
        MessageType::AiModels => MessagePayload::AiModels(AiModelsMessage {
            models: decode_ai_model_records(&mut reader)?,
        }),
    };

    if !reader.is_finished() {
        return Err(NetworkError::TrailingBytes);
    }

    Ok(payload)
}

fn read_message_from_peer(
    stream: &mut RuntimePeerStream,
    codec: &MessageCodec,
    work_limiter: &inbound_work::InboundWorkLimiter,
    remote_ip: IpAddr,
    peer: PeerId,
) -> Result<MessagePayload> {
    read_message_with_source(stream, codec, |len| {
        work_limiter
            .charge_frame(remote_ip, peer, len)
            .map_err(|error| {
                NetworkError::InvalidCommand(format!("peer message work admission: {error}"))
            })
    })
}

fn decode_compact_block_hashes(
    reader: &mut NulsReader<'_>,
    tx_count: usize,
) -> Result<Vec<NulsHash>> {
    validate_compact_block_transaction_count(tx_count)?;
    let mut tx_hashes = Vec::with_capacity(tx_count);
    for _ in 0..tx_count {
        tx_hashes.push(NulsHash::decode(reader)?);
    }
    Ok(tx_hashes)
}

fn validate_compact_block_transaction_count(count: usize) -> Result<()> {
    if count > MAX_COMPACT_BLOCK_TRANSACTIONS {
        Err(NetworkError::TooManyTransactionInventoryHashes {
            actual: count,
            max: MAX_COMPACT_BLOCK_TRANSACTIONS,
        })
    } else {
        Ok(())
    }
}

fn decode_compact_v2_version(reader: &mut NulsReader<'_>) -> Result<()> {
    let version = u8::decode(reader)?;
    if version != COMPACT_BLOCK_V2_VERSION {
        return Err(NetworkError::InvalidCommand(format!(
            "unsupported compact block version {version}"
        )));
    }
    Ok(())
}

fn validate_block_header_count(count: usize) -> Result<()> {
    if count > MAX_BLOCK_HEADERS {
        Err(NetworkError::TooManyBlockHeaders {
            actual: count,
            max: MAX_BLOCK_HEADERS,
        })
    } else {
        Ok(())
    }
}

fn validate_transaction_inventory_hash_count(count: usize) -> Result<()> {
    validate_transaction_hash_count(count, false)
}

fn validate_transaction_request_hash_count(count: usize) -> Result<()> {
    validate_transaction_hash_count(count, true)
}

fn validate_transaction_hash_count(count: usize, allow_empty: bool) -> Result<()> {
    if count == 0 && !allow_empty {
        Err(NetworkError::InvalidCommand(
            "transaction inventory cannot be empty".to_owned(),
        ))
    } else if count > MAX_TRANSACTION_INVENTORY_HASHES {
        Err(NetworkError::TooManyTransactionInventoryHashes {
            actual: count,
            max: MAX_TRANSACTION_INVENTORY_HASHES,
        })
    } else {
        Ok(())
    }
}

fn validate_ai_model_id_count(count: usize) -> Result<()> {
    if count > MAX_AI_MODEL_SYNC_ITEMS {
        Err(NetworkError::InvalidCommand(format!(
            "too many AI model ids: {count} > {MAX_AI_MODEL_SYNC_ITEMS}"
        )))
    } else {
        Ok(())
    }
}

fn validate_ai_model_record_count(count: usize) -> Result<()> {
    if count > MAX_AI_MODEL_SYNC_ITEMS {
        Err(NetworkError::InvalidCommand(format!(
            "too many AI model records: {count} > {MAX_AI_MODEL_SYNC_ITEMS}"
        )))
    } else {
        Ok(())
    }
}

fn decode_ai_model_ids(reader: &mut NulsReader<'_>) -> Result<Vec<AiModelId>> {
    let count = u32::decode(reader)? as usize;
    validate_ai_model_id_count(count)?;
    let mut model_ids = Vec::with_capacity(count);
    for _ in 0..count {
        model_ids.push(reader.read_array()?);
    }
    Ok(model_ids)
}

fn decode_ai_model_records(reader: &mut NulsReader<'_>) -> Result<Vec<Vec<u8>>> {
    let count = u32::decode(reader)? as usize;
    validate_ai_model_record_count(count)?;
    let mut models = Vec::with_capacity(count);
    for _ in 0..count {
        models.push(reader.read_var_bytes(MAX_AI_MODEL_RECORD_BYTES)?);
    }
    Ok(models)
}

fn validate_evidence_inventory_hash_count(count: usize) -> Result<()> {
    validate_evidence_hash_count(count, false)
}

fn validate_evidence_request_hash_count(count: usize) -> Result<()> {
    validate_evidence_hash_count(count, true)
}

fn validate_evidence_hash_count(count: usize, allow_empty: bool) -> Result<()> {
    if count == 0 && !allow_empty {
        Err(NetworkError::InvalidCommand(
            "evidence inventory cannot be empty".to_owned(),
        ))
    } else if count > MAX_EVIDENCE_INVENTORY_HASHES {
        Err(NetworkError::TooManyEvidenceInventoryHashes {
            actual: count,
            max: MAX_EVIDENCE_INVENTORY_HASHES,
        })
    } else {
        Ok(())
    }
}

fn encode_transaction_hashes(
    tx_hashes: &[NulsHash],
    out: &mut Vec<u8>,
    allow_empty: bool,
) -> Result<()> {
    if allow_empty {
        validate_transaction_request_hash_count(tx_hashes.len())?;
    } else {
        validate_transaction_inventory_hash_count(tx_hashes.len())?;
    }
    (tx_hashes.len() as u32).encode(out);
    for tx_hash in tx_hashes {
        tx_hash.encode(out);
    }
    Ok(())
}

fn decode_transaction_hashes(
    reader: &mut NulsReader<'_>,
    payload_len: usize,
    allow_empty: bool,
) -> Result<Vec<NulsHash>> {
    if payload_len == NulsHash::LENGTH {
        return Ok(vec![NulsHash::decode(reader)?]);
    }
    let count = u32::decode(reader)? as usize;
    if allow_empty {
        validate_transaction_request_hash_count(count)?;
    } else {
        validate_transaction_inventory_hash_count(count)?;
    }
    let mut tx_hashes = Vec::with_capacity(count);
    for _ in 0..count {
        tx_hashes.push(NulsHash::decode(reader)?);
    }
    Ok(tx_hashes)
}

fn decode_transaction_hashes_with_count(
    reader: &mut NulsReader<'_>,
    count: usize,
    allow_empty: bool,
) -> Result<Vec<NulsHash>> {
    if allow_empty {
        validate_transaction_request_hash_count(count)?;
    } else {
        validate_transaction_inventory_hash_count(count)?;
    }
    let mut tx_hashes = Vec::with_capacity(count);
    for _ in 0..count {
        tx_hashes.push(NulsHash::decode(reader)?);
    }
    Ok(tx_hashes)
}

fn encode_evidence_hashes(
    evidence_hashes: &[NulsHash],
    out: &mut Vec<u8>,
    allow_empty: bool,
) -> Result<()> {
    if allow_empty {
        validate_evidence_request_hash_count(evidence_hashes.len())?;
    } else {
        validate_evidence_inventory_hash_count(evidence_hashes.len())?;
    }
    (evidence_hashes.len() as u32).encode(out);
    for evidence_hash in evidence_hashes {
        evidence_hash.encode(out);
    }
    Ok(())
}

fn decode_evidence_hashes(
    reader: &mut NulsReader<'_>,
    payload_len: usize,
    allow_empty: bool,
) -> Result<Vec<NulsHash>> {
    if payload_len == NulsHash::LENGTH {
        return Ok(vec![NulsHash::decode(reader)?]);
    }
    let count = u32::decode(reader)? as usize;
    if allow_empty {
        validate_evidence_request_hash_count(count)?;
    } else {
        validate_evidence_inventory_hash_count(count)?;
    }
    let mut evidence_hashes = Vec::with_capacity(count);
    for _ in 0..count {
        evidence_hashes.push(NulsHash::decode(reader)?);
    }
    Ok(evidence_hashes)
}

fn validate_state_chunk_item_count(count: usize) -> Result<()> {
    if count > MAX_STATE_CHUNK_ITEMS {
        Err(NetworkError::TooManyStateChunkItems {
            actual: count,
            max: MAX_STATE_CHUNK_ITEMS,
        })
    } else {
        Ok(())
    }
}

fn validate_state_proof_entry_count(count: usize) -> Result<()> {
    if count > MAX_STATE_PROOF_ENTRIES {
        Err(NetworkError::TooManyStateProofEntries {
            actual: count,
            max: MAX_STATE_PROOF_ENTRIES,
        })
    } else {
        Ok(())
    }
}

fn encode_peer_addr(addr: &PeerAddr, out: &mut Vec<u8>) {
    addr.transport.as_u8().encode(out);
    write_var_bytes(out, addr.host.as_bytes());
    addr.port.encode(out);
}

fn decode_peer_addr(reader: &mut NulsReader<'_>) -> Result<PeerAddr> {
    let transport = TransportType::from_u8(u8::decode(reader)?)?;
    let host = reader.read_var_bytes(MAX_HOST_LEN)?;
    let host = String::from_utf8(host).map_err(|_| NetworkError::InvalidUtf8)?;
    let port = u16::decode(reader)?;
    PeerAddr::new(transport, host, port)
}

fn encode_bool(value: bool, out: &mut Vec<u8>) {
    (value as u8).encode(out);
}

fn decode_bool(reader: &mut NulsReader<'_>) -> Result<bool> {
    match u8::decode(reader)? {
        0 => Ok(false),
        1 => Ok(true),
        other => Err(NetworkError::InvalidBool(other)),
    }
}

pub fn compute_payload_checksum(payload: &[u8]) -> u32 {
    let first = NulsHash::digest(payload);
    let second = NulsHash::digest(first.as_bytes());
    u32::from_le_bytes(second.as_bytes()[0..4].try_into().expect("4 byte slice"))
}

fn encode_command(command: &str) -> Result<[u8; COMMAND_LENGTH]> {
    let bytes = command.as_bytes();
    if bytes.is_empty()
        || bytes.len() > COMMAND_LENGTH
        || !bytes
            .iter()
            .all(|byte| byte.is_ascii() && *byte != 0xff && !byte.is_ascii_control())
    {
        return Err(NetworkError::InvalidCommand(command.to_owned()));
    }

    let mut out = [0xffu8; COMMAND_LENGTH];
    out[..bytes.len()].copy_from_slice(bytes);
    Ok(out)
}

fn validate_command_bytes(command: &[u8; COMMAND_LENGTH]) -> Result<()> {
    let mut padding_started = false;
    let mut command_len = 0usize;
    for byte in command {
        if *byte == 0xff {
            padding_started = true;
            continue;
        }
        if padding_started {
            return Err(NetworkError::InvalidCommand(
                "non-padding byte after 0xff padding".to_owned(),
            ));
        }
        if !byte.is_ascii() || byte.is_ascii_control() {
            return Err(NetworkError::InvalidCommand(format!(
                "non-ascii command byte: {byte:#04x}"
            )));
        }
        command_len += 1;
    }

    if command_len == 0 {
        return Err(NetworkError::InvalidCommand(
            "command must not be empty".to_owned(),
        ));
    }

    Ok(())
}

fn validate_onion_host(host: &str) -> Result<()> {
    let Some(label) = host.strip_suffix(".onion") else {
        return Err(NetworkError::InvalidPeerAddress(host.to_owned()));
    };
    if label.len() != 56
        || !label
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'2'..=b'7'))
    {
        return Err(NetworkError::InvalidPeerAddress(host.to_owned()));
    }
    Ok(())
}

fn is_routable_ip(ip: &IpAddr) -> bool {
    match canonical_peer_ip(*ip) {
        IpAddr::V4(ip) => is_routable_ipv4(&ip),
        IpAddr::V6(ip) => is_routable_ipv6(&ip),
    }
}

fn canonical_peer_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(ip) => ip
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(ip)),
        ip => ip,
    }
}

fn is_routable_ipv4(ip: &Ipv4Addr) -> bool {
    let [a, b, c, _d] = ip.octets();
    if ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_documentation()
    {
        return false;
    }

    if a == 0 || a >= 240 {
        return false;
    }
    if a == 100 && (64..=127).contains(&b) {
        return false;
    }
    if a == 192 && b == 0 && c == 0 {
        return false;
    }
    if a == 198 && (18..=19).contains(&b) {
        return false;
    }

    true
}

fn is_routable_ipv6(ip: &Ipv6Addr) -> bool {
    let segments = ip.segments();
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return false;
    }

    let first = segments[0];
    if (first & 0xfe00) == 0xfc00 {
        return false;
    }
    if (first & 0xffc0) == 0xfe80 {
        return false;
    }
    if first == 0x2001 && segments[1] == 0x0db8 {
        return false;
    }

    true
}

// =============================================================================
// Authenticated Encrypted Peer Transport (S01 / T01)
//
// Production P2P sockets must authenticate both peers, bind the chain/genesis
// context into the key schedule, and reject plaintext. This module owns the
// Noise XX handshake and the bounded length-prefixed framing core that wraps
// the higher-level message codec. Wiring every NodeRuntime flow over this
// stream is the responsibility of T03; T04 owns the production gate flip.
// =============================================================================

pub mod secure_transport;

#[cfg(test)]
mod address_policy_tests;
mod deadline_io;

#[cfg(test)]
mod response_limits_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashMap, HashSet};

    const MAGIC: u32 = 20_190_807;

    fn public_tcp(host: &str, port: u16) -> PeerAddr {
        PeerAddr::new(TransportType::Tcp, host, port).unwrap()
    }

    fn reserve_port() -> u16 {
        TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    fn onion_host() -> String {
        format!("{}.onion", "a".repeat(56))
    }

    fn peer_id(seed: u8) -> PeerId {
        PeerId::from_public_key([seed; 32])
    }

    fn hash(seed: u8) -> NulsHash {
        NulsHash::digest([seed; 16])
    }

    fn version_message(seed: u8) -> VersionMessage {
        VersionMessage {
            protocol_version: DEFAULT_PROTOCOL_VERSION,
            chain_id: 1,
            node_id: peer_id(seed),
            best_height: 42,
            best_hash: hash(42),
            genesis_hash: hash(1),
            addr_me: public_tcp("8.8.8.8", 8016),
            timestamp_ms: 1_700_000_000_000,
            supports_consensus: true,
        }
    }

    #[test]
    fn handshake_rejects_negative_verack() {
        let result = expect_verack(MessagePayload::Verack(VerackMessage { ack_code: 0 }));

        assert!(result.is_err(), "ack_code=0 must not complete a handshake");
    }

    #[test]
    fn active_runtime_transport_is_approved_for_production() {
        assert_eq!(
            transport_security_profile(),
            TransportSecurityProfile {
                peer_identity_authenticated: true,
                transcript_authenticated: true,
                chain_and_genesis_bound_to_transcript: true,
                protocol_version_bound_to_transcript: true,
                confidentiality: true,
                replay_protected: true,
                downgrade_protected: true,
                plaintext_context_validated: false,
            }
        );
        assert_eq!(transport_availability(), TransportAvailability::Approved);
        validate_for_production().unwrap();
    }

    fn peer_info(seed: u8, addr: PeerAddr) -> PeerInfo {
        PeerInfo {
            id: peer_id(seed),
            addr,
            reachable_addr: None,
            chain_id: 1,
            magic_number: MAGIC,
            protocol_version: DEFAULT_PROTOCOL_VERSION,
            best_height: seed as u64,
            best_hash: hash(seed),
            supports_consensus: false,
            score: PeerScore::new(),
        }
    }

    #[derive(Clone)]
    struct StaticSnapSyncProvider {
        state_root: NulsHash,
        metadata: StateMetadataMessage,
        chunk: StateChunkMessage,
    }

    impl SnapSyncProvider for StaticSnapSyncProvider {
        fn state_root(&self, _block_height: u64) -> Result<NulsHash> {
            Ok(self.state_root)
        }

        fn state_metadata(&self) -> Result<StateMetadataMessage> {
            Ok(self.metadata)
        }

        fn state_chunk(&self, _request: &GetStateChunkMessage) -> Result<StateChunkMessage> {
            Ok(self.chunk.clone())
        }
    }

    #[derive(Default)]
    struct RecordingBlockHandler {
        blocks: Mutex<Vec<Vec<u8>>>,
        blocks_by_hash: Mutex<HashMap<NulsHash, Vec<u8>>>,
        block_lookups: Mutex<Vec<NulsHash>>,
        block_transaction_lookups: Mutex<Vec<(NulsHash, Vec<u32>)>>,
        pbft_messages: Mutex<Vec<Vec<u8>>>,
    }

    impl BlockMessageHandler for RecordingBlockHandler {
        fn receive_block(&self, block_data: &[u8]) -> Result<()> {
            self.blocks
                .lock()
                .map_err(|_| NetworkError::Io("recording block handler lock poisoned".to_owned()))?
                .push(block_data.to_vec());
            Ok(())
        }

        fn block_by_hash(&self, block_hash: &NulsHash) -> Result<Option<Vec<u8>>> {
            self.block_lookups
                .lock()
                .map_err(|_| NetworkError::Io("recording block lookup lock poisoned".to_owned()))?
                .push(*block_hash);
            self.blocks_by_hash
                .lock()
                .map_err(|_| NetworkError::Io("recording block lookup lock poisoned".to_owned()))
                .map(|blocks| blocks.get(block_hash).cloned())
        }

        fn block_transactions_by_indices(
            &self,
            block_hash: &NulsHash,
            transaction_indices: &[u32],
        ) -> Result<Option<Vec<Vec<u8>>>> {
            self.block_transaction_lookups
                .lock()
                .map_err(|_| {
                    NetworkError::Io("recording block transaction lookup lock poisoned".to_owned())
                })?
                .push((*block_hash, transaction_indices.to_vec()));
            Ok(Some(
                transaction_indices
                    .iter()
                    .map(|index| index.to_le_bytes().to_vec())
                    .collect(),
            ))
        }

        fn receive_pbft_message(
            &self,
            _source_peer: Option<PeerId>,
            message_data: &[u8],
        ) -> Result<()> {
            self.pbft_messages
                .lock()
                .map_err(|_| NetworkError::Io("recording PBFT handler lock poisoned".to_owned()))?
                .push(message_data.to_vec());
            Ok(())
        }
    }

    #[derive(Default)]
    struct AcceptingCompactBlockHandler {
        compact_blocks: Mutex<Vec<CompactBlockMessage>>,
    }

    impl BlockMessageHandler for AcceptingCompactBlockHandler {
        fn receive_block(&self, _block_data: &[u8]) -> Result<()> {
            Ok(())
        }

        fn receive_compact_block(
            &self,
            _source_peer: Option<PeerId>,
            compact_block: &CompactBlockMessage,
        ) -> Result<bool> {
            self.compact_blocks
                .lock()
                .map_err(|_| {
                    NetworkError::Io("accepting compact handler lock poisoned".to_owned())
                })?
                .push(compact_block.clone());
            Ok(true)
        }
    }

    #[derive(Default)]
    struct RecordingTransactionHandler {
        transactions: Mutex<Vec<Vec<u8>>>,
        sources: Mutex<Vec<Option<PeerId>>>,
        known_hashes: Mutex<HashSet<NulsHash>>,
    }

    impl TransactionMessageHandler for RecordingTransactionHandler {
        fn receive_transaction(&self, transaction_data: &[u8]) -> Result<()> {
            self.receive_transaction_from(None, transaction_data)
        }

        fn contains_transaction(&self, tx_hash: &NulsHash) -> Result<bool> {
            self.known_hashes
                .lock()
                .map_err(|_| {
                    NetworkError::Io("recording transaction known hash lock poisoned".to_owned())
                })
                .map(|known| known.contains(tx_hash))
        }

        fn receive_transaction_from(
            &self,
            source_peer: Option<PeerId>,
            transaction_data: &[u8],
        ) -> Result<()> {
            self.transactions
                .lock()
                .map_err(|_| {
                    NetworkError::Io("recording transaction handler lock poisoned".to_owned())
                })?
                .push(transaction_data.to_vec());
            self.sources
                .lock()
                .map_err(|_| {
                    NetworkError::Io(
                        "recording transaction source handler lock poisoned".to_owned(),
                    )
                })?
                .push(source_peer);
            Ok(())
        }
    }

    #[derive(Default)]
    struct RecordingEvidenceHandler {
        evidence: Mutex<Vec<Vec<u8>>>,
        sources: Mutex<Vec<Option<PeerId>>>,
        known_hashes: Mutex<HashSet<NulsHash>>,
        evidence_by_hash: Mutex<HashMap<NulsHash, Vec<u8>>>,
    }

    impl EvidenceMessageHandler for RecordingEvidenceHandler {
        fn receive_evidence(&self, evidence_data: &[u8]) -> Result<()> {
            self.receive_evidence_from(None, evidence_data)
        }

        fn contains_evidence(&self, evidence_hash: &NulsHash) -> Result<bool> {
            self.known_hashes
                .lock()
                .map_err(|_| {
                    NetworkError::Io("recording evidence known hash lock poisoned".to_owned())
                })
                .map(|known| known.contains(evidence_hash))
        }

        fn receive_evidence_from(
            &self,
            source_peer: Option<PeerId>,
            evidence_data: &[u8],
        ) -> Result<()> {
            self.evidence
                .lock()
                .map_err(|_| NetworkError::Io("recording evidence lock poisoned".to_owned()))?
                .push(evidence_data.to_vec());
            self.sources
                .lock()
                .map_err(|_| {
                    NetworkError::Io("recording evidence source lock poisoned".to_owned())
                })?
                .push(source_peer);
            Ok(())
        }

        fn evidence_by_hash(&self, evidence_hash: &NulsHash) -> Result<Option<Vec<u8>>> {
            self.evidence_by_hash
                .lock()
                .map_err(|_| NetworkError::Io("recording evidence lookup lock poisoned".to_owned()))
                .map(|evidence| evidence.get(evidence_hash).cloned())
        }
    }

    #[test]
    fn peer_id_is_sha3_256_of_public_key() {
        let public_key = b"node static public key";
        let expected = NulsHash::digest(public_key).into_bytes();

        assert_eq!(PeerId::from_public_key(public_key).0, expected);
    }

    #[test]
    fn command_header_uses_ff_padding_and_round_trips() {
        let payload = [1, 2, 3, 4];
        let header = MessageHeader::new(MAGIC, "ping", &payload).unwrap();

        assert_eq!(&header.command[..4], b"ping");
        assert!(header.command[4..].iter().all(|byte| *byte == 0xff));
        assert_eq!(header.command_name().unwrap(), "ping");
        assert_eq!(MessageHeader::decode(&header.encode()).unwrap(), header);
    }

    #[test]
    fn codec_round_trips_version_message() {
        let codec = MessageCodec::new(MAGIC);
        let payload = MessagePayload::Version(version_message(7));

        let bytes = codec.encode(&payload).unwrap();
        assert_eq!(bytes.len(), MESSAGE_HEADER_SIZE + 226);
        let header = MessageHeader::decode(&bytes[..MESSAGE_HEADER_SIZE]).unwrap();
        assert_eq!(header.magic_number, MAGIC);
        assert_eq!(header.payload_length, 226);
        assert_eq!(header.command_name().unwrap(), "version");

        let decoded = codec.decode(&bytes).unwrap();
        assert_eq!(decoded.payload, payload);
        assert_eq!(decoded.header, header);
    }

    #[test]
    fn codec_round_trips_opaque_peer_cross_chain_message() {
        let codec = MessageCodec::new(MAGIC);
        let payload = MessagePayload::CrossChain(CrossChainMessage {
            message_data: b"peer-source-finality-envelope".to_vec(),
        });
        let encoded = codec.encode(&payload).unwrap();
        let decoded = codec.decode(&encoded).unwrap();
        assert_eq!(decoded.payload, payload);
        assert_eq!(decoded.header.command_name().unwrap(), "crosschain");
    }

    #[test]
    fn codec_round_trips_addr_with_tcp_and_tor_peers() {
        let codec = MessageCodec::new(MAGIC);
        let payload = MessagePayload::Addr(AddrMessage {
            chain_id: 1,
            addresses: vec![
                public_tcp("1.1.1.1", 8016),
                PeerAddr::tor(onion_host(), 18016).unwrap(),
            ],
        });

        let decoded = codec.decode(&codec.encode(&payload).unwrap()).unwrap();

        assert_eq!(decoded.payload, payload);
    }

    #[test]
    fn codec_round_trips_block_sync_messages() {
        let codec = MessageCodec::new(MAGIC);
        let block_hash = hash(99);
        let messages = vec![
            MessagePayload::GetBlockHeaders(GetBlockHeadersMessage {
                start_height: 10,
                count: 2,
            }),
            MessagePayload::BlockHeaders(BlockHeadersMessage {
                headers: vec![vec![0xde, 0xad, 0xbe, 0xef], vec![0x01, 0x02, 0xff]],
            }),
            MessagePayload::GetBlock(GetBlockMessage { block_hash }),
            MessagePayload::Block(BlockMessage {
                block_data: vec![0x00, 0xff, 0x10, 0x20, 0xfd],
            }),
            MessagePayload::Transaction(TransactionMessage {
                transaction_data: vec![0x11, 0x22, 0xff, 0x33],
            }),
            MessagePayload::TransactionInventory(TransactionInventoryMessage {
                tx_hashes: vec![hash(98), hash(99)],
            }),
            MessagePayload::GetTransaction(GetTransactionMessage {
                tx_hashes: vec![hash(98), hash(99)],
            }),
            MessagePayload::GetTransaction(GetTransactionMessage {
                tx_hashes: Vec::new(),
            }),
            MessagePayload::Evidence(EvidenceMessage {
                evidence_data: vec![0x44, 0x55, 0xff, 0x66],
            }),
            MessagePayload::EvidenceInventory(EvidenceInventoryMessage {
                evidence_hashes: vec![hash(101), hash(102)],
            }),
            MessagePayload::GetEvidence(GetEvidenceMessage {
                evidence_hashes: vec![hash(101), hash(102)],
            }),
            MessagePayload::GetEvidence(GetEvidenceMessage {
                evidence_hashes: Vec::new(),
            }),
            MessagePayload::NewBlockHash(NewBlockHashMessage {
                block_hash: hash(100),
                height: 42,
            }),
            MessagePayload::CompactBlock(CompactBlockMessage {
                block_hash: hash(100),
                height: 42,
                block_header: Vec::new(),
                tx_hashes: vec![hash(2), hash(3)],
                nonce: None,
                short_ids: Vec::new(),
                prefilled_transactions: Vec::new(),
            }),
            MessagePayload::GetBlocks(GetBlocksMessage {
                start_height: 10,
                end_height: 12,
            }),
        ];

        for payload in messages {
            let bytes = codec.encode(&payload).unwrap();
            let header = MessageHeader::decode(&bytes[..MESSAGE_HEADER_SIZE]).unwrap();

            assert_eq!(
                header.command_name().unwrap(),
                payload.message_type().command_name()
            );
            assert!(header.command_name().unwrap().len() <= COMMAND_LENGTH);
            assert_eq!(codec.decode(&bytes).unwrap().payload, payload);
        }
    }

    #[test]
    fn codec_rejects_compact_block_with_too_many_tx_hashes() {
        let mut compact_payload = Vec::new();
        hash(1).encode(&mut compact_payload);
        1234u64.encode(&mut compact_payload);
        write_var_bytes(&mut compact_payload, b"compact-header");
        (MAX_COMPACT_BLOCK_TRANSACTIONS as u32 + 1).encode(&mut compact_payload);
        for seed in 0..=MAX_COMPACT_BLOCK_TRANSACTIONS {
            hash(seed as u8).encode(&mut compact_payload);
        }

        let mut bytes = MessageHeader::new(MAGIC, "compactblock", &compact_payload)
            .unwrap()
            .encode()
            .to_vec();
        bytes.extend_from_slice(&compact_payload);
        let codec = MessageCodec::new(MAGIC);

        assert!(matches!(
            codec.decode(&bytes).unwrap_err(),
            NetworkError::TooManyTransactionInventoryHashes { actual, max } if actual == (MAX_COMPACT_BLOCK_TRANSACTIONS + 1) && max == MAX_COMPACT_BLOCK_TRANSACTIONS
        ));
    }

    #[test]
    fn codec_round_trips_v2_compact_block_and_index_responses() {
        let codec = MessageCodec::new(MAGIC);
        let compact = CompactBlockMessage {
            block_hash: hash(120),
            height: 88,
            block_header: b"compact-v2-header".to_vec(),
            tx_hashes: Vec::new(),
            nonce: Some(0x0102_0304_0506_0708),
            short_ids: vec![0x0000_1234_5678_9abc, 0x0000_abcd_ef01_2345],
            prefilled_transactions: vec![CompactBlockPrefilledTransaction {
                transaction_index: 0,
                transaction_data: vec![0xaa, 0xbb, 0xcc],
            }],
        };
        let request = GetBlockTxsMessage {
            block_hash: compact.block_hash,
            tx_hashes: Vec::new(),
            transaction_indices: vec![2, 5],
        };
        let response = BlockTxsMessage {
            block_hash: compact.block_hash,
            tx_hashes: Vec::new(),
            transaction_indices: vec![2, 5],
            transactions: vec![vec![1, 2], vec![3, 4]],
        };

        for payload in [
            MessagePayload::CompactBlock(compact),
            MessagePayload::GetBlockTxs(request),
            MessagePayload::BlockTxs(response),
        ] {
            let bytes = codec.encode(&payload).unwrap();
            assert_eq!(codec.decode(&bytes).unwrap().payload, payload);
        }
    }

    #[test]
    fn codec_round_trips_ai_model_sync_messages() {
        let codec = MessageCodec::new(MAGIC);
        let ids = vec![[1u8; 32], [2u8; 32]];
        for payload in [
            MessagePayload::AiModelInventory(AiModelInventoryMessage {
                model_ids: ids.clone(),
            }),
            MessagePayload::GetAiModels(GetAiModelsMessage {
                model_ids: ids.clone(),
            }),
            MessagePayload::AiModels(AiModelsMessage {
                models: vec![b"model-record-1".to_vec(), b"model-record-2".to_vec()],
            }),
        ] {
            let bytes = codec.encode(&payload).unwrap();
            assert_eq!(codec.decode(&bytes).unwrap().payload, payload);
        }
    }

    #[test]
    fn codec_accepts_legacy_single_hash_transaction_inventory_payloads() {
        let codec = MessageCodec::new(MAGIC);
        let tx_hash = hash(101);
        let mut payload = Vec::new();
        tx_hash.encode(&mut payload);

        for command in ["txinv", "gettx"] {
            let header = MessageHeader::new(MAGIC, command, &payload).unwrap();
            let mut bytes = Vec::with_capacity(MESSAGE_HEADER_SIZE + payload.len());
            bytes.extend_from_slice(&header.encode());
            bytes.extend_from_slice(&payload);

            match codec.decode(&bytes).unwrap().payload {
                MessagePayload::TransactionInventory(message) => {
                    assert_eq!(command, "txinv");
                    assert_eq!(message.tx_hashes, vec![tx_hash]);
                }
                MessagePayload::GetTransaction(message) => {
                    assert_eq!(command, "gettx");
                    assert_eq!(message.tx_hashes, vec![tx_hash]);
                }
                other => panic!("unexpected legacy inventory payload: {other:?}"),
            }
        }
    }

    #[test]
    fn block_message_payload_is_raw_block_bytes() {
        let codec = MessageCodec::new(MAGIC);
        let block_data = vec![0x80, 0x00, 0xff, 0x7f, 0x01, 0x02];
        let payload = MessagePayload::Block(BlockMessage {
            block_data: block_data.clone(),
        });

        let bytes = codec.encode(&payload).unwrap();

        assert_eq!(&bytes[MESSAGE_HEADER_SIZE..], block_data.as_slice());
        assert_eq!(codec.decode(&bytes).unwrap().payload, payload);
    }

    #[test]
    fn transaction_message_payload_is_raw_transaction_bytes() {
        let codec = MessageCodec::new(MAGIC);
        let transaction_data = vec![0x90, 0x00, 0xff, 0x01, 0x02, 0x03];
        let payload = MessagePayload::Transaction(TransactionMessage {
            transaction_data: transaction_data.clone(),
        });

        let bytes = codec.encode(&payload).unwrap();

        assert_eq!(&bytes[MESSAGE_HEADER_SIZE..], transaction_data.as_slice());
        assert_eq!(codec.decode(&bytes).unwrap().payload, payload);
    }

    #[test]
    fn get_block_headers_uses_compatible_twelve_byte_command_alias() {
        let codec = MessageCodec::new(MAGIC);
        let payload = MessagePayload::GetBlockHeaders(GetBlockHeadersMessage {
            start_height: 1,
            count: 1,
        });

        let bytes = codec.encode(&payload).unwrap();
        let header = MessageHeader::decode(&bytes[..MESSAGE_HEADER_SIZE]).unwrap();

        assert_eq!(header.command_name().unwrap(), "getheaders");
        assert!(header.command[10..].iter().all(|byte| *byte == 0xff));
        assert_eq!(
            MessageType::from_command("getblockheaders").unwrap(),
            MessageType::GetBlockHeaders
        );
        assert_eq!(codec.decode(&bytes).unwrap().payload, payload);
    }

    #[test]
    fn codec_round_trips_snap_sync_messages() {
        let codec = MessageCodec::new(MAGIC);
        let payloads = vec![
            MessagePayload::GetStateRoot(GetStateRootMessage { block_height: 99 }),
            MessagePayload::StateRoot(StateRootMessage {
                block_height: 99,
                root: hash(88),
            }),
            MessagePayload::GetStateMetadata(GetStateMetadataMessage),
            MessagePayload::StateMetadata(StateMetadataMessage {
                latest_height: 120,
                state_size: 5_000,
                chunk_count: 4,
            }),
            MessagePayload::GetStateChunk(GetStateChunkMessage {
                manifest_version: 1,
                snapshot_height: 100,
                snapshot_block_hash: hash(100),
                snapshot_state_root: hash(101),
                manifest_chunk_count: 4,
                manifest_max_chunk_bytes: 4096,
                start_key: b"acct:0001".to_vec(),
                limit: 2,
            }),
            MessagePayload::StateChunk(StateChunkMessage {
                manifest_version: 1,
                snapshot_height: 100,
                snapshot_block_hash: hash(100),
                snapshot_state_root: hash(101),
                manifest_chunk_count: 4,
                manifest_max_chunk_bytes: 4096,
                keys: vec![b"acct:0001".to_vec(), b"acct:0002".to_vec()],
                values: vec![vec![1, 2, 3], vec![4, 5, 6]],
                proof_entries: vec![(b"acct:0001".to_vec(), vec![1, 2, 3])],
                next_key: Some(b"acct:0003".to_vec()),
            }),
        ];

        for payload in payloads {
            let bytes = codec.encode(&payload).unwrap();
            let decoded = codec.decode(&bytes).unwrap();
            assert_eq!(decoded.payload, payload);
        }
    }

    #[test]
    fn codec_rejects_bad_checksum_oversize_and_unknown_command() {
        let codec = MessageCodec::with_max_payload_size(MAGIC, 8);
        let mut bytes = codec
            .encode(&MessagePayload::Ping(PingMessage {
                random_code: 0x1234_5678,
            }))
            .unwrap();
        let last = bytes.last_mut().unwrap();
        *last ^= 0x01;

        assert!(matches!(
            codec.decode(&bytes).unwrap_err(),
            NetworkError::ChecksumMismatch { .. }
        ));

        let oversized = MessageHeader {
            magic_number: MAGIC,
            payload_length: 9,
            command: encode_command("ping").unwrap(),
            checksum: 0,
        }
        .encode();
        assert_eq!(
            codec.decode(&oversized).unwrap_err(),
            NetworkError::PayloadTooLarge { actual: 9, max: 8 }
        );

        let unknown = MessageHeader::new(MAGIC, "unknown", &[]).unwrap().encode();
        assert_eq!(
            MessageCodec::new(MAGIC).decode(&unknown).unwrap_err(),
            NetworkError::UnknownCommand("unknown".to_owned())
        );
    }

    #[test]
    fn codec_rejects_trailing_bytes_and_invalid_command_padding() {
        let codec = MessageCodec::new(MAGIC);
        let mut bytes = codec
            .encode(&MessagePayload::Verack(VerackMessage { ack_code: 1 }))
            .unwrap();
        bytes.push(0);

        assert!(matches!(
            codec.decode(&bytes).unwrap_err(),
            NetworkError::PayloadLengthMismatch { .. }
        ));

        let mut header = MessageHeader::new(MAGIC, "ping", &[]).unwrap().encode();
        header[13] = b'x';
        assert!(matches!(
            MessageHeader::decode(&header).unwrap_err(),
            NetworkError::InvalidCommand(_)
        ));
    }

    #[test]
    fn peer_address_validation_rejects_private_reserved_and_bad_onion_hosts() {
        let private = public_tcp("10.0.0.1", 8016);
        assert_eq!(
            private.validate_routable().unwrap_err(),
            NetworkError::PrivateOrReservedAddress("10.0.0.1:8016".to_owned())
        );

        let documentation_v6 = public_tcp("2001:db8::1", 8016);
        assert!(matches!(
            documentation_v6.validate_routable().unwrap_err(),
            NetworkError::PrivateOrReservedAddress(_)
        ));

        assert!(PeerAddr::tor("short.onion", 8016).is_err());
        PeerAddr::tor(onion_host(), 8016)
            .unwrap()
            .validate_routable()
            .unwrap();
    }

    #[test]
    fn handshake_accepts_valid_peer_and_rejects_chain_identity_and_tor_consensus_errors() {
        let local_peer_id = peer_id(250);
        let genesis_hash = hash(1);
        let validator = HandshakeValidator::new(MAGIC, 1, genesis_hash, local_peer_id);

        let valid = version_message(2);
        let peer = validator.validate_version(&valid).unwrap();
        assert_eq!(peer.id, valid.node_id);
        assert_eq!(peer.score.base_score, 55);

        let mut v1_peer = valid.clone();
        v1_peer.protocol_version = 1;
        assert_eq!(
            validator.validate_version(&v1_peer).unwrap_err(),
            NetworkError::UnsupportedProtocolVersion {
                minimum: DEFAULT_PROTOCOL_VERSION,
                actual: 1,
            }
        );

        let mut wrong_chain = valid.clone();
        wrong_chain.chain_id = 2;
        assert_eq!(
            validator.validate_version(&wrong_chain).unwrap_err(),
            NetworkError::WrongChainId {
                expected: 1,
                actual: 2
            }
        );

        let mut wrong_genesis = valid.clone();
        wrong_genesis.genesis_hash = hash(3);
        assert_eq!(
            validator.validate_version(&wrong_genesis).unwrap_err(),
            NetworkError::GenesisMismatch
        );

        let mut self_handshake = valid.clone();
        self_handshake.node_id = local_peer_id;
        assert_eq!(
            validator.validate_version(&self_handshake).unwrap_err(),
            NetworkError::SelfHandshake
        );

        let mut identity_mismatch = valid.clone();
        identity_mismatch.node_id = peer_id(3);
        assert_eq!(
            validator
                .validate_version_with_peer_id(&identity_mismatch, &peer_id(4))
                .unwrap_err(),
            NetworkError::PeerIdentityMismatch {
                expected: peer_id(4),
                got: peer_id(3)
            }
        );

        let mut tor_consensus = valid.clone();
        tor_consensus.addr_me = PeerAddr::tor(onion_host(), 8016).unwrap();
        tor_consensus.supports_consensus = true;
        assert_eq!(
            validator.validate_version(&tor_consensus).unwrap_err(),
            NetworkError::TorOnlyConsensusPeer
        );
    }

    #[test]
    fn peer_book_enforces_routable_addresses_tor_consensus_rule_and_source_quota() {
        let source = peer_id(99);
        let mut book = PeerBook::new(1);

        assert!(book
            .add_peer(Some(source), peer_info(1, public_tcp("1.1.1.1", 8016)))
            .unwrap());
        assert_eq!(book.len(), 1);
        assert_eq!(book.peers_by_transport(TransportType::Tcp).len(), 1);

        assert_eq!(
            book.add_peer(Some(source), peer_info(2, public_tcp("8.8.8.8", 8016)))
                .unwrap_err(),
            NetworkError::AddressSourceQuotaExceeded {
                source_peer: source,
                max: 1
            }
        );

        assert!(matches!(
            book.add_peer(None, peer_info(3, public_tcp("10.0.0.1", 8016)))
                .unwrap_err(),
            NetworkError::PrivateOrReservedAddress(_)
        ));

        let mut tor_peer = peer_info(4, PeerAddr::tor(onion_host(), 18016).unwrap());
        tor_peer.supports_consensus = true;
        assert_eq!(
            book.add_peer(None, tor_peer).unwrap_err(),
            NetworkError::TorOnlyConsensusPeer
        );

        assert!(book
            .add_peer(
                None,
                peer_info(5, PeerAddr::tor(onion_host(), 18016).unwrap())
            )
            .unwrap());
        assert_eq!(book.peers_by_transport(TransportType::Tor).len(), 1);
    }

    #[test]
    fn peer_book_preserves_reachable_addr_on_duplicate_inbound_peer() {
        let mut book = PeerBook::new(10);
        let peer_id = peer_id(6);
        let mut outbound_peer = peer_info(6, public_tcp("1.1.1.1", 8016));
        let reachable_addr: SocketAddr = "127.0.0.1:18016".parse().unwrap();
        outbound_peer.reachable_addr = Some(reachable_addr);
        assert!(book.add_peer(None, outbound_peer).unwrap());

        let inbound_peer = peer_info(6, public_tcp("1.1.1.1", 8016));
        assert!(!book.add_peer(None, inbound_peer).unwrap());

        assert_eq!(
            book.get(&peer_id).unwrap().reachable_addr,
            Some(reachable_addr)
        );
    }

    #[test]
    fn peer_book_capacity_bounds_rotating_inbound_ids_and_preserves_established_peer() {
        let mut book = PeerBook::new_with_capacity(10, 3);
        let established_id = peer_id(1);
        let mut established = peer_info(1, public_tcp("1.1.1.1", 8016));
        established.reachable_addr = Some("127.0.0.1:18016".parse().unwrap());
        established.score.update_latency(20);
        established.score.update_reliability(0.99);
        assert!(book.add_peer(None, established.clone()).unwrap());

        for seed in 2..=100 {
            match book.add_peer(None, peer_info(seed, public_tcp("8.8.8.8", 8016))) {
                Ok(_) | Err(NetworkError::PeerBookFull { max: 3 }) => {}
                unexpected => panic!("unexpected peer-book insertion result: {unexpected:?}"),
            }
            assert!(book.len() <= 3, "peer book exceeded its global capacity");
        }

        assert_eq!(book.len(), 3);
        assert!(
            book.get(&established_id).is_some(),
            "rotating untrusted inbound identities displaced an established reachable peer"
        );

        let retained_ids = book
            .all()
            .into_iter()
            .map(|peer| peer.id)
            .collect::<HashSet<_>>();
        let mut reverse_order_book = PeerBook::new_with_capacity(10, 3);
        assert!(reverse_order_book.add_peer(None, established).unwrap());
        for seed in (2..=100).rev() {
            match reverse_order_book.add_peer(None, peer_info(seed, public_tcp("8.8.8.8", 8016))) {
                Ok(_) | Err(NetworkError::PeerBookFull { max: 3 }) => {}
                unexpected => panic!("unexpected peer-book insertion result: {unexpected:?}"),
            }
        }
        assert_eq!(
            reverse_order_book
                .all()
                .into_iter()
                .map(|peer| peer.id)
                .collect::<HashSet<_>>(),
            retained_ids,
            "capacity eviction must be independent of insertion order"
        );
    }

    #[test]
    fn peer_book_removal_releases_source_quota() {
        let source = peer_id(99);
        let mut book = PeerBook::new_with_capacity(1, 2);
        let first_id = peer_id(1);

        assert!(book
            .add_peer(Some(source), peer_info(1, public_tcp("1.1.1.1", 8016)))
            .unwrap());
        assert!(book.remove(&first_id).is_some());
        assert!(book
            .add_peer(Some(source), peer_info(2, public_tcp("8.8.8.8", 8016)))
            .unwrap());
    }

    #[test]
    fn address_book_filters_pollution_and_scores_valid_addresses() {
        let source = peer_id(12);
        let mut book = AddressBook::new(1, 10);
        let addr = public_tcp("8.8.4.4", 8016);

        assert!(book.add(source, 1, addr.clone()).unwrap());
        assert!(!book.add(source, 1, addr.clone()).unwrap());
        assert_eq!(book.len(), 1);

        assert_eq!(
            book.add(source, 1, public_tcp("1.1.1.1", 8016))
                .unwrap_err(),
            NetworkError::AddressSourceQuotaExceeded {
                source_peer: source,
                max: 1
            }
        );
        assert!(matches!(
            book.add(peer_id(13), 1, public_tcp("127.0.0.1", 8016))
                .unwrap_err(),
            NetworkError::PrivateOrReservedAddress(_)
        ));

        assert_eq!(book.record_valid(&addr), Some(2));
        assert_eq!(book.mark_failure(&addr), Some(1));
        assert_eq!(book.addresses(1, Some(TransportType::Tcp)), vec![addr]);
    }

    #[test]
    fn peer_score_updates_dimensions_and_thresholds() {
        let mut score = PeerScore::new();
        score.update_latency(30);
        score.update_reliability(0.99);
        score.record_event(ScoringEvent::ValidBlock);
        score.record_event(ScoringEvent::HandshakeSuccess);

        assert!(score.is_preferred());
        assert_eq!(score.total(), 100);

        for _ in 0..5 {
            score.record_event(ScoringEvent::ProtocolViolation);
            score.record_event(ScoringEvent::RateLimitViolation);
        }
        score.update_reliability(0.10);
        score.update_latency(5_000);

        assert!(score.should_disconnect());

        let mut bad_score = PeerScore::new();
        bad_score.update_latency(5_000);
        bad_score.update_reliability(0.10);
        for _ in 0..3 {
            bad_score.record_event(ScoringEvent::ProtocolViolation);
        }
        assert!(bad_score.should_ban());
    }

    #[test]
    fn inbound_ip_admission_limiter_enforces_concurrency_rate_and_refill() {
        let limits = InboundIpAdmissionLimits {
            max_tracked_ips: 4,
            max_concurrent_per_ip: 1,
            token_capacity: 2,
            token_refill_interval: Duration::from_secs(1),
        };
        let mut limiter = InboundIpAdmissionLimiter::new(limits);
        let ip: IpAddr = "198.51.100.10".parse().unwrap();
        let start = Duration::ZERO;

        limiter.try_acquire(ip, start).unwrap();
        assert_eq!(
            limiter.try_acquire(ip, start).unwrap_err(),
            InboundIpAdmissionRejection::ConcurrentLimit { max: 1 }
        );
        limiter.release(ip, start);
        limiter.try_acquire(ip, start).unwrap();
        limiter.release(ip, start);
        assert_eq!(
            limiter.try_acquire(ip, start).unwrap_err(),
            InboundIpAdmissionRejection::RateLimit
        );

        limiter
            .try_acquire(ip, start + Duration::from_secs(1))
            .unwrap();
        limiter.release(ip, start + Duration::from_secs(1));
    }

    #[test]
    fn inbound_ipv6_admission_keys_share_a_64_and_isolate_other_prefixes() {
        let limits = InboundIpAdmissionLimits {
            max_tracked_ips: 4,
            max_concurrent_per_ip: 1,
            token_capacity: 2,
            token_refill_interval: Duration::from_secs(60),
        };
        let mut limiter = InboundIpAdmissionLimiter::new(limits);
        let first: IpAddr = "2001:db8:abcd:1234::1".parse().unwrap();
        let rotated: IpAddr = "2001:db8:abcd:1234:ffff:eeee:dddd:cccc".parse().unwrap();
        let different_prefix: IpAddr = "2001:db8:abcd:1235::1".parse().unwrap();

        limiter.try_acquire(first, Duration::ZERO).unwrap();
        assert_eq!(
            limiter.try_acquire(rotated, Duration::ZERO).unwrap_err(),
            InboundIpAdmissionRejection::ConcurrentLimit { max: 1 }
        );
        limiter
            .try_acquire(different_prefix, Duration::ZERO)
            .unwrap();
        assert_eq!(limiter.tracked_ip_count(), 2);
        limiter.release(first, Duration::ZERO);
        limiter.release(different_prefix, Duration::ZERO);

        limiter.try_acquire(rotated, Duration::ZERO).unwrap();
        limiter.release(rotated, Duration::ZERO);
        assert_eq!(
            limiter.try_acquire(first, Duration::ZERO).unwrap_err(),
            InboundIpAdmissionRejection::RateLimit
        );

        let mut mapped_limiter = InboundIpAdmissionLimiter::new(limits);
        let ipv4: IpAddr = "198.51.100.10".parse().unwrap();
        let mapped: IpAddr = "::ffff:198.51.100.10".parse().unwrap();
        mapped_limiter.try_acquire(ipv4, Duration::ZERO).unwrap();
        assert_eq!(
            mapped_limiter
                .try_acquire(mapped, Duration::ZERO)
                .unwrap_err(),
            InboundIpAdmissionRejection::ConcurrentLimit { max: 1 }
        );
        mapped_limiter
            .try_acquire("198.51.100.11".parse().unwrap(), Duration::ZERO)
            .unwrap();
        assert_eq!(mapped_limiter.tracked_ip_count(), 2);
    }

    #[test]
    fn inbound_ipv6_prefix_rotation_keeps_tracking_bounded_and_deterministic() {
        let limits = InboundIpAdmissionLimits {
            max_tracked_ips: 2,
            max_concurrent_per_ip: 1,
            token_capacity: 2,
            token_refill_interval: Duration::from_secs(60),
        };
        let mut limiter = InboundIpAdmissionLimiter::new(limits);
        let first: IpAddr = "2001:db8:0:1::1".parse().unwrap();
        let second: IpAddr = "2001:db8:0:2::1".parse().unwrap();
        let third: IpAddr = "2001:db8:0:3::1".parse().unwrap();

        for ip in [first, second] {
            limiter.try_acquire(ip, Duration::ZERO).unwrap();
            limiter.release(ip, Duration::ZERO);
        }
        limiter.try_acquire(third, Duration::from_secs(1)).unwrap();
        limiter.release(third, Duration::from_secs(1));
        assert!(!limiter.is_tracking(first));
        assert!(limiter.is_tracking(second));
        assert!(limiter.is_tracking(third));

        for prefix in 4..=100 {
            let first_address = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, prefix, 0, 0, 0, 1));
            let rotated_address = IpAddr::V6(Ipv6Addr::new(
                0x2001, 0x0db8, 0, prefix, 0xffff, 0xeeee, 0xdddd, 0xcccc,
            ));
            let now = Duration::from_secs(prefix as u64);
            limiter.try_acquire(first_address, now).unwrap();
            limiter.release(first_address, now);
            limiter.try_acquire(rotated_address, now).unwrap();
            limiter.release(rotated_address, now);
            assert!(limiter.tracked_ip_count() <= limits.max_tracked_ips);
        }
    }

    #[test]
    fn inbound_ip_admission_limiter_bounds_and_deterministically_evicts_tracking() {
        let limits = InboundIpAdmissionLimits {
            max_tracked_ips: 2,
            max_concurrent_per_ip: 1,
            token_capacity: 2,
            token_refill_interval: Duration::from_secs(60),
        };
        let mut limiter = InboundIpAdmissionLimiter::new(limits);
        let first: IpAddr = "198.51.100.1".parse().unwrap();
        let second: IpAddr = "198.51.100.2".parse().unwrap();
        let third: IpAddr = "198.51.100.3".parse().unwrap();

        for ip in [first, second] {
            limiter.try_acquire(ip, Duration::ZERO).unwrap();
            limiter.release(ip, Duration::ZERO);
        }
        limiter.try_acquire(third, Duration::from_secs(1)).unwrap();
        limiter.release(third, Duration::from_secs(1));
        assert_eq!(limiter.tracked_ip_count(), 2);
        assert!(!limiter.is_tracking(first));
        assert!(limiter.is_tracking(second));
        assert!(limiter.is_tracking(third));

        for suffix in 4..=100 {
            let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, suffix));
            let now = Duration::from_secs(suffix as u64);
            limiter.try_acquire(ip, now).unwrap();
            limiter.release(ip, now);
            assert!(limiter.tracked_ip_count() <= limits.max_tracked_ips);
        }

        let mut active_limiter = InboundIpAdmissionLimiter::new(limits);
        active_limiter.try_acquire(first, Duration::ZERO).unwrap();
        active_limiter.try_acquire(second, Duration::ZERO).unwrap();
        assert_eq!(
            active_limiter
                .try_acquire(third, Duration::ZERO)
                .unwrap_err(),
            InboundIpAdmissionRejection::TrackingCapacity { max: 2 }
        );
        assert_eq!(active_limiter.tracked_ip_count(), 2);
    }

    #[test]
    fn inbound_connection_permit_releases_global_and_per_ip_slots() {
        let active_connections = Arc::new(AtomicUsize::new(0));
        let ip_limiter = Arc::new(Mutex::new(InboundIpAdmissionLimiter::new(
            InboundIpAdmissionLimits {
                max_tracked_ips: 2,
                max_concurrent_per_ip: 1,
                token_capacity: 2,
                token_refill_interval: Duration::from_secs(1),
            },
        )));
        let remote_ip: IpAddr = "198.51.100.20".parse().unwrap();
        let clock_origin = Instant::now();

        let permit = InboundConnectionPermit::try_acquire(
            &active_connections,
            &ip_limiter,
            remote_ip,
            clock_origin,
        )
        .unwrap();
        assert_eq!(active_connections.load(Ordering::Acquire), 1);
        assert!(InboundConnectionPermit::try_acquire(
            &active_connections,
            &ip_limiter,
            remote_ip,
            clock_origin,
        )
        .is_none());
        assert_eq!(
            active_connections.load(Ordering::Acquire),
            1,
            "a rejected per-IP admission leaked its temporary global slot"
        );

        drop(permit);
        assert_eq!(active_connections.load(Ordering::Acquire), 0);
        assert_eq!(
            ip_limiter
                .lock()
                .unwrap()
                .entries
                .get(&remote_ip)
                .unwrap()
                .active_connections,
            0
        );
    }

    #[test]
    fn runtime_peer_stream_releases_outbound_live_connection_metric() {
        let active_connections = Arc::new(AtomicUsize::new(0));
        let stream = RuntimePeerStream::outbound(
            Box::new(std::io::Cursor::new(Vec::<u8>::new())) as Box<dyn RuntimePeerIo>,
            Arc::clone(&active_connections),
        );
        assert_eq!(active_connections.load(Ordering::Acquire), 1);
        drop(stream);
        assert_eq!(active_connections.load(Ordering::Acquire), 0);
    }

    #[test]
    fn runtime_nodes_start_and_exchange_ping_pong() {
        let chain_id = 9;
        let genesis_hash = hash(199);

        let mut node_a = NodeRuntime::start(NodeRuntimeConfig {
            magic_number: MAGIC,
            chain_id,
            genesis_hash,
            node_id: peer_id(1),
            protocol_version: DEFAULT_PROTOCOL_VERSION,
            best_height: 100,
            best_hash: hash(10),
            advertised_addr: public_tcp("8.8.8.8", 18016),
            supports_consensus: true,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            max_addresses_per_source: MAX_ADDR_RESPONSE,
            snap_sync_provider: None,
            block_message_handler: None,
            transaction_message_handler: None,
            evidence_message_handler: None,
        })
        .unwrap();
        let mut node_b = NodeRuntime::start(NodeRuntimeConfig {
            magic_number: MAGIC,
            chain_id,
            genesis_hash,
            node_id: peer_id(2),
            protocol_version: DEFAULT_PROTOCOL_VERSION,
            best_height: 120,
            best_hash: hash(11),
            advertised_addr: public_tcp("1.1.1.1", 18017),
            supports_consensus: false,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            max_addresses_per_source: MAX_ADDR_RESPONSE,
            snap_sync_provider: None,
            block_message_handler: None,
            transaction_message_handler: None,
            evidence_message_handler: None,
        })
        .unwrap();

        std::thread::sleep(Duration::from_millis(50));

        let peer_b = node_a
            .connect_and_ping(node_b.local_addr(), 0xdead_beef)
            .unwrap();
        assert_eq!(peer_b.id, peer_id(2));
        assert_eq!(peer_b.addr, public_tcp("1.1.1.1", 18017));

        std::thread::sleep(Duration::from_millis(50));
        let stats_a = node_a.transport_stats();
        let stats_b = node_b.transport_stats();
        assert_eq!(stats_a.active_connection_count, 0);
        assert_eq!(stats_b.active_connection_count, 0);
        assert_eq!(
            stats_a.inbound_active_connection_count, 0,
            "completed one-shot outbound probes must not look like live peers"
        );

        let peers_a = node_a.known_peers().unwrap();
        let peers_b = node_b.known_peers().unwrap();
        assert!(peers_a.iter().any(|peer| peer.id == peer_id(2)));
        assert!(peers_b.iter().any(|peer| peer.id == peer_id(1)));
        let reachable_a = node_a.client().reachable_peer_infos().unwrap();
        assert_eq!(reachable_a.len(), 1);
        assert_eq!(reachable_a[0].id, peer_id(2));
        assert_eq!(reachable_a[0].reachable_addr, Some(node_b.local_addr()));
        assert_eq!(reachable_a[0].score.total(), 56);

        let updated_b_hash = hash(99);
        node_b.update_chain_tip(150, updated_b_hash).unwrap();
        let updated_peer_b = node_a
            .connect_and_ping(node_b.local_addr(), 0xdead_beef + 1)
            .unwrap();
        assert_eq!(updated_peer_b.best_height, 150);
        assert_eq!(updated_peer_b.best_hash, updated_b_hash);
        let rescored_a = node_a.client().reachable_peer_infos().unwrap();
        assert_eq!(rescored_a[0].best_height, 150);
        assert_eq!(rescored_a[0].best_hash, updated_b_hash);
        assert_eq!(
            rescored_a[0].score.total(),
            57,
            "repeated handshakes must preserve and update the existing peer score"
        );

        node_a.stop().unwrap();
        node_b.stop().unwrap();
    }

    #[test]
    fn runtime_exempts_loopback_from_per_ip_concurrency_and_releases_on_disconnect() {
        let chain_id = 9;
        let genesis_hash = hash(197);
        let mut requester = NodeRuntime::start(NodeRuntimeConfig {
            magic_number: MAGIC,
            chain_id,
            genesis_hash,
            node_id: peer_id(3),
            protocol_version: DEFAULT_PROTOCOL_VERSION,
            best_height: 1,
            best_hash: hash(20),
            advertised_addr: public_tcp("8.8.4.4", 18018),
            supports_consensus: true,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            max_addresses_per_source: MAX_ADDR_RESPONSE,
            snap_sync_provider: None,
            block_message_handler: None,
            transaction_message_handler: None,
            evidence_message_handler: None,
        })
        .unwrap();
        let mut server = NodeRuntime::start(NodeRuntimeConfig {
            magic_number: MAGIC,
            chain_id,
            genesis_hash,
            node_id: peer_id(4),
            protocol_version: DEFAULT_PROTOCOL_VERSION,
            best_height: 1,
            best_hash: hash(21),
            advertised_addr: public_tcp("1.1.1.1", 18019),
            supports_consensus: false,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            max_addresses_per_source: MAX_ADDR_RESPONSE,
            snap_sync_provider: None,
            block_message_handler: None,
            transaction_message_handler: None,
            evidence_message_handler: None,
        })
        .unwrap();

        let mut held_connections = Vec::new();
        for _ in 0..MAX_INBOUND_CONNECTIONS_PER_IP {
            let (stream, codec, _) = requester
                .client()
                .connect_handshaked_stream(server.local_addr())
                .unwrap();
            held_connections.push((stream, codec));
        }
        // Local multi-node validator clusters share 127.0.0.1.  They bypass
        // the untrusted-peer per-IP cap while retaining the global cap.
        let (overflow_stream, overflow_codec, _) = requester
            .client()
            .connect_handshaked_stream(server.local_addr())
            .expect("loopback is exempt from the per-IP concurrency cap");
        held_connections.push((overflow_stream, overflow_codec));

        let (mut released_stream, released_codec) = held_connections.pop().unwrap();
        write_message(
            &mut released_stream,
            &released_codec,
            &MessagePayload::Bye(ByeMessage { bye_code: 0 }),
        )
        .unwrap();
        drop(released_stream);

        let deadline = SystemTime::now() + Duration::from_secs(2);
        let replacement = loop {
            match requester
                .client()
                .connect_handshaked_stream(server.local_addr())
            {
                Ok(connection) => break connection,
                Err(_) if SystemTime::now() < deadline => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("per-IP connection slot was not released: {error}"),
            }
        };
        held_connections.push((replacement.0, replacement.1));

        drop(held_connections);
        requester.stop().unwrap();
        server.stop().unwrap();
    }

    #[test]
    fn loopback_runtime_discovers_and_connects_announced_peer_addresses() {
        let chain_id = 9;
        let genesis_hash = hash(198);
        let seed_port = reserve_port();
        let peer_port = reserve_port();
        let client_port = reserve_port();

        let mut seed = NodeRuntime::start(NodeRuntimeConfig {
            magic_number: MAGIC,
            chain_id,
            genesis_hash,
            node_id: peer_id(21),
            protocol_version: DEFAULT_PROTOCOL_VERSION,
            best_height: 1,
            best_hash: hash(21),
            advertised_addr: public_tcp("127.0.0.1", seed_port),
            supports_consensus: false,
            bind_addr: SocketAddr::from(([127, 0, 0, 1], seed_port)),
            max_addresses_per_source: MAX_ADDR_RESPONSE,
            snap_sync_provider: None,
            block_message_handler: None,
            transaction_message_handler: None,
            evidence_message_handler: None,
        })
        .unwrap();
        let mut peer = NodeRuntime::start(NodeRuntimeConfig {
            magic_number: MAGIC,
            chain_id,
            genesis_hash,
            node_id: peer_id(22),
            protocol_version: DEFAULT_PROTOCOL_VERSION,
            best_height: 1,
            best_hash: hash(22),
            advertised_addr: public_tcp("127.0.0.1", peer_port),
            supports_consensus: false,
            bind_addr: SocketAddr::from(([127, 0, 0, 1], peer_port)),
            max_addresses_per_source: MAX_ADDR_RESPONSE,
            snap_sync_provider: None,
            block_message_handler: None,
            transaction_message_handler: None,
            evidence_message_handler: None,
        })
        .unwrap();
        let mut client = NodeRuntime::start(NodeRuntimeConfig {
            magic_number: MAGIC,
            chain_id,
            genesis_hash,
            node_id: peer_id(23),
            protocol_version: DEFAULT_PROTOCOL_VERSION,
            best_height: 1,
            best_hash: hash(23),
            advertised_addr: public_tcp("127.0.0.1", client_port),
            supports_consensus: false,
            bind_addr: SocketAddr::from(([127, 0, 0, 1], client_port)),
            max_addresses_per_source: MAX_ADDR_RESPONSE,
            snap_sync_provider: None,
            block_message_handler: None,
            transaction_message_handler: None,
            evidence_message_handler: None,
        })
        .unwrap();

        peer.connect_and_ping(seed.local_addr(), 0x1100).unwrap();
        let addresses = client
            .request_peer_addresses(seed.local_addr(), chain_id)
            .unwrap();
        let peer_socket = SocketAddr::from(([127, 0, 0, 1], peer_port));
        assert!(addresses
            .iter()
            .filter_map(PeerAddr::socket_addr)
            .any(|addr| addr == peer_socket));

        client.connect_and_ping(peer_socket, 0x2200).unwrap();
        assert!(client
            .reachable_peer_addrs()
            .unwrap()
            .contains(&peer_socket));

        client.stop().unwrap();
        peer.stop().unwrap();
        seed.stop().unwrap();
    }

    #[test]
    fn runtime_nodes_send_raw_block_and_pbft_messages_to_inbound_handler() {
        let chain_id = 9;
        let genesis_hash = hash(200);
        let handler = Arc::new(RecordingBlockHandler::default());

        let mut sender = NodeRuntime::start(NodeRuntimeConfig {
            magic_number: MAGIC,
            chain_id,
            genesis_hash,
            node_id: peer_id(11),
            protocol_version: DEFAULT_PROTOCOL_VERSION,
            best_height: 1,
            best_hash: hash(31),
            advertised_addr: public_tcp("8.8.4.4", 18020),
            supports_consensus: true,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            max_addresses_per_source: MAX_ADDR_RESPONSE,
            snap_sync_provider: None,
            block_message_handler: None,
            transaction_message_handler: None,
            evidence_message_handler: None,
        })
        .unwrap();
        let mut receiver = NodeRuntime::start(NodeRuntimeConfig {
            magic_number: MAGIC,
            chain_id,
            genesis_hash,
            node_id: peer_id(12),
            protocol_version: DEFAULT_PROTOCOL_VERSION,
            best_height: 0,
            best_hash: NulsHash::default(),
            advertised_addr: public_tcp("1.0.0.1", 18021),
            supports_consensus: false,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            max_addresses_per_source: MAX_ADDR_RESPONSE,
            snap_sync_provider: None,
            block_message_handler: Some(handler.clone()),
            transaction_message_handler: None,
            evidence_message_handler: None,
        })
        .unwrap();

        let block_data = vec![0x80, 0x00, 0x10, 0x20, 0xff];
        sender
            .send_block(receiver.local_addr(), block_data.clone())
            .unwrap();

        let start = SystemTime::now();
        loop {
            let received = handler.blocks.lock().unwrap().clone();
            if received == vec![block_data.clone()] {
                break;
            }
            if SystemTime::now().duration_since(start).unwrap_or_default() > Duration::from_secs(2)
            {
                panic!("receiver did not record raw block message");
            }
            thread::sleep(Duration::from_millis(10));
        }

        let pbft_message = vec![0x50, 0x42, 0x46, 0x54];
        sender
            .send_pbft_message(receiver.local_addr(), pbft_message.clone())
            .unwrap();
        let start = SystemTime::now();
        loop {
            let received = handler.pbft_messages.lock().unwrap().clone();
            if received == vec![pbft_message.clone()] {
                break;
            }
            if SystemTime::now().duration_since(start).unwrap_or_default() > Duration::from_secs(2)
            {
                panic!("receiver did not record PBFT message");
            }
            thread::sleep(Duration::from_millis(10));
        }

        sender.stop().unwrap();
        receiver.stop().unwrap();
    }

    #[test]
    fn runtime_nodes_request_raw_block_for_unknown_block_announcements() {
        let chain_id = 9;
        let genesis_hash = hash(200);
        let block_hash = hash(202);
        let block_data = vec![0x82, 0x20, 0x10, 0xff];
        let handler = Arc::new(RecordingBlockHandler::default());

        let mut sender = NodeRuntime::start(NodeRuntimeConfig {
            magic_number: MAGIC,
            chain_id,
            genesis_hash,
            node_id: peer_id(11),
            protocol_version: DEFAULT_PROTOCOL_VERSION,
            best_height: 1,
            best_hash: hash(31),
            advertised_addr: public_tcp("8.8.4.4", 18120),
            supports_consensus: true,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            max_addresses_per_source: MAX_ADDR_RESPONSE,
            snap_sync_provider: None,
            block_message_handler: None,
            transaction_message_handler: None,
            evidence_message_handler: None,
        })
        .unwrap();
        let mut receiver = NodeRuntime::start(NodeRuntimeConfig {
            magic_number: MAGIC,
            chain_id,
            genesis_hash,
            node_id: peer_id(12),
            protocol_version: DEFAULT_PROTOCOL_VERSION,
            best_height: 0,
            best_hash: NulsHash::default(),
            advertised_addr: public_tcp("1.0.0.1", 18121),
            supports_consensus: false,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            max_addresses_per_source: MAX_ADDR_RESPONSE,
            snap_sync_provider: None,
            block_message_handler: Some(handler.clone()),
            transaction_message_handler: None,
            evidence_message_handler: None,
        })
        .unwrap();

        sender
            .send_compact_block(
                receiver.local_addr(),
                CompactBlockMessage {
                    block_hash,
                    height: 42,
                    block_header: Vec::new(),
                    tx_hashes: vec![hash(2), hash(3)],
                    nonce: None,
                    short_ids: Vec::new(),
                    prefilled_transactions: Vec::new(),
                },
                block_data.clone(),
            )
            .unwrap();

        let start = SystemTime::now();
        loop {
            let received = handler.blocks.lock().unwrap().clone();
            if received == vec![block_data.clone()] {
                break;
            }
            if SystemTime::now().duration_since(start).unwrap_or_default() > Duration::from_secs(2)
            {
                panic!("receiver did not request raw block after compact announcement");
            }
            thread::sleep(Duration::from_millis(10));
        }

        let announced_hash = hash(203);
        let announced_block_data = vec![0x83, 0x20, 0x10, 0xff];
        sender
            .send_new_block_hash(
                receiver.local_addr(),
                announced_hash,
                43,
                announced_block_data.clone(),
            )
            .unwrap();
        let start = SystemTime::now();
        loop {
            let received = handler.blocks.lock().unwrap().clone();
            if received == vec![block_data.clone(), announced_block_data.clone()] {
                break;
            }
            if SystemTime::now().duration_since(start).unwrap_or_default() > Duration::from_secs(2)
            {
                panic!("receiver did not request raw block after new block hash announcement");
            }
            thread::sleep(Duration::from_millis(10));
        }

        sender.stop().unwrap();
        receiver.stop().unwrap();
    }

    #[test]
    fn runtime_nodes_acknowledge_successful_compact_block_reconstruction() {
        let chain_id = 9;
        let genesis_hash = hash(203);
        let handler = Arc::new(AcceptingCompactBlockHandler::default());
        let compact = CompactBlockMessage {
            block_hash: hash(204),
            height: 42,
            block_header: vec![0x42],
            tx_hashes: Vec::new(),
            nonce: Some(7),
            short_ids: vec![1],
            prefilled_transactions: Vec::new(),
        };

        let mut sender = NodeRuntime::start(NodeRuntimeConfig {
            magic_number: MAGIC,
            chain_id,
            genesis_hash,
            node_id: peer_id(13),
            protocol_version: DEFAULT_PROTOCOL_VERSION,
            best_height: 1,
            best_hash: hash(31),
            advertised_addr: public_tcp("8.8.4.4", 18122),
            supports_consensus: true,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            max_addresses_per_source: MAX_ADDR_RESPONSE,
            snap_sync_provider: None,
            block_message_handler: None,
            transaction_message_handler: None,
            evidence_message_handler: None,
        })
        .unwrap();
        let mut receiver = NodeRuntime::start(NodeRuntimeConfig {
            magic_number: MAGIC,
            chain_id,
            genesis_hash,
            node_id: peer_id(14),
            protocol_version: DEFAULT_PROTOCOL_VERSION,
            best_height: 0,
            best_hash: NulsHash::default(),
            advertised_addr: public_tcp("1.0.0.1", 18123),
            supports_consensus: false,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            max_addresses_per_source: MAX_ADDR_RESPONSE,
            snap_sync_provider: None,
            block_message_handler: Some(handler.clone()),
            transaction_message_handler: None,
            evidence_message_handler: None,
        })
        .unwrap();

        sender
            .send_compact_block(receiver.local_addr(), compact.clone(), Vec::new())
            .unwrap();
        assert_eq!(
            handler.compact_blocks.lock().unwrap().as_slice(),
            &[compact]
        );

        sender.stop().unwrap();
        receiver.stop().unwrap();
    }

    #[test]
    fn runtime_nodes_serve_requested_raw_block_by_hash() {
        let chain_id = 9;
        let genesis_hash = hash(201);
        let handler = Arc::new(RecordingBlockHandler::default());
        let block_hash = hash(202);
        let block_data = vec![0x82, 0x20, 0x10, 0xff];
        handler
            .blocks_by_hash
            .lock()
            .unwrap()
            .insert(block_hash, block_data.clone());

        let mut requester = NodeRuntime::start(NodeRuntimeConfig {
            magic_number: MAGIC,
            chain_id,
            genesis_hash,
            node_id: peer_id(13),
            protocol_version: DEFAULT_PROTOCOL_VERSION,
            best_height: 1,
            best_hash: hash(32),
            advertised_addr: public_tcp("8.8.4.4", 18022),
            supports_consensus: true,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            max_addresses_per_source: MAX_ADDR_RESPONSE,
            snap_sync_provider: None,
            block_message_handler: None,
            transaction_message_handler: None,
            evidence_message_handler: None,
        })
        .unwrap();
        let mut server = NodeRuntime::start(NodeRuntimeConfig {
            magic_number: MAGIC,
            chain_id,
            genesis_hash,
            node_id: peer_id(14),
            protocol_version: DEFAULT_PROTOCOL_VERSION,
            best_height: 1,
            best_hash: block_hash,
            advertised_addr: public_tcp("1.0.0.1", 18023),
            supports_consensus: false,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            max_addresses_per_source: MAX_ADDR_RESPONSE,
            snap_sync_provider: None,
            block_message_handler: Some(handler),
            transaction_message_handler: None,
            evidence_message_handler: None,
        })
        .unwrap();

        assert_eq!(
            requester
                .request_block(server.local_addr(), block_hash)
                .unwrap(),
            block_data
        );

        requester.stop().unwrap();
        server.stop().unwrap();
    }

    #[test]
    fn block_service_budget_reports_stable_limit_errors() {
        let mut budget = InboundBlockServiceBudget::new(1, 4);

        budget.charge_read_request().unwrap();
        assert_eq!(
            budget.charge_read_request().unwrap_err(),
            NetworkError::BlockReadRequestBudgetExceeded { max: 1 }
        );
        budget.charge_response_bytes(4).unwrap();
        assert_eq!(
            budget.charge_response_bytes(1).unwrap_err(),
            NetworkError::BlockResponseByteBudgetExceeded {
                attempted: 5,
                max: 4
            }
        );
    }

    #[test]
    fn runtime_block_service_budget_stops_lookups_and_large_responses() {
        let chain_id = 9;
        let genesis_hash = hash(211);
        let block_hash = hash(212);
        let handler = Arc::new(RecordingBlockHandler::default());
        handler
            .blocks_by_hash
            .lock()
            .unwrap()
            .insert(block_hash, vec![0x42]);

        let mut requester = NodeRuntime::start(NodeRuntimeConfig {
            magic_number: MAGIC,
            chain_id,
            genesis_hash,
            node_id: peer_id(21),
            protocol_version: DEFAULT_PROTOCOL_VERSION,
            best_height: 1,
            best_hash: hash(31),
            advertised_addr: public_tcp("8.8.4.4", 18024),
            supports_consensus: true,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            max_addresses_per_source: MAX_ADDR_RESPONSE,
            snap_sync_provider: None,
            block_message_handler: None,
            transaction_message_handler: None,
            evidence_message_handler: None,
        })
        .unwrap();
        let mut server = NodeRuntime::start(NodeRuntimeConfig {
            magic_number: MAGIC,
            chain_id,
            genesis_hash,
            node_id: peer_id(22),
            protocol_version: DEFAULT_PROTOCOL_VERSION,
            best_height: 1,
            best_hash: block_hash,
            advertised_addr: public_tcp("1.0.0.1", 18025),
            supports_consensus: false,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            max_addresses_per_source: MAX_ADDR_RESPONSE,
            snap_sync_provider: None,
            block_message_handler: Some(handler.clone()),
            transaction_message_handler: None,
            evidence_message_handler: None,
        })
        .unwrap();

        let (mut stream, codec, _) = requester
            .client()
            .connect_handshaked_stream(server.local_addr())
            .unwrap();
        for _ in 0..MAX_BLOCK_READ_REQUESTS_PER_CONNECTION - 1 {
            write_message(
                &mut stream,
                &codec,
                &MessagePayload::GetBlock(GetBlockMessage { block_hash }),
            )
            .unwrap();
            assert_eq!(
                expect_block(read_message(&mut stream, &codec).unwrap())
                    .unwrap()
                    .block_data,
                vec![0x42]
            );
        }
        write_message(
            &mut stream,
            &codec,
            &MessagePayload::GetBlockTxs(GetBlockTxsMessage {
                block_hash,
                tx_hashes: Vec::new(),
                transaction_indices: vec![7],
            }),
        )
        .unwrap();
        assert_eq!(
            read_message(&mut stream, &codec).unwrap(),
            MessagePayload::BlockTxs(BlockTxsMessage {
                block_hash,
                tx_hashes: Vec::new(),
                transaction_indices: vec![7],
                transactions: vec![7u32.to_le_bytes().to_vec()],
            })
        );
        write_message(
            &mut stream,
            &codec,
            &MessagePayload::GetBlock(GetBlockMessage { block_hash }),
        )
        .unwrap();
        assert!(matches!(
            read_message(&mut stream, &codec),
            Err(NetworkError::Io(_))
        ));
        assert_eq!(
            handler.block_lookups.lock().unwrap().len(),
            MAX_BLOCK_READ_REQUESTS_PER_CONNECTION - 1,
            "the over-budget request reached the block lookup handler"
        );
        assert_eq!(handler.block_transaction_lookups.lock().unwrap().len(), 1);
        drop(stream);

        handler.block_lookups.lock().unwrap().clear();
        let large_block = vec![0x5a; 2 * 1024 * 1024];
        handler
            .blocks_by_hash
            .lock()
            .unwrap()
            .insert(block_hash, large_block.clone());
        let (mut stream, codec, _) = requester
            .client()
            .connect_handshaked_stream(server.local_addr())
            .unwrap();
        let response_frame_len = codec
            .encode(&MessagePayload::Block(BlockMessage {
                block_data: large_block.clone(),
            }))
            .unwrap()
            .len();
        let allowed_responses = MAX_BLOCK_RESPONSE_BYTES_PER_CONNECTION / response_frame_len;
        assert!(allowed_responses > 0);
        assert!(allowed_responses < MAX_BLOCK_READ_REQUESTS_PER_CONNECTION);
        for _ in 0..allowed_responses {
            write_message(
                &mut stream,
                &codec,
                &MessagePayload::GetBlock(GetBlockMessage { block_hash }),
            )
            .unwrap();
            assert_eq!(
                expect_block(read_message(&mut stream, &codec).unwrap())
                    .unwrap()
                    .block_data
                    .len(),
                large_block.len()
            );
        }
        write_message(
            &mut stream,
            &codec,
            &MessagePayload::GetBlock(GetBlockMessage { block_hash }),
        )
        .unwrap();
        assert!(matches!(
            read_message(&mut stream, &codec),
            Err(NetworkError::Io(_))
        ));
        assert_eq!(
            handler.block_lookups.lock().unwrap().len(),
            allowed_responses + 1,
            "the over-byte response should be looked up once and then close the connection"
        );

        requester.stop().unwrap();
        server.stop().unwrap();
    }

    #[test]
    fn runtime_nodes_send_raw_transaction_message_to_inbound_handler() {
        let chain_id = 9;
        let genesis_hash = hash(201);
        let handler = Arc::new(RecordingTransactionHandler::default());

        let mut sender = NodeRuntime::start(NodeRuntimeConfig {
            magic_number: MAGIC,
            chain_id,
            genesis_hash,
            node_id: peer_id(13),
            protocol_version: DEFAULT_PROTOCOL_VERSION,
            best_height: 1,
            best_hash: hash(32),
            advertised_addr: public_tcp("8.8.4.4", 18022),
            supports_consensus: true,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            max_addresses_per_source: MAX_ADDR_RESPONSE,
            snap_sync_provider: None,
            block_message_handler: None,
            transaction_message_handler: None,
            evidence_message_handler: None,
        })
        .unwrap();
        let mut receiver = NodeRuntime::start(NodeRuntimeConfig {
            magic_number: MAGIC,
            chain_id,
            genesis_hash,
            node_id: peer_id(14),
            protocol_version: DEFAULT_PROTOCOL_VERSION,
            best_height: 0,
            best_hash: NulsHash::default(),
            advertised_addr: public_tcp("1.0.0.1", 18023),
            supports_consensus: false,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            max_addresses_per_source: MAX_ADDR_RESPONSE,
            snap_sync_provider: None,
            block_message_handler: None,
            transaction_message_handler: Some(handler.clone()),
            evidence_message_handler: None,
        })
        .unwrap();

        let transaction_data = vec![0x90, 0x00, 0x10, 0x20, 0xff];
        sender
            .send_transaction(receiver.local_addr(), transaction_data.clone())
            .unwrap();

        let start = SystemTime::now();
        loop {
            let received = handler.transactions.lock().unwrap().clone();
            if received == vec![transaction_data.clone()] {
                break;
            }
            if SystemTime::now().duration_since(start).unwrap_or_default() > Duration::from_secs(2)
            {
                panic!("receiver did not record raw transaction message");
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            handler.sources.lock().unwrap().clone(),
            vec![Some(peer_id(13))]
        );

        sender.stop().unwrap();
        receiver.stop().unwrap();
    }

    #[test]
    fn runtime_nodes_skip_raw_transaction_when_inventory_hash_is_known() {
        let chain_id = 9;
        let genesis_hash = hash(202);
        let transaction_data = vec![0xa0, 0x01, 0x02, 0x03, 0xff];
        let tx_hash = NulsHash::digest(&transaction_data);
        let handler = Arc::new(RecordingTransactionHandler::default());
        handler.known_hashes.lock().unwrap().insert(tx_hash);

        let mut sender = NodeRuntime::start(NodeRuntimeConfig {
            magic_number: MAGIC,
            chain_id,
            genesis_hash,
            node_id: peer_id(15),
            protocol_version: DEFAULT_PROTOCOL_VERSION,
            best_height: 1,
            best_hash: hash(33),
            advertised_addr: public_tcp("8.8.4.4", 18024),
            supports_consensus: true,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            max_addresses_per_source: MAX_ADDR_RESPONSE,
            snap_sync_provider: None,
            block_message_handler: None,
            transaction_message_handler: None,
            evidence_message_handler: None,
        })
        .unwrap();
        let mut receiver = NodeRuntime::start(NodeRuntimeConfig {
            magic_number: MAGIC,
            chain_id,
            genesis_hash,
            node_id: peer_id(16),
            protocol_version: DEFAULT_PROTOCOL_VERSION,
            best_height: 0,
            best_hash: NulsHash::default(),
            advertised_addr: public_tcp("1.0.0.1", 18025),
            supports_consensus: false,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            max_addresses_per_source: MAX_ADDR_RESPONSE,
            snap_sync_provider: None,
            block_message_handler: None,
            transaction_message_handler: Some(handler.clone()),
            evidence_message_handler: None,
        })
        .unwrap();

        sender
            .send_transaction(receiver.local_addr(), transaction_data)
            .unwrap();

        assert!(handler.transactions.lock().unwrap().is_empty());
        assert!(handler.sources.lock().unwrap().is_empty());

        sender.stop().unwrap();
        receiver.stop().unwrap();
    }

    #[test]
    fn runtime_nodes_pull_only_missing_transactions_from_batch_inventory() {
        let chain_id = 9;
        let genesis_hash = hash(203);
        let known_transaction_data = vec![0xb0, 0x01, 0x02, 0x03, 0xff];
        let missing_transaction_data = vec![0xb1, 0x04, 0x05, 0x06, 0xfe];
        let known_tx_hash = NulsHash::digest(&known_transaction_data);
        let missing_tx_hash = NulsHash::digest(&missing_transaction_data);
        let handler = Arc::new(RecordingTransactionHandler::default());
        handler.known_hashes.lock().unwrap().insert(known_tx_hash);

        let mut sender = NodeRuntime::start(NodeRuntimeConfig {
            magic_number: MAGIC,
            chain_id,
            genesis_hash,
            node_id: peer_id(17),
            protocol_version: DEFAULT_PROTOCOL_VERSION,
            best_height: 1,
            best_hash: hash(34),
            advertised_addr: public_tcp("8.8.8.8", 18026),
            supports_consensus: true,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            max_addresses_per_source: MAX_ADDR_RESPONSE,
            snap_sync_provider: None,
            block_message_handler: None,
            transaction_message_handler: None,
            evidence_message_handler: None,
        })
        .unwrap();
        let mut receiver = NodeRuntime::start(NodeRuntimeConfig {
            magic_number: MAGIC,
            chain_id,
            genesis_hash,
            node_id: peer_id(18),
            protocol_version: DEFAULT_PROTOCOL_VERSION,
            best_height: 0,
            best_hash: NulsHash::default(),
            advertised_addr: public_tcp("1.1.1.1", 18027),
            supports_consensus: false,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            max_addresses_per_source: MAX_ADDR_RESPONSE,
            snap_sync_provider: None,
            block_message_handler: None,
            transaction_message_handler: Some(handler.clone()),
            evidence_message_handler: None,
        })
        .unwrap();

        sender
            .send_transactions_with_hashes(
                receiver.local_addr(),
                vec![
                    (known_tx_hash, known_transaction_data),
                    (missing_tx_hash, missing_transaction_data.clone()),
                ],
            )
            .unwrap();

        let start = SystemTime::now();
        loop {
            let received = handler.transactions.lock().unwrap().clone();
            if received == vec![missing_transaction_data.clone()] {
                break;
            }
            if SystemTime::now().duration_since(start).unwrap_or_default() > Duration::from_secs(2)
            {
                panic!("receiver did not record only the missing raw transaction");
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            handler.sources.lock().unwrap().clone(),
            vec![Some(peer_id(17))]
        );

        sender.stop().unwrap();
        receiver.stop().unwrap();
    }

    #[test]
    fn runtime_nodes_pull_only_missing_evidence_from_batch_inventory() {
        let chain_id = 9;
        let genesis_hash = hash(233);
        let known_evidence_data = vec![0xe0, 0x01, 0x02, 0x03, 0xff];
        let missing_evidence_data = vec![0xe1, 0x04, 0x05, 0x06, 0xfe];
        let known_evidence_hash = hash(234);
        let missing_evidence_hash = hash(235);
        let handler = Arc::new(RecordingEvidenceHandler::default());
        handler
            .known_hashes
            .lock()
            .unwrap()
            .insert(known_evidence_hash);

        let mut sender = NodeRuntime::start(NodeRuntimeConfig {
            magic_number: MAGIC,
            chain_id,
            genesis_hash,
            node_id: peer_id(37),
            protocol_version: DEFAULT_PROTOCOL_VERSION,
            best_height: 1,
            best_hash: hash(36),
            advertised_addr: public_tcp("8.8.8.8", 18066),
            supports_consensus: true,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            max_addresses_per_source: MAX_ADDR_RESPONSE,
            snap_sync_provider: None,
            block_message_handler: None,
            transaction_message_handler: None,
            evidence_message_handler: None,
        })
        .unwrap();
        let mut receiver = NodeRuntime::start(NodeRuntimeConfig {
            magic_number: MAGIC,
            chain_id,
            genesis_hash,
            node_id: peer_id(38),
            protocol_version: DEFAULT_PROTOCOL_VERSION,
            best_height: 0,
            best_hash: NulsHash::default(),
            advertised_addr: public_tcp("1.1.1.1", 18067),
            supports_consensus: false,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            max_addresses_per_source: MAX_ADDR_RESPONSE,
            snap_sync_provider: None,
            block_message_handler: None,
            transaction_message_handler: None,
            evidence_message_handler: Some(handler.clone()),
        })
        .unwrap();

        sender
            .send_evidence_with_hashes(
                receiver.local_addr(),
                vec![
                    (known_evidence_hash, known_evidence_data),
                    (missing_evidence_hash, missing_evidence_data.clone()),
                ],
            )
            .unwrap();

        let start = SystemTime::now();
        loop {
            let received = handler.evidence.lock().unwrap().clone();
            if received == vec![missing_evidence_data.clone()] {
                break;
            }
            if SystemTime::now().duration_since(start).unwrap_or_default() > Duration::from_secs(2)
            {
                panic!("receiver did not record only the missing raw evidence");
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            handler.sources.lock().unwrap().clone(),
            vec![Some(peer_id(37))]
        );

        sender.stop().unwrap();
        receiver.stop().unwrap();
    }

    #[test]
    fn runtime_reuses_transaction_relay_pool_connection_for_inventory_batches() {
        let chain_id = 9;
        let genesis_hash = hash(204);
        let first_transaction_data = vec![0xc0, 0x01, 0x02, 0x03, 0xff];
        let second_transaction_data = vec![0xc1, 0x04, 0x05, 0x06, 0xfe];
        let first_tx_hash = NulsHash::digest(&first_transaction_data);
        let second_tx_hash = NulsHash::digest(&second_transaction_data);
        let handler = Arc::new(RecordingTransactionHandler::default());

        let mut sender = NodeRuntime::start(NodeRuntimeConfig {
            magic_number: MAGIC,
            chain_id,
            genesis_hash,
            node_id: peer_id(19),
            protocol_version: DEFAULT_PROTOCOL_VERSION,
            best_height: 1,
            best_hash: hash(35),
            advertised_addr: public_tcp("8.8.8.8", 18028),
            supports_consensus: true,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            max_addresses_per_source: MAX_ADDR_RESPONSE,
            snap_sync_provider: None,
            block_message_handler: None,
            transaction_message_handler: None,
            evidence_message_handler: None,
        })
        .unwrap();
        let mut receiver = NodeRuntime::start(NodeRuntimeConfig {
            magic_number: MAGIC,
            chain_id,
            genesis_hash,
            node_id: peer_id(20),
            protocol_version: DEFAULT_PROTOCOL_VERSION,
            best_height: 0,
            best_hash: NulsHash::default(),
            advertised_addr: public_tcp("1.1.1.1", 18029),
            supports_consensus: false,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            max_addresses_per_source: MAX_ADDR_RESPONSE,
            snap_sync_provider: None,
            block_message_handler: None,
            transaction_message_handler: Some(handler.clone()),
            evidence_message_handler: None,
        })
        .unwrap();
        let client = sender.client();

        client
            .send_transactions_with_hashes(
                receiver.local_addr(),
                vec![(first_tx_hash, first_transaction_data.clone())],
            )
            .unwrap();
        let opened_stats = client.transaction_relay_pool_stats().unwrap();
        assert_eq!(opened_stats.connection_count, 1);
        assert_eq!(opened_stats.opened_connection_count, 1);
        assert_eq!(opened_stats.reused_connection_count, 0);

        thread::sleep(Duration::from_millis(
            TRANSACTION_RELAY_POOL_KEEPALIVE_AFTER_MS + 20,
        ));
        client
            .send_transactions_with_hashes(
                receiver.local_addr(),
                vec![(second_tx_hash, second_transaction_data.clone())],
            )
            .unwrap();

        let start = SystemTime::now();
        loop {
            let received = handler.transactions.lock().unwrap().clone();
            if received
                == vec![
                    first_transaction_data.clone(),
                    second_transaction_data.clone(),
                ]
            {
                break;
            }
            if SystemTime::now().duration_since(start).unwrap_or_default() > Duration::from_secs(2)
            {
                panic!("receiver did not record both pooled relay transactions");
            }
            thread::sleep(Duration::from_millis(10));
        }
        let reused_stats = client.transaction_relay_pool_stats().unwrap();
        assert_eq!(reused_stats.connection_count, 1);
        assert_eq!(reused_stats.opened_connection_count, 1);
        assert_eq!(reused_stats.reused_connection_count, 1);
        assert_eq!(reused_stats.keepalive_ping_count, 1);
        assert_eq!(reused_stats.keepalive_failure_count, 0);

        handler.known_hashes.lock().unwrap().insert(second_tx_hash);
        client
            .send_transactions_with_hashes(
                receiver.local_addr(),
                vec![(second_tx_hash, second_transaction_data.clone())],
            )
            .unwrap();
        assert_eq!(
            handler.transactions.lock().unwrap().clone(),
            vec![first_transaction_data, second_transaction_data],
            "known transaction inventory should keep the pooled connection open without resending raw tx"
        );
        assert_eq!(
            client
                .transaction_relay_pool_stats()
                .unwrap()
                .connection_count,
            1
        );

        sender.stop().unwrap();
        receiver.stop().unwrap();
    }

    #[test]
    fn snapshot_manifest_identity_round_trips_in_chunk_protocol() {
        let codec = MessageCodec::new(MAGIC);
        let request = MessagePayload::GetStateChunk(GetStateChunkMessage {
            manifest_version: 1,
            snapshot_height: 120,
            snapshot_block_hash: hash(120),
            snapshot_state_root: hash(121),
            manifest_chunk_count: 4,
            manifest_max_chunk_bytes: 4096,
            start_key: b"acct:0001".to_vec(),
            limit: 2,
        });
        let response = MessagePayload::StateChunk(StateChunkMessage {
            manifest_version: 1,
            snapshot_height: 120,
            snapshot_block_hash: hash(120),
            snapshot_state_root: hash(121),
            manifest_chunk_count: 4,
            manifest_max_chunk_bytes: 4096,
            keys: vec![b"acct:0001".to_vec()],
            values: vec![vec![1]],
            proof_entries: vec![(b"acct:0001".to_vec(), vec![1])],
            next_key: None,
        });

        for payload in [request, response] {
            let encoded = codec.encode(&payload).unwrap();
            assert_eq!(codec.decode(&encoded).unwrap().payload, payload);
        }
    }

    #[test]
    fn runtime_nodes_exchange_snap_sync_metadata_and_chunk() {
        let chain_id = 9;
        let genesis_hash = hash(201);
        let provided_metadata = StateMetadataMessage {
            latest_height: 120,
            state_size: 2048,
            chunk_count: 2,
        };
        let provided_chunk = StateChunkMessage {
            manifest_version: 1,
            snapshot_height: 120,
            snapshot_block_hash: hash(120),
            snapshot_state_root: hash(77),
            manifest_chunk_count: 2,
            manifest_max_chunk_bytes: 4096,
            keys: vec![b"acct:0001".to_vec()],
            values: vec![vec![0x11, 0x22]],
            proof_entries: vec![(b"acct:0001".to_vec(), vec![0x11, 0x22])],
            next_key: None,
        };
        let provider = Arc::new(StaticSnapSyncProvider {
            state_root: hash(76),
            metadata: provided_metadata,
            chunk: provided_chunk.clone(),
        });

        let mut client = NodeRuntime::start(NodeRuntimeConfig {
            magic_number: MAGIC,
            chain_id,
            genesis_hash,
            node_id: peer_id(3),
            protocol_version: DEFAULT_PROTOCOL_VERSION,
            best_height: 100,
            best_hash: hash(21),
            advertised_addr: public_tcp("9.9.9.9", 18018),
            supports_consensus: false,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            max_addresses_per_source: MAX_ADDR_RESPONSE,
            snap_sync_provider: None,
            block_message_handler: None,
            transaction_message_handler: None,
            evidence_message_handler: None,
        })
        .unwrap();

        let mut server = NodeRuntime::start(NodeRuntimeConfig {
            magic_number: MAGIC,
            chain_id,
            genesis_hash,
            node_id: peer_id(4),
            protocol_version: DEFAULT_PROTOCOL_VERSION,
            best_height: 120,
            best_hash: hash(22),
            advertised_addr: public_tcp("4.4.4.4", 18019),
            supports_consensus: true,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            max_addresses_per_source: MAX_ADDR_RESPONSE,
            snap_sync_provider: Some(provider),
            block_message_handler: None,
            transaction_message_handler: None,
            evidence_message_handler: None,
        })
        .unwrap();

        std::thread::sleep(Duration::from_millis(50));

        let state_root = client.request_state_root(server.local_addr(), 120).unwrap();
        assert_eq!(state_root.block_height, 120);
        assert_eq!(state_root.root, hash(76));

        let metadata = client.request_state_metadata(server.local_addr()).unwrap();
        assert_eq!(metadata, provided_metadata);

        let chunk = client
            .request_state_chunk(
                server.local_addr(),
                GetStateChunkMessage {
                    manifest_version: 1,
                    snapshot_height: 120,
                    snapshot_block_hash: hash(120),
                    snapshot_state_root: hash(77),
                    manifest_chunk_count: 2,
                    manifest_max_chunk_bytes: 4096,
                    start_key: b"acct:0001".to_vec(),
                    limit: 2,
                },
            )
            .unwrap();
        assert_eq!(chunk, provided_chunk);

        client.stop().unwrap();
        server.stop().unwrap();
    }
}
