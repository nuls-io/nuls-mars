use thiserror::Error;

pub type Result<T> = std::result::Result<T, CoreError>;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CoreError {
    #[error("chain id must be in 1..=65535")]
    InvalidChainId,
    #[error("address must be exactly 72 bytes, got {actual}")]
    InvalidAddressLength { actual: usize },
    #[error("address checksum mismatch")]
    InvalidAddressChecksum,
    #[error("invalid human-readable address format")]
    InvalidAddressFormat,
    #[error("invalid Base58 address encoding")]
    InvalidAddressBase58,
    #[error("address contains an unknown address type: {0}")]
    UnknownAddressType(u8),
    #[error("address contains an unknown crypto suite: {0}")]
    UnknownCryptoSuite(u8),
    #[error("unknown crypto suite name: {0}")]
    UnknownCryptoSuiteName(String),
    #[error("amount arithmetic overflow")]
    AmountOverflow,
    #[error("amount arithmetic underflow")]
    AmountUnderflow,
    #[error("unexpected end of input while decoding")]
    UnexpectedEof,
    #[error("varint is not canonically encoded")]
    NonCanonicalVarInt,
    #[error("decoded length {actual} exceeds maximum {max}")]
    LengthLimitExceeded { actual: usize, max: usize },
    #[error("invalid UTF-8 string: {0}")]
    InvalidUtf8(String),
}
