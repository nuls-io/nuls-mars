//! Core protocol primitives shared by NULS-Mars crates.

pub mod address;
pub mod amount;
pub mod error;
pub mod hash;
pub mod protocol;
pub mod serialize;

pub use address::{Address, AddressType, ChainId, CryptoSuite};
pub use amount::{Amount, CheckedAmount, NAI_PER_NULS, NA_PER_NAI, NA_PER_NULS};
pub use error::{CoreError, Result};
pub use hash::NulsHash;
pub use protocol::{ADDRESS_LENGTH, ADDRESS_PAYLOAD_LENGTH, TX_SIGNING_DOMAIN};
pub use serialize::{NulsDecode, NulsEncode, NulsReader};
