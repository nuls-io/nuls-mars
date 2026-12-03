use sha3::{Digest, Sha3_512};

use crate::error::Result;
use crate::serialize::{NulsDecode, NulsEncode, NulsReader};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
/// Canonical v3 consensus commitment.
///
/// SHA3-512 gives a 256-bit Grover preimage work factor, unlike a 256-bit
/// digest whose generic quantum preimage work factor is about 128 bits.
pub struct NulsHash([u8; 64]);

impl NulsHash {
    pub const LENGTH: usize = 64;

    pub const fn from_bytes(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }

    pub fn digest(data: impl AsRef<[u8]>) -> Self {
        let digest = Sha3_512::digest(data.as_ref());
        let mut bytes = [0u8; 64];
        bytes.copy_from_slice(&digest);
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }

    pub const fn into_bytes(self) -> [u8; 64] {
        self.0
    }
}

impl Default for NulsHash {
    fn default() -> Self {
        Self([0u8; Self::LENGTH])
    }
}

impl NulsEncode for NulsHash {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.as_bytes());
    }
}

impl NulsDecode for NulsHash {
    fn decode(reader: &mut NulsReader<'_>) -> Result<Self> {
        Ok(Self::from_bytes(reader.read_array()?))
    }
}
