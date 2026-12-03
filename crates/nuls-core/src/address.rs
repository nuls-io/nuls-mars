use std::{fmt, str::FromStr};

use crate::error::{CoreError, Result};
use crate::hash::NulsHash;
pub use crate::protocol::{ADDRESS_CHECKSUM_LENGTH, ADDRESS_LENGTH, ADDRESS_PAYLOAD_LENGTH};
use crate::serialize::{NulsDecode, NulsEncode, NulsReader};
use sha3::{Digest, Sha3_512};

const PREFIX_LENGTH: usize = ADDRESS_PAYLOAD_LENGTH;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChainId(u16);

impl ChainId {
    pub fn new(value: u16) -> Result<Self> {
        if value == 0 {
            return Err(CoreError::InvalidChainId);
        }
        Ok(Self(value))
    }

    pub const fn get(self) -> u16 {
        self.0
    }
}

impl NulsEncode for ChainId {
    fn encode(&self, out: &mut Vec<u8>) {
        self.get().encode(out);
    }
}

impl NulsDecode for ChainId {
    fn decode(reader: &mut NulsReader<'_>) -> Result<Self> {
        Self::new(u16::decode(reader)?)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum AddressType {
    External = 1,
    Contract = 2,
    MultiSig = 3,
    System = 4,
}

impl TryFrom<u8> for AddressType {
    type Error = CoreError;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::External),
            2 => Ok(Self::Contract),
            3 => Ok(Self::MultiSig),
            4 => Ok(Self::System),
            other => Err(CoreError::UnknownAddressType(other)),
        }
    }
}

impl NulsEncode for AddressType {
    fn encode(&self, out: &mut Vec<u8>) {
        (*self as u8).encode(out);
    }
}

impl NulsDecode for AddressType {
    fn decode(reader: &mut NulsReader<'_>) -> Result<Self> {
        Self::try_from(u8::decode(reader)?)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CryptoSuite {
    /// Legacy NIST round-3 candidate encodings (Dilithium3 + Kyber768).
    ///
    /// This wire ID is permanently reserved for historical decoding and must
    /// never be interpreted as the final FIPS 203/204 algorithms.
    PqLegacyCandidateV1 = 0,
    PqHigh = 1,
    Falcon = 2,
    Sphincs = 3,
    Gm = 4,
    Classic = 5,
    Ed25519 = 6,
    Hybrid = 7,
    /// Final ML-DSA-65 (FIPS 204) + ML-KEM-768 (FIPS 203) encodings.
    PqStandard = 8,
}

impl CryptoSuite {
    /// The v3 chain admits only the category-5 ML-DSA-87 suite by default.
    pub const DEFAULT: Self = Self::PqHigh;
    pub const ALL: [Self; 9] = [
        Self::PqLegacyCandidateV1,
        Self::PqHigh,
        Self::Falcon,
        Self::Sphincs,
        Self::Gm,
        Self::Classic,
        Self::Ed25519,
        Self::Hybrid,
        Self::PqStandard,
    ];

    pub const fn id(self) -> u8 {
        self as u8
    }

    pub const fn name(self) -> &'static str {
        self.as_config_str()
    }

    pub const fn as_config_str(self) -> &'static str {
        match self {
            Self::PqLegacyCandidateV1 => "pq-legacy-candidate-v1",
            Self::PqStandard => "pq-standard",
            Self::PqHigh => "pq-high",
            Self::Falcon => "falcon",
            Self::Sphincs => "sphincs",
            Self::Gm => "gm",
            Self::Classic => "classic",
            Self::Ed25519 => "ed25519",
            Self::Hybrid => "hybrid",
        }
    }

    pub const fn sign_algorithm_name(self) -> &'static str {
        match self {
            Self::PqLegacyCandidateV1 => "Dilithium3-round3-candidate",
            Self::PqStandard => "ML-DSA-65",
            Self::PqHigh => "ML-DSA-87",
            Self::Falcon => "FALCON-512",
            Self::Sphincs => "SLH-DSA-128s",
            Self::Gm => "SM2",
            Self::Classic => "ECDSA-secp256k1",
            Self::Ed25519 => "Ed25519",
            Self::Hybrid => "ECDSA-secp256k1+ML-DSA-65",
        }
    }

    pub const fn hash_algorithm_name(self) -> &'static str {
        match self {
            Self::Gm => "SM3",
            Self::Classic => "SHA-256",
            Self::Ed25519 => "SHA-512",
            _ => "SHA3-512",
        }
    }

    pub const fn kem_algorithm_name(self) -> Option<&'static str> {
        match self {
            Self::PqLegacyCandidateV1 => Some("Kyber768-round3-candidate"),
            Self::PqStandard | Self::Falcon | Self::Hybrid => Some("ML-KEM-768"),
            Self::PqHigh => Some("ML-KEM-1024"),
            Self::Gm => Some("SM2 key agreement"),
            Self::Classic => Some("ECDH-secp256k1"),
            Self::Ed25519 => Some("X25519"),
            Self::Sphincs => None,
        }
    }

    pub const fn supports_kem(self) -> bool {
        self.kem_algorithm_name().is_some()
    }

    pub fn from_config_str(value: &str) -> Result<Self> {
        let normalized = value.trim().to_ascii_lowercase().replace('_', "-");
        match normalized.as_str() {
            "pq-legacy-candidate-v1" => Ok(Self::PqLegacyCandidateV1),
            "pq-standard" | "pqstandard" | "mldsa65" | "ml-dsa-65" => Ok(Self::PqStandard),
            "pq-high" | "pqhigh" | "mldsa87" | "ml-dsa-87" | "dilithium5" => Ok(Self::PqHigh),
            "falcon" | "falcon-512" => Ok(Self::Falcon),
            "sphincs" | "sphincs-plus" | "slh-dsa-128s" => Ok(Self::Sphincs),
            "gm" | "guomi" | "sm2" => Ok(Self::Gm),
            "classic" | "ecdsa" | "secp256k1" => Ok(Self::Classic),
            "ed25519" => Ok(Self::Ed25519),
            "hybrid" => Ok(Self::Hybrid),
            _ => Err(CoreError::UnknownCryptoSuiteName(value.to_owned())),
        }
    }
}

impl Default for CryptoSuite {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl fmt::Display for CryptoSuite {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_config_str())
    }
}

impl FromStr for CryptoSuite {
    type Err = CoreError;

    fn from_str(value: &str) -> Result<Self> {
        Self::from_config_str(value)
    }
}

impl TryFrom<u8> for CryptoSuite {
    type Error = CoreError;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            0 => Ok(Self::PqLegacyCandidateV1),
            1 => Ok(Self::PqHigh),
            2 => Ok(Self::Falcon),
            3 => Ok(Self::Sphincs),
            4 => Ok(Self::Gm),
            5 => Ok(Self::Classic),
            6 => Ok(Self::Ed25519),
            7 => Ok(Self::Hybrid),
            8 => Ok(Self::PqStandard),
            other => Err(CoreError::UnknownCryptoSuite(other)),
        }
    }
}

impl NulsEncode for CryptoSuite {
    fn encode(&self, out: &mut Vec<u8>) {
        self.id().encode(out);
    }
}

impl NulsDecode for CryptoSuite {
    fn decode(reader: &mut NulsReader<'_>) -> Result<Self> {
        Self::try_from(u8::decode(reader)?)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Address {
    bytes: [u8; ADDRESS_LENGTH],
}

impl Address {
    pub const MAINNET_PREFIX: &'static str = "NULS";
    pub const TESTNET_PREFIX: &'static str = "tNULS";

    pub fn from_public_key(
        chain_id: ChainId,
        address_type: AddressType,
        crypto_suite: CryptoSuite,
        public_key: impl AsRef<[u8]>,
    ) -> Self {
        Self::from_public_key_hash(
            chain_id,
            address_type,
            crypto_suite,
            NulsHash::digest(public_key).into_bytes(),
        )
    }

    pub fn from_public_key_hash(
        chain_id: ChainId,
        address_type: AddressType,
        crypto_suite: CryptoSuite,
        public_key_hash: [u8; NulsHash::LENGTH],
    ) -> Self {
        let mut bytes = [0u8; ADDRESS_LENGTH];
        bytes[0..2].copy_from_slice(&chain_id.get().to_le_bytes());
        bytes[2] = address_type as u8;
        bytes[3] = crypto_suite as u8;
        bytes[4..ADDRESS_PAYLOAD_LENGTH].copy_from_slice(&public_key_hash);
        let address_checksum = checksum(&bytes[..PREFIX_LENGTH]);
        bytes[ADDRESS_PAYLOAD_LENGTH..].copy_from_slice(&address_checksum);
        Self { bytes }
    }

    pub fn from_bytes(bytes: [u8; ADDRESS_LENGTH]) -> Result<Self> {
        let chain_id = u16::from_le_bytes([bytes[0], bytes[1]]);
        ChainId::new(chain_id)?;
        AddressType::try_from(bytes[2])?;
        CryptoSuite::try_from(bytes[3])?;
        if checksum(&bytes[..PREFIX_LENGTH]) != bytes[ADDRESS_PAYLOAD_LENGTH..] {
            return Err(CoreError::InvalidAddressChecksum);
        }
        Ok(Self { bytes })
    }

    pub fn try_from_slice(bytes: &[u8]) -> Result<Self> {
        let bytes: [u8; ADDRESS_LENGTH] =
            bytes
                .try_into()
                .map_err(|_| CoreError::InvalidAddressLength {
                    actual: bytes.len(),
                })?;
        Self::from_bytes(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; ADDRESS_LENGTH] {
        &self.bytes
    }

    pub const fn into_bytes(self) -> [u8; ADDRESS_LENGTH] {
        self.bytes
    }

    pub fn chain_id(&self) -> ChainId {
        ChainId(u16::from_le_bytes([self.bytes[0], self.bytes[1]]))
    }

    pub fn address_type(&self) -> AddressType {
        AddressType::try_from(self.bytes[2]).expect("validated address type")
    }

    pub fn crypto_suite(&self) -> CryptoSuite {
        CryptoSuite::try_from(self.bytes[3]).expect("validated crypto suite")
    }

    /// Re-encodes the same address payload with an explicit crypto-suite
    /// marker. This is used only for canonical VM aliases; it does not turn
    /// an address signed by one suite into a key for another suite.
    pub fn with_crypto_suite(&self, crypto_suite: CryptoSuite) -> Self {
        Self::from_public_key_hash(
            self.chain_id(),
            self.address_type(),
            crypto_suite,
            self.public_key_hash(),
        )
    }

    pub fn public_key_hash(&self) -> [u8; NulsHash::LENGTH] {
        let mut hash = [0u8; NulsHash::LENGTH];
        hash.copy_from_slice(&self.bytes[4..ADDRESS_PAYLOAD_LENGTH]);
        hash
    }

    /// Encodes the complete canonical V3 address for human-facing use.
    ///
    /// The prefix is display metadata only. The 72-byte address, including
    /// its four-byte checksum, is the exact Base58 input.
    pub fn to_string_address(&self) -> String {
        let prefix = match self.chain_id().get() {
            1 => Self::MAINNET_PREFIX,
            2 => Self::TESTNET_PREFIX,
            _ => "NULS",
        };
        self.to_string_address_with_prefix(prefix)
    }

    /// Encodes an address with a configured chain prefix.
    pub fn to_string_address_with_prefix(&self, prefix: &str) -> String {
        format!("{prefix}{}", bs58::encode(self.as_bytes()).into_string())
    }

    /// Decodes the built-in mainnet/testnet human-readable forms.
    pub fn from_string_address(value: &str) -> Result<Self> {
        let value = value.trim();
        let (prefix, expected_chain_id) = if value.starts_with(Self::TESTNET_PREFIX) {
            (Self::TESTNET_PREFIX, 2)
        } else if value.starts_with(Self::MAINNET_PREFIX) {
            (Self::MAINNET_PREFIX, 1)
        } else {
            return Err(CoreError::InvalidAddressFormat);
        };
        let address = Self::from_string_address_with_prefix(value, prefix)?;
        if address.chain_id().get() != expected_chain_id {
            return Err(CoreError::InvalidAddressFormat);
        }
        Ok(address)
    }

    /// Decodes a human-readable address using a configured chain prefix.
    pub fn from_string_address_with_prefix(value: &str, prefix: &str) -> Result<Self> {
        let value = value.trim();
        let body = value
            .strip_prefix(prefix)
            .ok_or(CoreError::InvalidAddressFormat)?;
        if body.is_empty() {
            return Err(CoreError::InvalidAddressFormat);
        }
        let bytes = bs58::decode(body)
            .into_vec()
            .map_err(|_| CoreError::InvalidAddressBase58)?;
        Self::try_from_slice(&bytes)
    }
}

impl fmt::Display for Address {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.to_string_address())
    }
}

impl NulsEncode for Address {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.as_bytes());
    }
}

impl NulsDecode for Address {
    fn decode(reader: &mut NulsReader<'_>) -> Result<Self> {
        Self::from_bytes(reader.read_array()?)
    }
}

fn checksum(prefix: &[u8]) -> [u8; ADDRESS_CHECKSUM_LENGTH] {
    let mut hasher = Sha3_512::new();
    hasher.update(b"NULS-ADDRESS-V3-CHECKSUM");
    hasher.update(prefix);
    let digest = hasher.finalize();
    let mut result = [0u8; ADDRESS_CHECKSUM_LENGTH];
    result.copy_from_slice(&digest[..ADDRESS_CHECKSUM_LENGTH]);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_is_exactly_v3_length_and_round_trips() {
        let chain_id = ChainId::new(1).unwrap();
        let address = Address::from_public_key(
            chain_id,
            AddressType::External,
            CryptoSuite::PqHigh,
            b"public-key",
        );

        assert_eq!(address.as_bytes().len(), ADDRESS_LENGTH);
        assert_eq!(address.chain_id(), chain_id);
        assert_eq!(address.address_type(), AddressType::External);
        assert_eq!(address.crypto_suite(), CryptoSuite::PqHigh);
        assert_eq!(Address::from_bytes(address.into_bytes()).unwrap(), address);
    }

    #[test]
    fn address_uses_little_endian_chain_id_and_domain_separated_checksum() {
        let chain_id = ChainId::new(0x1234).unwrap();
        let address = Address::from_public_key(
            chain_id,
            AddressType::External,
            CryptoSuite::PqHigh,
            b"public-key",
        );
        let bytes = address.as_bytes();

        assert_eq!(&bytes[0..2], &[0x34, 0x12]);
        assert_eq!(
            &bytes[ADDRESS_PAYLOAD_LENGTH..],
            &super::checksum(&bytes[..PREFIX_LENGTH])
        );
    }

    #[test]
    fn address_rejects_bad_checksum_and_zero_chain() {
        let mut bytes = Address::from_public_key(
            ChainId::new(1).unwrap(),
            AddressType::External,
            CryptoSuite::PqHigh,
            b"public-key",
        )
        .into_bytes();
        bytes[ADDRESS_PAYLOAD_LENGTH] ^= 0x01;
        assert_eq!(
            Address::from_bytes(bytes).unwrap_err(),
            CoreError::InvalidAddressChecksum
        );

        bytes = Address::from_public_key(
            ChainId::new(1).unwrap(),
            AddressType::External,
            CryptoSuite::PqHigh,
            b"public-key",
        )
        .into_bytes();
        bytes[0] = 0;
        bytes[1] = 0;
        let address_checksum = super::checksum(&bytes[..PREFIX_LENGTH]);
        bytes[ADDRESS_PAYLOAD_LENGTH..].copy_from_slice(&address_checksum);
        assert_eq!(
            Address::from_bytes(bytes).unwrap_err(),
            CoreError::InvalidChainId
        );
    }

    #[test]
    fn crypto_suite_metadata_matches_protocol_registry() {
        assert_eq!(CryptoSuite::DEFAULT, CryptoSuite::PqHigh);
        assert_eq!(CryptoSuite::ALL.len(), 9);
        assert_eq!(CryptoSuite::PqLegacyCandidateV1.id(), 0);
        assert_eq!(CryptoSuite::PqStandard.id(), 8);
        assert_eq!(CryptoSuite::PqHigh.id(), 1);
        assert_eq!(CryptoSuite::Hybrid.id(), 7);
        assert_eq!(CryptoSuite::PqStandard.name(), "pq-standard");
        assert_eq!(
            CryptoSuite::PqLegacyCandidateV1.name(),
            "pq-legacy-candidate-v1"
        );
        assert_eq!(CryptoSuite::PqStandard.sign_algorithm_name(), "ML-DSA-65");
        assert_eq!(CryptoSuite::PqHigh.sign_algorithm_name(), "ML-DSA-87");
        assert_eq!(
            CryptoSuite::PqLegacyCandidateV1.sign_algorithm_name(),
            "Dilithium3-round3-candidate"
        );
        assert_eq!(CryptoSuite::PqHigh.hash_algorithm_name(), "SHA3-512");
        assert_eq!(
            CryptoSuite::PqStandard.kem_algorithm_name(),
            Some("ML-KEM-768")
        );
        assert!(CryptoSuite::PqStandard.supports_kem());
        assert_eq!(
            CryptoSuite::PqHigh.kem_algorithm_name(),
            Some("ML-KEM-1024")
        );
        assert!(!CryptoSuite::Sphincs.supports_kem());
    }

    #[test]
    fn crypto_suite_config_strings_parse_and_display() {
        assert_eq!(
            CryptoSuite::from_config_str("pq_standard").unwrap(),
            CryptoSuite::PqStandard
        );
        assert_eq!(
            "ML-DSA-65".parse::<CryptoSuite>().unwrap(),
            CryptoSuite::PqStandard
        );
        assert_eq!(
            CryptoSuite::from_config_str("pq-legacy-candidate-v1").unwrap(),
            CryptoSuite::PqLegacyCandidateV1
        );
        assert_eq!(
            CryptoSuite::from_config_str("dilithium3").unwrap_err(),
            CoreError::UnknownCryptoSuiteName("dilithium3".to_owned())
        );
        assert_eq!(
            CryptoSuite::from_config_str("falcon-512").unwrap(),
            CryptoSuite::Falcon
        );
        assert_eq!(CryptoSuite::Ed25519.to_string(), "ed25519");
    }

    #[test]
    fn crypto_suite_rejects_unknown_config_name() {
        assert_eq!(
            CryptoSuite::from_config_str("not-a-suite").unwrap_err(),
            CoreError::UnknownCryptoSuiteName("not-a-suite".to_owned())
        );
    }

    #[test]
    fn legacy_and_final_pq_suite_ids_are_wire_distinct() {
        let chain_id = ChainId::new(1).unwrap();
        let public_key = [0x5au8; 32];
        let legacy = Address::from_public_key(
            chain_id,
            AddressType::External,
            CryptoSuite::PqLegacyCandidateV1,
            public_key,
        );
        let standard = Address::from_public_key(
            chain_id,
            AddressType::External,
            CryptoSuite::PqStandard,
            public_key,
        );

        assert_eq!(legacy.as_bytes()[3], 0);
        assert_eq!(standard.as_bytes()[3], 8);
        assert_ne!(legacy, standard);
        assert_eq!(
            Address::from_bytes(legacy.into_bytes())
                .unwrap()
                .crypto_suite(),
            CryptoSuite::PqLegacyCandidateV1
        );
        assert_eq!(
            Address::from_bytes(standard.into_bytes())
                .unwrap()
                .crypto_suite(),
            CryptoSuite::PqStandard
        );
    }

    #[test]
    fn human_address_uses_nuls_prefix_without_version_or_separator() {
        let mainnet = Address::from_public_key(
            ChainId::new(1).unwrap(),
            AddressType::External,
            CryptoSuite::PqHigh,
            b"public-key",
        );
        let testnet = Address::from_public_key(
            ChainId::new(2).unwrap(),
            AddressType::External,
            CryptoSuite::PqHigh,
            b"public-key",
        );

        let mainnet_string = mainnet.to_string_address();
        let testnet_string = testnet.to_string_address();
        assert!(mainnet_string.starts_with("NULS"));
        assert!(testnet_string.starts_with("tNULS"));
        assert!(!mainnet_string.starts_with("NULS3"));
        assert!(!testnet_string.starts_with("tNULS3"));
        assert_eq!(
            Address::from_string_address(&mainnet_string).unwrap(),
            mainnet
        );
        assert_eq!(
            Address::from_string_address(&testnet_string).unwrap(),
            testnet
        );
    }

    #[test]
    fn human_address_rejects_network_prefix_mismatch() {
        let address = Address::from_public_key(
            ChainId::new(1).unwrap(),
            AddressType::External,
            CryptoSuite::PqHigh,
            b"public-key",
        );
        let body = &address.to_string_address()["NULS".len()..];
        assert_eq!(
            Address::from_string_address(&format!("tNULS{body}")).unwrap_err(),
            CoreError::InvalidAddressFormat
        );
    }
}
