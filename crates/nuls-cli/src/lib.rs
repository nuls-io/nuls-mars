use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::TcpStream;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use nuls_core::{Address, ChainId, CryptoSuite};
use nuls_crypto::{KeyPair, PqHighEngine};
use nuls_transaction::{PocTxDataV1, Transaction, VmType};
use rand_core::{OsRng, RngCore};
use serde_json::{json, Value};
use zeroize::Zeroizing;

const WALLET_MAGIC_V1: &[u8; 4] = b"NMW1";
const WALLET_MAGIC_V2: &[u8; 4] = b"NMW2";
const WALLET_SEED_BYTES: usize = 32;
const WALLET_V1_BYTES: usize = 4 + 2 + WALLET_SEED_BYTES;
const WALLET_V2_BYTES: usize = 4 + 2 + 1 + WALLET_SEED_BYTES;

pub struct Wallet {
    chain_id: ChainId,
    suite: CryptoSuite,
    seed: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for Wallet {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Wallet")
            .field("chain_id", &self.chain_id)
            .field("suite", &self.suite)
            .field("seed", &"<redacted>")
            .finish()
    }
}

impl Wallet {
    pub fn create(path: &Path, chain_id: ChainId) -> Result<Self, String> {
        Self::create_with_suite(path, chain_id, CryptoSuite::PqHigh)
    }

    pub fn create_with_suite(
        path: &Path,
        chain_id: ChainId,
        suite: CryptoSuite,
    ) -> Result<Self, String> {
        validate_wallet_suite(suite)?;
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        let wallet = Self {
            chain_id,
            suite,
            seed: Zeroizing::new(seed),
        };
        wallet.write_new(path)?;
        Ok(wallet)
    }

    pub fn import(path: &Path, chain_id: ChainId, seed_file: &Path) -> Result<Self, String> {
        Self::import_with_suite(path, chain_id, seed_file, CryptoSuite::PqHigh)
    }

    pub fn import_with_suite(
        path: &Path,
        chain_id: ChainId,
        seed_file: &Path,
        suite: CryptoSuite,
    ) -> Result<Self, String> {
        validate_wallet_suite(suite)?;
        validate_owner_only(seed_file)?;
        let bytes = fs::read(seed_file)
            .map_err(|error| format!("read seed file {}: {error}", seed_file.display()))?;
        let seed_bytes = match bytes.as_slice() {
            bytes if bytes.len() == WALLET_SEED_BYTES => bytes,
            [suite_id, seed @ ..]
                if suite == CryptoSuite::PqHigh
                    && *suite_id == CryptoSuite::PqHigh.id()
                    && seed.len() == WALLET_SEED_BYTES =>
            {
                seed
            }
            _ => {
                return Err(format!(
                    "seed file {} must contain exactly 32 seed bytes{}",
                    seed_file.display(),
                    if suite == CryptoSuite::PqHigh {
                        " (or 0x01 followed by 32 seed bytes)"
                    } else {
                        ""
                    }
                ));
            }
        };
        let seed: [u8; WALLET_SEED_BYTES] = seed_bytes
            .try_into()
            .map_err(|_| "seed length is invalid".to_owned())?;
        let wallet = Self {
            chain_id,
            suite,
            seed: Zeroizing::new(seed),
        };
        wallet.write_new(path)?;
        Ok(wallet)
    }

    pub fn open(path: &Path) -> Result<Self, String> {
        validate_owner_only(path)?;
        let bytes =
            fs::read(path).map_err(|error| format!("read wallet {}: {error}", path.display()))?;
        let (chain_id, suite, seed_bytes) =
            if bytes.len() == WALLET_V1_BYTES && &bytes[..4] == WALLET_MAGIC_V1 {
                (
                    ChainId::new(u16::from_be_bytes([bytes[4], bytes[5]]))
                        .map_err(|error| error.to_string())?,
                    CryptoSuite::Ed25519,
                    &bytes[6..],
                )
            } else if bytes.len() == WALLET_V2_BYTES && &bytes[..4] == WALLET_MAGIC_V2 {
                (
                    ChainId::new(u16::from_be_bytes([bytes[4], bytes[5]]))
                        .map_err(|error| error.to_string())?,
                    CryptoSuite::try_from(bytes[6]).map_err(|error| error.to_string())?,
                    &bytes[7..],
                )
            } else {
                return Err("wallet format is invalid".to_owned());
            };
        validate_wallet_suite(suite)?;
        let seed: [u8; WALLET_SEED_BYTES] = seed_bytes
            .try_into()
            .map_err(|_| "wallet seed length is invalid".to_owned())?;
        Ok(Self {
            chain_id,
            suite,
            seed: Zeroizing::new(seed),
        })
    }

    pub fn chain_id(&self) -> ChainId {
        self.chain_id
    }

    pub fn suite(&self) -> CryptoSuite {
        self.suite
    }

    pub fn address(&self) -> Address {
        self.key_pair().address(self.chain_id)
    }

    pub fn sign_transfer(
        &self,
        recipient: Address,
        amount: u128,
        nonce: u64,
        timestamp: u64,
    ) -> Result<Transaction, String> {
        let key_pair = self.key_pair();
        let mut transaction = Transaction::transfer(
            self.chain_id,
            key_pair.address(self.chain_id),
            recipient,
            amount,
            nonce,
            timestamp,
        );
        self.sign_transaction(&mut transaction, &key_pair)?;
        Ok(transaction)
    }

    pub fn sign_poc_transaction(
        &self,
        data: PocTxDataV1,
        nonce: u64,
        timestamp: u64,
    ) -> Result<Transaction, String> {
        let key_pair = self.key_pair();
        let mut transaction =
            Transaction::poc_user(self.chain_id, self.address(), data, nonce, timestamp)
                .map_err(|error| error.to_string())?;
        self.sign_transaction(&mut transaction, &key_pair)?;
        Ok(transaction)
    }

    pub fn evm_address(&self) -> Result<Address, String> {
        Err("EVM is disabled on the SHA3-512 / ML-DSA-87 v3 chain".to_owned())
    }

    pub fn sign_evm_contract_deploy(
        &self,
        bytecode: Vec<u8>,
        nonce: u64,
        timestamp: u64,
    ) -> Result<Transaction, String> {
        let _ = (bytecode, nonce, timestamp);
        Err("EVM raw transactions are disabled on the quantum-safe v3 chain".to_owned())
    }

    pub fn sign_evm_contract_call(
        &self,
        contract: Address,
        input: Vec<u8>,
        nonce: u64,
        timestamp: u64,
    ) -> Result<Transaction, String> {
        let _ = (contract, input, nonce, timestamp);
        Err("EVM raw transactions are disabled on the quantum-safe v3 chain".to_owned())
    }

    pub fn sign_contract_deploy(
        &self,
        vm_type: VmType,
        bytecode: Vec<u8>,
        nonce: u64,
        timestamp: u64,
    ) -> Result<Transaction, String> {
        self.sign_contract_deploy_with_gas(
            vm_type,
            bytecode,
            nonce,
            timestamp,
            nuls_transaction::EVM_DEFAULT_GAS_LIMIT,
        )
    }

    pub fn sign_contract_deploy_with_gas(
        &self,
        vm_type: VmType,
        bytecode: Vec<u8>,
        nonce: u64,
        timestamp: u64,
        gas_limit: u64,
    ) -> Result<Transaction, String> {
        if !matches!(
            vm_type,
            VmType::Evm | VmType::Svm | VmType::Move | VmType::Wasm
        ) {
            return Err(
                "v3 supports only native EVM/SVM/Move/WASM contract transactions signed with ML-DSA-87"
                    .to_owned(),
            );
        }
        let key_pair = self.key_pair();
        let mut transaction = Transaction::create_contract_with_gas(
            self.chain_id,
            key_pair.address(self.chain_id),
            vm_type,
            bytecode,
            nonce,
            timestamp,
            gas_limit,
        );
        self.sign_transaction(&mut transaction, &key_pair)?;
        Ok(transaction)
    }

    pub fn sign_contract_call(
        &self,
        vm_type: VmType,
        contract: Address,
        input: Vec<u8>,
        nonce: u64,
        timestamp: u64,
    ) -> Result<Transaction, String> {
        self.sign_contract_call_with_gas(
            vm_type,
            contract,
            input,
            nonce,
            timestamp,
            nuls_transaction::EVM_DEFAULT_GAS_LIMIT,
        )
    }

    pub fn sign_contract_call_with_gas(
        &self,
        vm_type: VmType,
        contract: Address,
        input: Vec<u8>,
        nonce: u64,
        timestamp: u64,
        gas_limit: u64,
    ) -> Result<Transaction, String> {
        if !matches!(
            vm_type,
            VmType::Evm | VmType::Svm | VmType::Move | VmType::Wasm
        ) {
            return Err(
                "v3 supports only native EVM/SVM/Move/WASM contract transactions signed with ML-DSA-87"
                    .to_owned(),
            );
        }
        let key_pair = self.key_pair();
        let mut transaction = Transaction::call_contract_with_gas(
            self.chain_id,
            key_pair.address(self.chain_id),
            vm_type,
            contract,
            input,
            nonce,
            timestamp,
            gas_limit,
        );
        self.sign_transaction(&mut transaction, &key_pair)?;
        Ok(transaction)
    }

    pub fn sign_contract_delete(
        &self,
        vm_type: VmType,
        contract: Address,
        nonce: u64,
        timestamp: u64,
    ) -> Result<Transaction, String> {
        if !matches!(
            vm_type,
            VmType::Evm | VmType::Svm | VmType::Move | VmType::Wasm
        ) {
            return Err(
                "v3 supports only native EVM/SVM/Move/WASM contract transactions signed with ML-DSA-87"
                    .to_owned(),
            );
        }
        let key_pair = self.key_pair();
        let mut transaction = Transaction::delete_contract(
            self.chain_id,
            key_pair.address(self.chain_id),
            vm_type,
            contract,
            nonce,
            timestamp,
        );
        self.sign_transaction(&mut transaction, &key_pair)?;
        Ok(transaction)
    }

    fn sign_transaction(
        &self,
        transaction: &mut Transaction,
        key_pair: &KeyPair,
    ) -> Result<(), String> {
        match self.suite {
            CryptoSuite::PqHigh => transaction
                .sign(&PqHighEngine, key_pair)
                .map(|_| ())
                .map_err(|error| error.to_string()),
            suite => Err(format!("unsupported wallet crypto suite: {suite:?}")),
        }
    }

    fn key_pair(&self) -> KeyPair {
        match self.suite {
            CryptoSuite::PqHigh => KeyPair::from_pq_high_seed(*self.seed),
            suite => panic!("validated wallet contains unsupported suite {suite:?}"),
        }
    }

    fn write_new(&self, path: &Path) -> Result<(), String> {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if !parent.exists() {
            return Err(format!(
                "wallet parent directory does not exist: {}",
                parent.display()
            ));
        }
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut file = options
            .open(path)
            .map_err(|error| format!("create wallet {}: {error}", path.display()))?;
        file.write_all(WALLET_MAGIC_V2)
            .and_then(|_| file.write_all(&self.chain_id.get().to_be_bytes()))
            .and_then(|_| file.write_all(&[self.suite.id()]))
            .and_then(|_| file.write_all(self.seed.as_slice()))
            .and_then(|_| file.sync_all())
            .map_err(|error| format!("write wallet {}: {error}", path.display()))?;
        validate_owner_only(path)
    }
}

fn validate_wallet_suite(suite: CryptoSuite) -> Result<(), String> {
    match suite {
        CryptoSuite::PqHigh => Ok(()),
        suite => Err(format!("wallet crypto suite is not supported: {suite:?}")),
    }
}

pub struct NativeRpcClient {
    host: String,
    port: u16,
    path: String,
    bearer: Option<Zeroizing<String>>,
}

impl NativeRpcClient {
    pub fn from_url(url: &str) -> Result<Self, String> {
        let rest = url.strip_prefix("http://").ok_or_else(|| {
            "RPC URL must use http:// for the local transition endpoint".to_owned()
        })?;
        let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
        let (host, port) = authority
            .rsplit_once(':')
            .ok_or_else(|| "RPC URL must include an explicit port".to_owned())?;
        let port = port
            .parse::<u16>()
            .map_err(|_| "RPC URL port is invalid".to_owned())?;
        if host.is_empty() {
            return Err("RPC URL host is empty".to_owned());
        }
        Ok(Self {
            host: host.to_owned(),
            port,
            path: format!("/{path}"),
            bearer: None,
        })
    }

    pub fn with_token_file(mut self, path: &Path) -> Result<Self, String> {
        validate_owner_only(path)?;
        let token =
            String::from_utf8(fs::read(path).map_err(|error| format!("read token file: {error}"))?)
                .map_err(|_| "token file must be UTF-8".to_owned())?;
        self.bearer = Some(Zeroizing::new(token.trim().to_owned()));
        Ok(self)
    }

    pub fn bearer_value(&self) -> Option<&str> {
        self.bearer.as_deref().map(String::as_str)
    }

    pub fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        let body = json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}).to_string();
        let mut stream = TcpStream::connect((self.host.as_str(), self.port))
            .map_err(|error| format!("connect RPC: {error}"))?;
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .map_err(|error| error.to_string())?;
        let authorization = self
            .bearer
            .as_ref()
            .map(|token| format!("Authorization: Bearer {}\r\n", token.as_str()))
            .unwrap_or_default();
        let request = format!(
            "POST {} HTTP/1.1\r\nHost: {}:{}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
            self.path,
            self.host,
            self.port,
            authorization,
            body.len(),
            body
        );
        stream
            .write_all(request.as_bytes())
            .map_err(|error| format!("write RPC request: {error}"))?;
        let mut response = String::new();
        stream
            .read_to_string(&mut response)
            .map_err(|error| format!("read RPC response: {error}"))?;
        let (_, body) = response
            .split_once("\r\n\r\n")
            .ok_or_else(|| "RPC response is malformed".to_owned())?;
        let value: Value =
            serde_json::from_str(body).map_err(|error| format!("decode RPC response: {error}"))?;
        if let Some(error) = value.get("error") {
            return Err(format!(
                "RPC {}: {}",
                error.get("code").and_then(Value::as_i64).unwrap_or(-32603),
                error
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown error")
            ));
        }
        value
            .get("result")
            .cloned()
            .ok_or_else(|| "RPC response has no result".to_owned())
    }
}

pub fn parse_address_hex(input: &str) -> Result<Address, String> {
    let bytes = decode_hex(input.trim_start_matches("0x"))?;
    Address::try_from_slice(&bytes).map_err(|error| error.to_string())
}

pub fn parse_address(input: &str) -> Result<Address, String> {
    let trimmed = input.trim();
    if trimmed.starts_with(Address::MAINNET_PREFIX) || trimmed.starts_with(Address::TESTNET_PREFIX)
    {
        return Address::from_string_address(trimmed).map_err(|error| error.to_string());
    }
    parse_address_hex(trimmed)
}

pub fn format_address(address: &Address) -> String {
    address.to_string_address()
}

pub fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

pub fn decode_hex(input: &str) -> Result<Vec<u8>, String> {
    if !input.len().is_multiple_of(2) {
        return Err("hex must have an even number of digits".to_owned());
    }
    (0..input.len())
        .step_by(2)
        .map(|index| {
            u8::from_str_radix(&input[index..index + 2], 16)
                .map_err(|_| "hex contains an invalid digit".to_owned())
        })
        .collect()
}

pub fn unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn validate_owner_only(path: &Path) -> Result<(), String> {
    let metadata =
        fs::metadata(path).map_err(|error| format!("read metadata {}: {error}", path.display()))?;
    #[cfg(unix)]
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(format!(
            "{} must have owner-only permissions",
            path.display()
        ));
    }
    if !metadata.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nuls_core::NulsHash;

    fn temp_path(label: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "nuls-cli-{label}-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    #[test]
    fn pq_high_wallet_round_trip_is_owner_only_and_debug_redacted() {
        let path = temp_path("wallet");
        let wallet = Wallet::create(&path, ChainId::new(2).unwrap()).unwrap();
        let address = wallet.address();
        assert_eq!(wallet.suite(), CryptoSuite::PqHigh);
        assert_eq!(address.crypto_suite(), CryptoSuite::PqHigh);
        assert!(!format!("{wallet:?}").contains(&hex_lower(wallet.seed.as_slice())));

        let bytes = fs::read(&path).unwrap();
        assert_eq!(&bytes[..4], WALLET_MAGIC_V2);
        assert_eq!(bytes[6], CryptoSuite::PqHigh.id());
        let reopened = Wallet::open(&path).unwrap();
        assert_eq!(reopened.address(), address);
        assert_eq!(reopened.chain_id().get(), 2);
        #[cfg(unix)]
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn pq_high_wallet_import_accepts_raw_and_tagged_seed_representations() {
        for tagged in [false, true] {
            let seed_path = temp_path(if tagged { "tagged-seed" } else { "raw-seed" });
            let wallet_path = temp_path(if tagged {
                "tagged-wallet"
            } else {
                "raw-wallet"
            });
            let mut seed = Vec::new();
            if tagged {
                seed.push(CryptoSuite::PqHigh.id());
            }
            seed.extend_from_slice(&[7u8; WALLET_SEED_BYTES]);
            fs::write(&seed_path, seed).unwrap();
            #[cfg(unix)]
            fs::set_permissions(&seed_path, fs::Permissions::from_mode(0o600)).unwrap();

            let wallet =
                Wallet::import(&wallet_path, ChainId::new(2).unwrap(), &seed_path).unwrap();
            assert_eq!(wallet.suite(), CryptoSuite::PqHigh);
            assert_eq!(wallet.address().crypto_suite(), CryptoSuite::PqHigh);
            fs::remove_file(seed_path).unwrap();
            fs::remove_file(wallet_path).unwrap();
        }
    }

    #[test]
    fn v3_wallet_rejects_legacy_suites_and_wallet_files() {
        let path = temp_path("legacy-suite");
        assert!(Wallet::create_with_suite(
            &path,
            ChainId::new(2).unwrap(),
            CryptoSuite::PqStandard
        )
        .is_err());
        assert!(!path.exists());

        let legacy_path = temp_path("legacy-wallet");
        let mut bytes = Vec::new();
        bytes.extend_from_slice(WALLET_MAGIC_V1);
        bytes.extend_from_slice(&2u16.to_be_bytes());
        bytes.extend_from_slice(&[3u8; WALLET_SEED_BYTES]);
        fs::write(&legacy_path, bytes).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&legacy_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(Wallet::open(&legacy_path).is_err());
        fs::remove_file(legacy_path).unwrap();
    }

    #[test]
    fn human_address_parser_round_trips_and_formats_without_version_marker() {
        let address = Address::from_public_key(
            ChainId::new(2).unwrap(),
            nuls_core::AddressType::External,
            CryptoSuite::PqHigh,
            b"cli-human-address",
        );
        let human = format_address(&address);
        assert!(human.starts_with("tNULS"));
        assert!(!human.starts_with("tNULS3"));
        assert_eq!(parse_address(&human).unwrap(), address);
        assert_eq!(
            parse_address(&hex_lower(address.as_bytes())).unwrap(),
            address
        );
    }

    #[test]
    fn pq_high_wallet_signs_and_verifies_native_transfer() {
        let path = temp_path("transfer");
        let wallet = Wallet::create(&path, ChainId::new(2).unwrap()).unwrap();
        let recipient = Address::from_public_key_hash(
            ChainId::new(2).unwrap(),
            nuls_core::AddressType::External,
            CryptoSuite::PqHigh,
            [7; NulsHash::LENGTH],
        );

        let transaction = wallet.sign_transfer(recipient, 42, 0, 1).unwrap();
        let signature = transaction.signatures.first().unwrap();
        assert_eq!(signature.suite, CryptoSuite::PqHigh);
        assert_eq!(signature.public_key.len(), 2_592);
        assert_eq!(signature.signature.len(), 4_627);
        transaction
            .verify_authorization_with_registry(&nuls_crypto::CryptoRegistry::new())
            .unwrap();
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn pq_wallet_signs_owner_poc_transactions_and_rejects_system_penalties() {
        let path = temp_path("poc");
        let wallet = Wallet::create(&path, ChainId::new(2).unwrap()).unwrap();
        let transaction = wallet
            .sign_poc_transaction(
                PocTxDataV1::RegisterAgent {
                    packing_address: wallet.address(),
                    reward_address: wallet.address(),
                    deposit: 20_000_000_000_000_000,
                    commission_bps: 1100,
                },
                7,
                42,
            )
            .unwrap();
        transaction
            .verify_authorization_with_registry(&nuls_crypto::CryptoRegistry::new())
            .unwrap();
        assert_eq!(transaction.nonce, 7);
        assert_eq!(transaction.primary_sender().unwrap(), wallet.address());
        let mut changed = transaction.clone();
        changed.nonce += 1;
        assert!(changed
            .verify_authorization_with_registry(&nuls_crypto::CryptoRegistry::new())
            .is_err());
        assert!(wallet
            .sign_poc_transaction(
                PocTxDataV1::YellowCard {
                    agent_hash: NulsHash::digest(b"agent"),
                    round_index: 1,
                    slot_start: 1,
                    reference_height: 1,
                    evidence: vec![],
                },
                0,
                1
            )
            .is_err());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn v3_cli_allows_native_evm_and_refuses_raw_evm_signing() {
        let path = temp_path("contract-wallet");
        let wallet = Wallet::create(&path, ChainId::new(2).unwrap()).unwrap();
        let contract = Address::from_public_key_hash(
            ChainId::new(2).unwrap(),
            nuls_core::AddressType::Contract,
            CryptoSuite::PqHigh,
            [9; NulsHash::LENGTH],
        );
        assert!(wallet.evm_address().is_err());
        assert!(wallet.sign_evm_contract_deploy(vec![0], 0, 1).is_err());
        assert!(wallet
            .sign_evm_contract_call(contract, vec![1, 2], 1, 2)
            .is_err());
        let deploy = wallet
            .sign_contract_deploy(VmType::Evm, vec![0], 0, 1)
            .unwrap();
        assert_eq!(deploy.tx_type, nuls_transaction::TxType::CreateContract);
        assert_eq!(deploy.signatures[0].suite, CryptoSuite::PqHigh);
        let call = wallet
            .sign_contract_call(VmType::Evm, contract, vec![1, 2], 1, 2)
            .unwrap();
        assert_eq!(call.tx_type, nuls_transaction::TxType::CallContract);
        assert_eq!(call.signatures[0].suite, CryptoSuite::PqHigh);
        let svm_deploy = wallet
            .sign_contract_deploy(VmType::Svm, vec![0], 2, 3)
            .unwrap();
        assert_eq!(svm_deploy.tx_type, nuls_transaction::TxType::CreateContract);
        let svm_call = wallet
            .sign_contract_call(VmType::Svm, contract, vec![1, 2], 3, 4)
            .unwrap();
        assert_eq!(svm_call.tx_type, nuls_transaction::TxType::CallContract);
        let move_deploy = wallet
            .sign_contract_deploy(VmType::Move, vec![0], 4, 5)
            .unwrap();
        assert_eq!(
            move_deploy.tx_type,
            nuls_transaction::TxType::CreateContract
        );
        let move_call = wallet
            .sign_contract_call(VmType::Move, contract, vec![1, 2], 5, 6)
            .unwrap();
        assert_eq!(move_call.tx_type, nuls_transaction::TxType::CallContract);
        let wasm_deploy = wallet
            .sign_contract_deploy(VmType::Wasm, vec![0], 6, 7)
            .unwrap();
        assert_eq!(
            wasm_deploy.tx_type,
            nuls_transaction::TxType::CreateContract
        );
        let wasm_call = wallet
            .sign_contract_call(VmType::Wasm, contract, vec![1, 2], 7, 8)
            .unwrap();
        assert_eq!(wasm_call.tx_type, nuls_transaction::TxType::CallContract);
        let delete = wallet
            .sign_contract_delete(VmType::Move, contract, 8, 9)
            .unwrap();
        assert_eq!(delete.tx_type, nuls_transaction::TxType::DeleteContract);
        assert_eq!(delete.signatures[0].suite, CryptoSuite::PqHigh);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn rpc_url_requires_explicit_local_http_shape() {
        assert!(NativeRpcClient::from_url("http://127.0.0.1:18003/v1/native/jsonrpc").is_ok());
        assert!(NativeRpcClient::from_url("https://example.com").is_err());
        assert!(NativeRpcClient::from_url("http://example.com").is_err());
    }
}
