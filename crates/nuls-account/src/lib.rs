//! Minimal account state, signed transfer application, and hardened storage for
//! opaque secret blobs.
//!
//! [`SecretFileStore`] provides filesystem permissions, atomic no-replace
//! creation, crash recovery, and zeroization of buffers returned by reads. It
//! deliberately does **not** encrypt data. Plaintext private keys, seeds,
//! mnemonic phrases, or passwords must never be passed to it in production.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::fs::{self, File, OpenOptions};
#[cfg(unix)]
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
#[cfg(unix)]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(unix)]
use std::sync::{Mutex, OnceLock};

use nuls_core::{Address, Amount, ChainId};
use nuls_crypto::{CryptoEngine, CryptoRegistry, KeyPair};
use nuls_transaction::{MultiSigAccountDataV1, Transaction};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

const MAX_SECRET_BLOB_BYTES: usize = 1024 * 1024;
#[cfg(unix)]
const SECRET_STORE_LOCK_FILE: &str = ".nuls-account-secret.lock";
#[cfg(unix)]
const SECRET_STORE_TEMP_PREFIX: &str = ".nuls-account-secret.tmp.";

#[cfg(unix)]
static SECRET_STORE_PROCESS_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
#[cfg(unix)]
static SECRET_STORE_TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

pub type Result<T> = std::result::Result<T, AccountError>;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AccountError {
    #[error("account not found")]
    AccountNotFound,
    #[error("insufficient balance: available {available}, required {required}")]
    InsufficientBalance { available: Amount, required: Amount },
    #[error("invalid nonce: expected {expected}, got {actual}")]
    InvalidNonce { expected: u64, actual: u64 },
    #[error("amount arithmetic overflow")]
    AmountOverflow,
    #[error("transaction validation failed: {0}")]
    Transaction(String),
}

pub type SecretStoreResult<T> = std::result::Result<T, SecretStoreError>;

/// Errors from the additive secret-file primitive. This is intentionally
/// separate from [`AccountError`] so existing exhaustive matches on account
/// state/transfer failures remain source-compatible.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SecretStoreError {
    #[error("secret blob must contain between 1 and {MAX_SECRET_BLOB_BYTES} bytes")]
    InvalidSecretBlob,
    #[error("invalid secret file name")]
    InvalidSecretFileName,
    #[error("secret file already exists")]
    SecretFileAlreadyExists,
    #[error("secret store directory is not an owner-only regular directory")]
    UnsafeSecretDirectory,
    #[error("secret store entry is not an owner-only regular file")]
    UnsafeSecretFile,
    #[error("secret file commit outcome is uncertain; operator inspection is required")]
    SecretFileCommitUncertain,
    #[error("secret store is unsupported on this platform")]
    SecretStoreUnsupportedPlatform,
    #[error("secret store {operation} failed ({kind:?})")]
    SecretStoreIo {
        operation: &'static str,
        kind: io::ErrorKind,
    },
    #[error("production account storage is unavailable ({availability:?})")]
    ProductionAccountStorageUnavailable {
        availability: AccountStorageAvailability,
    },
}

/// Release-readiness of account secret persistence.
///
/// The current filesystem primitive is experimental because it does not
/// provide encryption, password derivation, key generation, or a complete
/// keystore format. `Approved` is reserved for a future reviewed provider and
/// cannot be selected on [`SecretFileStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AccountStorageAvailability {
    Unavailable,
    Experimental,
    Approved,
}

/// Reports the readiness of the account secret-storage subsystem shipped by
/// this crate. This remains experimental until encryption, key derivation, and
/// keystore lifecycle support are implemented and reviewed.
pub const fn account_storage_availability() -> AccountStorageAvailability {
    AccountStorageAvailability::Experimental
}

/// Fail-closed production admission gate for account secret storage.
pub fn validate_account_storage_for_production() -> SecretStoreResult<()> {
    let availability = account_storage_availability();
    if availability == AccountStorageAvailability::Approved {
        Ok(())
    } else {
        Err(SecretStoreError::ProductionAccountStorageUnavailable { availability })
    }
}

/// A heap buffer that is wiped when dropped.
///
/// This wrapper does not encrypt its contents. In production it may only hold
/// an already-encrypted, authenticated keystore envelope while it is being
/// passed to or returned from [`SecretFileStore`].
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretBlob(Vec<u8>);

impl SecretBlob {
    pub fn new(mut bytes: Vec<u8>) -> SecretStoreResult<Self> {
        if bytes.is_empty() || bytes.len() > MAX_SECRET_BLOB_BYTES {
            bytes.zeroize();
            return Err(SecretStoreError::InvalidSecretBlob);
        }
        Ok(Self(bytes))
    }

    /// Exposes the secret buffer to the caller. The returned slice must not be
    /// logged, serialized to an untrusted sink, or retained after this value is
    /// dropped.
    pub fn expose_secret(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SecretBlob {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SecretBlob")
            .field("len", &self.0.len())
            .finish_non_exhaustive()
    }
}

/// Owner-only, crash-safe storage for an opaque secret blob.
///
/// This type provides no confidentiality by itself. It is intentionally marked
/// experimental and always fails production validation until a reviewed
/// encryption and password/KMS layer owns the bytes passed to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretFileStore {
    directory: PathBuf,
}

impl SecretFileStore {
    /// Opens an existing dedicated directory. On Unix the directory must be
    /// owned by the effective user, grant no group/world permissions, grant the
    /// owner read/write/execute access, and must not be a symbolic link.
    pub fn open(directory: impl AsRef<Path>) -> SecretStoreResult<Self> {
        #[cfg(unix)]
        {
            let directory = validate_secret_directory(directory.as_ref())?;
            let store = Self { directory };
            store.with_exclusive_lock(|| store.recover_incomplete_writes_locked())?;
            Ok(store)
        }

        #[cfg(not(unix))]
        {
            let _ = directory;
            Err(SecretStoreError::SecretStoreUnsupportedPlatform)
        }
    }

    pub fn availability(&self) -> AccountStorageAvailability {
        account_storage_availability()
    }

    pub fn validate_for_production(&self) -> SecretStoreResult<()> {
        validate_account_storage_for_production()
    }

    /// Atomically creates `name` without replacing any existing directory
    /// entry. A successful return means both the file and parent directory have
    /// been synchronized to stable storage as far as the operating system can
    /// guarantee.
    pub fn create_new(&self, name: &str, blob: &SecretBlob) -> SecretStoreResult<()> {
        #[cfg(unix)]
        {
            validate_secret_file_name(name)?;
            self.with_exclusive_lock(|| self.create_new_locked(name, blob))
        }

        #[cfg(not(unix))]
        {
            let _ = (name, blob);
            Err(SecretStoreError::SecretStoreUnsupportedPlatform)
        }
    }

    /// Reads one owner-only regular file without following symbolic links.
    pub fn read(&self, name: &str) -> SecretStoreResult<SecretBlob> {
        #[cfg(unix)]
        {
            validate_secret_file_name(name)?;
            self.with_exclusive_lock(|| self.read_locked(name))
        }

        #[cfg(not(unix))]
        {
            let _ = name;
            Err(SecretStoreError::SecretStoreUnsupportedPlatform)
        }
    }

    #[cfg(unix)]
    fn with_exclusive_lock<T>(
        &self,
        operation: impl FnOnce() -> SecretStoreResult<T>,
    ) -> SecretStoreResult<T> {
        let process_lock = SECRET_STORE_PROCESS_LOCK.get_or_init(|| Mutex::new(()));
        let _process_guard = process_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        validate_secret_directory(&self.directory)?;
        let lock_path = self.directory.join(SECRET_STORE_LOCK_FILE);
        reject_unsafe_existing_entry(&lock_path, false)?;
        let lock_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(&lock_path)
            .map_err(|error| map_open_error("open lock file", error))?;
        validate_open_secret_file(&lock_file)?;
        // SAFETY: `lock_file` owns this valid descriptor for the duration of
        // the call and remains alive until after `operation` returns.
        if unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(io_error("lock secret store", io::Error::last_os_error()));
        }

        // The open file descriptor owns the advisory lock until it is dropped,
        // including during unwinding. Revalidate the directory while locked so
        // later chmod/replacement cannot silently weaken a previously opened
        // store.
        validate_secret_directory(&self.directory)?;
        operation()
    }

    #[cfg(unix)]
    fn create_new_locked(&self, name: &str, blob: &SecretBlob) -> SecretStoreResult<()> {
        let target_path = self.directory.join(name);
        reject_unsafe_existing_entry(&target_path, true)?;

        let (temporary_path, mut temporary_file) = self.create_temporary_file()?;
        let write_result = (|| {
            temporary_file
                .write_all(blob.expose_secret())
                .map_err(|error| io_error("write temporary file", error))?;
            temporary_file
                .sync_all()
                .map_err(|error| io_error("sync temporary file", error))?;
            validate_open_secret_file(&temporary_file)?;

            match fs::hard_link(&temporary_path, &target_path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    return match fs::symlink_metadata(&target_path) {
                        Ok(metadata) if is_safe_secret_file_metadata(&metadata) => {
                            Err(SecretStoreError::SecretFileAlreadyExists)
                        }
                        Ok(_) => Err(SecretStoreError::UnsafeSecretFile),
                        Err(metadata_error) => {
                            Err(io_error("inspect conflicting secret file", metadata_error))
                        }
                    };
                }
                Err(error) => return Err(io_error("link secret file", error)),
            }
            validate_secret_link_matches_open_file(&temporary_file, &target_path)?;

            if let Err(error) = sync_directory(&self.directory) {
                return Err(match error {
                    SecretStoreError::SecretStoreIo { .. } => {
                        SecretStoreError::SecretFileCommitUncertain
                    }
                    other => other,
                });
            }

            drop(temporary_file);
            fs::remove_file(&temporary_path)
                .map_err(|_| SecretStoreError::SecretFileCommitUncertain)?;
            sync_directory(&self.directory)
                .map_err(|_| SecretStoreError::SecretFileCommitUncertain)?;
            Ok(())
        })();

        if write_result.is_err() {
            let _ = fs::remove_file(&temporary_path);
        }
        write_result
    }

    #[cfg(unix)]
    fn read_locked(&self, name: &str) -> SecretStoreResult<SecretBlob> {
        let target_path = self.directory.join(name);
        let metadata = fs::symlink_metadata(&target_path)
            .map_err(|error| io_error("inspect secret file", error))?;
        if !is_safe_secret_file_metadata(&metadata) {
            return Err(SecretStoreError::UnsafeSecretFile);
        }

        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(&target_path)
            .map_err(|error| map_open_error("open secret file", error))?;
        let open_metadata = validate_open_secret_file(&file)?;
        if open_metadata.len() == 0 || open_metadata.len() > MAX_SECRET_BLOB_BYTES as u64 {
            return Err(SecretStoreError::InvalidSecretBlob);
        }

        let mut blob = SecretBlob(Vec::with_capacity(open_metadata.len() as usize));
        (&mut file)
            .take((MAX_SECRET_BLOB_BYTES + 1) as u64)
            .read_to_end(&mut blob.0)
            .map_err(|error| io_error("read secret file", error))?;
        if blob.0.is_empty() || blob.0.len() > MAX_SECRET_BLOB_BYTES {
            return Err(SecretStoreError::InvalidSecretBlob);
        }
        Ok(blob)
    }

    #[cfg(unix)]
    fn recover_incomplete_writes_locked(&self) -> SecretStoreResult<()> {
        let entries = fs::read_dir(&self.directory)
            .map_err(|error| io_error("read secret directory", error))?;
        let mut removed_any = false;
        for entry in entries {
            let entry = entry.map_err(|error| io_error("read secret directory entry", error))?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if !name.starts_with(SECRET_STORE_TEMP_PREFIX) {
                continue;
            }

            let metadata = fs::symlink_metadata(entry.path())
                .map_err(|error| io_error("inspect temporary secret file", error))?;
            if !is_safe_secret_file_metadata(&metadata) {
                return Err(SecretStoreError::UnsafeSecretFile);
            }
            fs::remove_file(entry.path())
                .map_err(|error| io_error("remove temporary secret file", error))?;
            removed_any = true;
        }

        if removed_any {
            sync_directory(&self.directory)?;
        }
        Ok(())
    }

    #[cfg(unix)]
    fn create_temporary_file(&self) -> SecretStoreResult<(PathBuf, File)> {
        for _ in 0..128 {
            let sequence = SECRET_STORE_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let name = format!(
                "{SECRET_STORE_TEMP_PREFIX}{}.{sequence}",
                std::process::id()
            );
            let path = self.directory.join(name);
            match OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
                .open(&path)
            {
                Ok(file) => return Ok((path, file)),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(map_open_error("create temporary secret file", error)),
            }
        }
        Err(SecretStoreError::SecretStoreIo {
            operation: "allocate temporary secret file",
            kind: io::ErrorKind::AlreadyExists,
        })
    }
}

#[cfg(unix)]
fn validate_secret_file_name(name: &str) -> SecretStoreResult<()> {
    let bytes = name.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 128
        || bytes[0] == b'.'
        || !bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(SecretStoreError::InvalidSecretFileName);
    }
    Ok(())
}

#[cfg(unix)]
fn validate_secret_directory(path: &Path) -> SecretStoreResult<PathBuf> {
    let metadata =
        fs::symlink_metadata(path).map_err(|error| io_error("inspect secret directory", error))?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.uid() != effective_user_id()
        || metadata.mode() & 0o7077 != 0
        || metadata.mode() & 0o700 != 0o700
    {
        return Err(SecretStoreError::UnsafeSecretDirectory);
    }

    let canonical =
        fs::canonicalize(path).map_err(|error| io_error("canonicalize secret directory", error))?;
    let canonical_metadata = fs::symlink_metadata(&canonical)
        .map_err(|error| io_error("inspect canonical secret directory", error))?;
    if canonical_metadata.file_type().is_symlink()
        || !canonical_metadata.is_dir()
        || canonical_metadata.uid() != effective_user_id()
        || canonical_metadata.mode() & 0o7077 != 0
        || canonical_metadata.mode() & 0o700 != 0o700
    {
        return Err(SecretStoreError::UnsafeSecretDirectory);
    }
    Ok(canonical)
}

#[cfg(unix)]
fn is_safe_secret_file_metadata(metadata: &fs::Metadata) -> bool {
    metadata.file_type().is_file()
        && !metadata.file_type().is_symlink()
        && !metadata.file_type().is_block_device()
        && !metadata.file_type().is_char_device()
        && !metadata.file_type().is_fifo()
        && !metadata.file_type().is_socket()
        && metadata.uid() == effective_user_id()
        && metadata.mode() & 0o7177 == 0
        && metadata.mode() & 0o600 == 0o600
}

#[cfg(unix)]
fn validate_open_secret_file(file: &File) -> SecretStoreResult<fs::Metadata> {
    let metadata = file
        .metadata()
        .map_err(|error| io_error("inspect open secret file", error))?;
    if !is_safe_secret_file_metadata(&metadata) {
        return Err(SecretStoreError::UnsafeSecretFile);
    }
    Ok(metadata)
}

#[cfg(unix)]
fn validate_secret_link_matches_open_file(file: &File, path: &Path) -> SecretStoreResult<()> {
    let open_metadata = validate_open_secret_file(file)?;
    let linked_metadata = fs::symlink_metadata(path)
        .map_err(|error| io_error("inspect linked secret file", error))?;
    if !is_safe_secret_file_metadata(&linked_metadata)
        || linked_metadata.dev() != open_metadata.dev()
        || linked_metadata.ino() != open_metadata.ino()
    {
        return Err(SecretStoreError::UnsafeSecretFile);
    }
    Ok(())
}

#[cfg(unix)]
fn reject_unsafe_existing_entry(
    path: &Path,
    regular_is_already_exists: bool,
) -> SecretStoreResult<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if is_safe_secret_file_metadata(&metadata) && regular_is_already_exists => {
            Err(SecretStoreError::SecretFileAlreadyExists)
        }
        Ok(metadata) if is_safe_secret_file_metadata(&metadata) => Ok(()),
        Ok(_) => Err(SecretStoreError::UnsafeSecretFile),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(io_error("inspect secret store entry", error)),
    }
}

#[cfg(unix)]
fn sync_directory(directory: &Path) -> SecretStoreResult<()> {
    File::open(directory)
        .and_then(|directory_file| directory_file.sync_all())
        .map_err(|error| io_error("sync secret directory", error))
}

#[cfg(unix)]
fn io_error(operation: &'static str, error: io::Error) -> SecretStoreError {
    SecretStoreError::SecretStoreIo {
        operation,
        kind: error.kind(),
    }
}

#[cfg(unix)]
fn map_open_error(operation: &'static str, error: io::Error) -> SecretStoreError {
    if error.raw_os_error() == Some(libc::ELOOP) {
        SecretStoreError::UnsafeSecretFile
    } else {
        io_error(operation, error)
    }
}

#[cfg(unix)]
fn effective_user_id() -> u32 {
    // SAFETY: `geteuid` has no inputs or preconditions and does not access
    // caller-provided memory.
    unsafe { libc::geteuid() }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountState {
    pub address: Address,
    pub balance: Amount,
    pub nonce: u64,
}

#[derive(Debug, Default)]
pub struct AccountModule {
    accounts: HashMap<Address, AccountState>,
}

impl AccountModule {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn create_account(&mut self, chain_id: ChainId, keypair: &KeyPair) -> Address {
        let address = keypair.address(chain_id);
        self.accounts.entry(address).or_insert(AccountState {
            address,
            balance: 0,
            nonce: 0,
        });
        address
    }

    /// Creates the local account projection for a deterministic chain-level
    /// M-of-N account.  The canonical descriptor is validated and the ledger
    /// persists it on the first successful spend.
    pub fn create_multisig_account(
        &mut self,
        chain_id: ChainId,
        descriptor: &MultiSigAccountDataV1,
    ) -> Result<Address> {
        let address = descriptor
            .account_address(chain_id)
            .map_err(|err| AccountError::Transaction(err.to_string()))?;
        self.accounts.entry(address).or_insert(AccountState {
            address,
            balance: 0,
            nonce: 0,
        });
        Ok(address)
    }

    pub fn credit(&mut self, address: Address, amount: Amount) -> Result<()> {
        let account = self
            .accounts
            .get_mut(&address)
            .ok_or(AccountError::AccountNotFound)?;
        account.balance = account
            .balance
            .checked_add(amount)
            .ok_or(AccountError::AmountOverflow)?;
        Ok(())
    }

    pub fn account(&self, address: &Address) -> Option<&AccountState> {
        self.accounts.get(address)
    }

    pub fn account_count(&self) -> usize {
        self.accounts.len()
    }

    pub fn apply_transfer(
        &mut self,
        transaction: &Transaction,
        engine: &impl CryptoEngine,
    ) -> Result<()> {
        if transaction.is_multisig_sender() {
            transaction
                .verify_multisig_authorization_with_registry(&CryptoRegistry::new())
                .map_err(|err| AccountError::Transaction(err.to_string()))?;
        } else {
            transaction
                .verify_signature(engine)
                .map_err(|err| AccountError::Transaction(err.to_string()))?;
        }
        self.apply_verified_transfer(transaction)
    }

    pub fn apply_transfer_with_registry(
        &mut self,
        transaction: &Transaction,
        registry: &CryptoRegistry,
    ) -> Result<()> {
        transaction
            .verify_authorization_with_registry(registry)
            .map_err(|err| AccountError::Transaction(err.to_string()))?;
        self.apply_verified_transfer(transaction)
    }

    fn apply_verified_transfer(&mut self, transaction: &Transaction) -> Result<()> {
        let sender = transaction
            .primary_sender()
            .map_err(|err| AccountError::Transaction(err.to_string()))?;
        let recipient = transaction
            .primary_recipient()
            .map_err(|err| AccountError::Transaction(err.to_string()))?;
        let amount = transaction
            .transfer_amount()
            .map_err(|err| AccountError::Transaction(err.to_string()))?;
        let input_amount = transaction
            .transfer_input_amount()
            .map_err(|err| AccountError::Transaction(err.to_string()))?;

        let sender_state = self
            .accounts
            .get(&sender)
            .ok_or(AccountError::AccountNotFound)?;
        if sender_state.nonce != transaction.nonce {
            return Err(AccountError::InvalidNonce {
                expected: sender_state.nonce,
                actual: transaction.nonce,
            });
        }
        if sender_state.balance < input_amount {
            return Err(AccountError::InsufficientBalance {
                available: sender_state.balance,
                required: input_amount,
            });
        }
        let debited_balance = sender_state.balance - input_amount;
        let next_nonce = sender_state
            .nonce
            .checked_add(1)
            .ok_or(AccountError::AmountOverflow)?;

        if sender == recipient {
            let next_balance = debited_balance
                .checked_add(amount)
                .ok_or(AccountError::AmountOverflow)?;
            let state = self
                .accounts
                .get_mut(&sender)
                .expect("sender presence was validated before mutation");
            state.balance = next_balance;
            state.nonce = next_nonce;
            return Ok(());
        }

        let recipient_balance = self
            .accounts
            .get(&recipient)
            .ok_or(AccountError::AccountNotFound)?
            .balance;
        let credited_balance = recipient_balance
            .checked_add(amount)
            .ok_or(AccountError::AmountOverflow)?;

        // Every fallible validation and arithmetic operation completes before
        // either account is mutated, so an error cannot expose a half-applied
        // transfer to subsequent calls.
        let sender_state = self
            .accounts
            .get_mut(&sender)
            .expect("sender presence was validated before mutation");
        sender_state.balance = debited_balance;
        sender_state.nonce = next_nonce;

        let recipient_state = self
            .accounts
            .get_mut(&recipient)
            .expect("recipient presence was validated before mutation");
        recipient_state.balance = credited_balance;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nuls_core::{ChainId, NA_PER_NULS};
    use nuls_crypto::{Ed25519Engine, KeyPair};
    use nuls_transaction::Transaction;

    #[test]
    fn signed_transfer_debits_sender_credits_recipient_and_increments_nonce() {
        let engine = Ed25519Engine;
        let chain_id = ChainId::new(1).unwrap();
        let alice_key = KeyPair::from_ed25519_seed([1u8; 32]);
        let bob_key = KeyPair::from_ed25519_seed([2u8; 32]);
        let mut accounts = AccountModule::new();

        let alice = accounts.create_account(chain_id, &alice_key);
        let bob = accounts.create_account(chain_id, &bob_key);
        accounts.credit(alice, 10 * NA_PER_NULS).unwrap();

        let mut tx = Transaction::transfer(chain_id, alice, bob, 3 * NA_PER_NULS, 0, 1);
        tx.sign(&engine, &alice_key).unwrap();
        accounts.apply_transfer(&tx, &engine).unwrap();

        assert_eq!(accounts.account(&alice).unwrap().balance, 7 * NA_PER_NULS);
        assert_eq!(accounts.account(&alice).unwrap().nonce, 1);
        assert_eq!(accounts.account(&bob).unwrap().balance, 3 * NA_PER_NULS);
    }

    #[test]
    fn multisig_account_projection_accepts_threshold_transfer() {
        let chain_id = ChainId::new(1).unwrap();
        let first = KeyPair::from_ed25519_seed([91; 32]);
        let second = KeyPair::from_ed25519_seed([92; 32]);
        let recipient_key = KeyPair::from_ed25519_seed([93; 32]);
        let mut signers = vec![first.address(chain_id), second.address(chain_id)];
        signers.sort_by_key(|address| address.into_bytes());
        let descriptor = MultiSigAccountDataV1 {
            threshold: 2,
            signers,
        };

        let mut accounts = AccountModule::new();
        let multisig = accounts
            .create_multisig_account(chain_id, &descriptor)
            .unwrap();
        let recipient = accounts.create_account(chain_id, &recipient_key);
        accounts.credit(multisig, 10).unwrap();
        let mut transaction = Transaction::transfer(chain_id, multisig, recipient, 4, 0, 1);
        transaction.set_multisig_data(descriptor).unwrap();
        transaction.sign_multisig(&Ed25519Engine, &first).unwrap();
        transaction.sign_multisig(&Ed25519Engine, &second).unwrap();
        accounts
            .apply_transfer_with_registry(&transaction, &CryptoRegistry::new())
            .unwrap();

        assert_eq!(accounts.account(&multisig).unwrap().balance, 6);
        assert_eq!(accounts.account(&multisig).unwrap().nonce, 1);
        assert_eq!(accounts.account(&recipient).unwrap().balance, 4);
    }

    #[test]
    fn transfer_rejects_replay_nonce() {
        let engine = Ed25519Engine;
        let chain_id = ChainId::new(1).unwrap();
        let alice_key = KeyPair::from_ed25519_seed([1u8; 32]);
        let bob_key = KeyPair::from_ed25519_seed([2u8; 32]);
        let mut accounts = AccountModule::new();

        let alice = accounts.create_account(chain_id, &alice_key);
        let bob = accounts.create_account(chain_id, &bob_key);
        accounts.credit(alice, 10 * NA_PER_NULS).unwrap();

        let mut tx = Transaction::transfer(chain_id, alice, bob, NA_PER_NULS, 0, 1);
        tx.sign(&engine, &alice_key).unwrap();
        accounts.apply_transfer(&tx, &engine).unwrap();

        assert_eq!(
            accounts.apply_transfer(&tx, &engine).unwrap_err(),
            AccountError::InvalidNonce {
                expected: 1,
                actual: 0
            }
        );
    }

    #[test]
    fn serialized_signed_transfer_can_be_applied_with_registry() {
        let engine = Ed25519Engine;
        let registry = CryptoRegistry::new();
        let chain_id = ChainId::new(1).unwrap();
        let alice_key = KeyPair::from_ed25519_seed([1u8; 32]);
        let bob_key = KeyPair::from_ed25519_seed([2u8; 32]);
        let mut accounts = AccountModule::new();

        let alice = accounts.create_account(chain_id, &alice_key);
        let bob = accounts.create_account(chain_id, &bob_key);
        accounts.credit(alice, 10 * NA_PER_NULS).unwrap();

        let mut tx = Transaction::transfer(chain_id, alice, bob, 2 * NA_PER_NULS, 0, 1);
        tx.sign(&engine, &alice_key).unwrap();
        let decoded = Transaction::from_bytes(&tx.to_bytes()).unwrap();
        accounts
            .apply_transfer_with_registry(&decoded, &registry)
            .unwrap();

        assert_eq!(accounts.account(&alice).unwrap().balance, 8 * NA_PER_NULS);
        assert_eq!(accounts.account(&bob).unwrap().balance, 2 * NA_PER_NULS);
    }

    #[test]
    fn missing_recipient_does_not_partially_debit_sender() {
        let engine = Ed25519Engine;
        let chain_id = ChainId::new(1).unwrap();
        let alice_key = KeyPair::from_ed25519_seed([11u8; 32]);
        let bob_key = KeyPair::from_ed25519_seed([12u8; 32]);
        let mut accounts = AccountModule::new();
        let alice = accounts.create_account(chain_id, &alice_key);
        let bob = bob_key.address(chain_id);
        accounts.credit(alice, 10 * NA_PER_NULS).unwrap();

        let before = accounts.account(&alice).unwrap().clone();
        let mut tx = Transaction::transfer(chain_id, alice, bob, NA_PER_NULS, 0, 1);
        tx.sign(&engine, &alice_key).unwrap();

        assert_eq!(
            accounts.apply_transfer(&tx, &engine),
            Err(AccountError::AccountNotFound)
        );
        assert_eq!(accounts.account(&alice), Some(&before));
    }

    #[test]
    fn recipient_overflow_does_not_partially_debit_sender() {
        let engine = Ed25519Engine;
        let chain_id = ChainId::new(1).unwrap();
        let alice_key = KeyPair::from_ed25519_seed([13u8; 32]);
        let bob_key = KeyPair::from_ed25519_seed([14u8; 32]);
        let mut accounts = AccountModule::new();
        let alice = accounts.create_account(chain_id, &alice_key);
        let bob = accounts.create_account(chain_id, &bob_key);
        accounts.credit(alice, 10 * NA_PER_NULS).unwrap();
        accounts.credit(bob, u128::MAX).unwrap();

        let alice_before = accounts.account(&alice).unwrap().clone();
        let bob_before = accounts.account(&bob).unwrap().clone();
        let mut tx = Transaction::transfer(chain_id, alice, bob, NA_PER_NULS, 0, 1);
        tx.sign(&engine, &alice_key).unwrap();

        assert_eq!(
            accounts.apply_transfer(&tx, &engine),
            Err(AccountError::AmountOverflow)
        );
        assert_eq!(accounts.account(&alice), Some(&alice_before));
        assert_eq!(accounts.account(&bob), Some(&bob_before));
    }

    #[cfg(unix)]
    mod secret_file_store_tests {
        use super::*;
        use std::fs::{self, DirBuilder, OpenOptions};
        use std::io::Write;
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
        use std::path::{Path, PathBuf};
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::sync::{Arc, Barrier};

        static TEST_DIRECTORY_SEQUENCE: AtomicU64 = AtomicU64::new(0);

        struct TestDirectory(PathBuf);

        impl TestDirectory {
            fn new() -> Self {
                let sequence = TEST_DIRECTORY_SEQUENCE.fetch_add(1, Ordering::Relaxed);
                let path = std::env::temp_dir().join(format!(
                    "nuls-account-secret-store-test-{}-{sequence}",
                    std::process::id()
                ));
                let mut builder = DirBuilder::new();
                builder.mode(0o700);
                builder.create(&path).unwrap();
                Self(path)
            }

            fn path(&self) -> &Path {
                &self.0
            }
        }

        impl Drop for TestDirectory {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        #[test]
        fn secure_blob_creation_is_owner_only_and_never_replaces_existing_secret() {
            let directory = TestDirectory::new();
            let store = SecretFileStore::open(directory.path()).unwrap();
            let original = SecretBlob::new(b"authenticated-encrypted-envelope-a".to_vec()).unwrap();
            let replacement =
                SecretBlob::new(b"authenticated-encrypted-envelope-b".to_vec()).unwrap();

            store.create_new("validator.keystore", &original).unwrap();
            assert_eq!(
                fs::metadata(directory.path().join("validator.keystore"))
                    .unwrap()
                    .mode()
                    & 0o777,
                0o600
            );
            assert_eq!(
                store.create_new("validator.keystore", &replacement),
                Err(SecretStoreError::SecretFileAlreadyExists)
            );
            assert_eq!(
                store.read("validator.keystore").unwrap().expose_secret(),
                original.expose_secret()
            );
        }

        #[test]
        fn concurrent_secret_creation_has_one_winner_and_one_complete_file() {
            let directory = TestDirectory::new();
            let store = Arc::new(SecretFileStore::open(directory.path()).unwrap());
            let barrier = Arc::new(Barrier::new(3));
            let payloads = [vec![0x11; 4096], vec![0x22; 4096]];
            let mut workers = Vec::new();

            for payload in payloads.clone() {
                let store = Arc::clone(&store);
                let barrier = Arc::clone(&barrier);
                workers.push(std::thread::spawn(move || {
                    let payload = SecretBlob::new(payload).unwrap();
                    barrier.wait();
                    store.create_new("concurrent.keystore", &payload)
                }));
            }

            barrier.wait();
            let outcomes = workers
                .into_iter()
                .map(|worker| worker.join().unwrap())
                .collect::<Vec<_>>();
            assert_eq!(outcomes.iter().filter(|result| result.is_ok()).count(), 1);
            assert_eq!(
                outcomes
                    .iter()
                    .filter(|result| **result == Err(SecretStoreError::SecretFileAlreadyExists))
                    .count(),
                1
            );

            let stored = store.read("concurrent.keystore").unwrap();
            assert!(payloads
                .iter()
                .any(|payload| stored.expose_secret() == payload));
        }

        #[test]
        fn secret_store_holds_an_advisory_file_lock_during_operations() {
            let directory = TestDirectory::new();
            let store = SecretFileStore::open(directory.path()).unwrap();

            store
                .with_exclusive_lock(|| {
                    let competing_lock = OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(directory.path().join(SECRET_STORE_LOCK_FILE))
                        .unwrap();
                    assert_eq!(
                        // SAFETY: the competing file owns a valid descriptor
                        // and remains alive for this non-blocking lock attempt.
                        unsafe {
                            libc::flock(competing_lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB)
                        },
                        -1
                    );
                    assert_eq!(
                        std::io::Error::last_os_error().kind(),
                        std::io::ErrorKind::WouldBlock
                    );
                    Ok(())
                })
                .unwrap();
        }

        #[test]
        fn secret_link_identity_must_match_the_open_synced_temporary_file() {
            let directory = TestDirectory::new();
            let original_path = directory.path().join("original");
            let replacement_path = directory.path().join("replacement");
            let target_path = directory.path().join("target");
            let original = OpenOptions::new()
                .create_new(true)
                .read(true)
                .write(true)
                .mode(0o600)
                .open(&original_path)
                .unwrap();
            let replacement = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&replacement_path)
                .unwrap();
            drop(replacement);

            fs::hard_link(&original_path, &target_path).unwrap();
            assert_eq!(
                validate_secret_link_matches_open_file(&original, &target_path),
                Ok(())
            );

            fs::remove_file(&target_path).unwrap();
            fs::hard_link(&replacement_path, &target_path).unwrap();
            assert_eq!(
                validate_secret_link_matches_open_file(&original, &target_path),
                Err(SecretStoreError::UnsafeSecretFile)
            );
        }

        #[test]
        fn secret_store_rejects_symlinks_and_overly_broad_file_permissions() {
            use std::os::unix::fs::symlink;

            let directory = TestDirectory::new();
            let outside_directory = TestDirectory::new();
            let outside = outside_directory.path().join("outside.keystore");
            fs::write(&outside, b"outside-must-not-change").unwrap();
            symlink(&outside, directory.path().join("linked.keystore")).unwrap();
            let store = SecretFileStore::open(directory.path()).unwrap();
            let payload = SecretBlob::new(b"authenticated-encrypted-envelope".to_vec()).unwrap();

            assert_eq!(
                store.create_new("linked.keystore", &payload),
                Err(SecretStoreError::UnsafeSecretFile)
            );
            assert_eq!(fs::read(&outside).unwrap(), b"outside-must-not-change");

            let broad_path = directory.path().join("broad.keystore");
            let mut broad = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&broad_path)
                .unwrap();
            broad
                .write_all(b"authenticated-encrypted-envelope")
                .unwrap();
            broad.sync_all().unwrap();
            drop(broad);
            fs::set_permissions(&broad_path, fs::Permissions::from_mode(0o640)).unwrap();
            assert!(matches!(
                store.read("broad.keystore"),
                Err(SecretStoreError::UnsafeSecretFile)
            ));
        }

        #[test]
        fn secret_store_rejects_directory_and_lock_file_symlinks() {
            use std::os::unix::fs::symlink;

            let real_directory = TestDirectory::new();
            let link_parent = TestDirectory::new();
            let linked_directory = link_parent.path().join("linked-store");
            symlink(real_directory.path(), &linked_directory).unwrap();
            assert_eq!(
                SecretFileStore::open(&linked_directory),
                Err(SecretStoreError::UnsafeSecretDirectory)
            );

            let lock_target_directory = TestDirectory::new();
            let lock_target = lock_target_directory.path().join("lock-target");
            fs::write(&lock_target, b"must-not-change").unwrap();
            symlink(
                &lock_target,
                real_directory.path().join(SECRET_STORE_LOCK_FILE),
            )
            .unwrap();
            assert_eq!(
                SecretFileStore::open(real_directory.path()),
                Err(SecretStoreError::UnsafeSecretFile)
            );
            assert_eq!(fs::read(lock_target).unwrap(), b"must-not-change");
        }

        #[test]
        fn secret_blob_debug_and_errors_do_not_expose_secret_material() {
            let secret = "unique-secret-that-must-never-appear";
            let blob = SecretBlob::new(secret.as_bytes().to_vec()).unwrap();
            let debug = format!("{blob:?}");

            assert!(debug.contains("len"));
            assert!(!debug.contains(secret));

            let directory = TestDirectory::new();
            let store = SecretFileStore::open(directory.path()).unwrap();
            let error = store.read("missing.keystore").unwrap_err().to_string();
            assert!(!error.contains(directory.path().to_string_lossy().as_ref()));
            assert!(!error.contains(secret));
            assert_eq!(
                store.create_new("../escape.keystore", &blob),
                Err(SecretStoreError::InvalidSecretFileName)
            );
        }

        #[test]
        fn secret_store_recovers_only_safe_incomplete_temp_files() {
            let directory = TestDirectory::new();
            let temp_path = directory.path().join(".nuls-account-secret.tmp.crashed");
            let mut temp = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&temp_path)
                .unwrap();
            temp.write_all(b"partial").unwrap();
            temp.sync_all().unwrap();
            drop(temp);

            SecretFileStore::open(directory.path()).unwrap();
            assert!(!temp_path.exists());
        }

        #[test]
        fn account_secret_storage_is_experimental_and_fails_production_validation() {
            let directory = TestDirectory::new();
            let store = SecretFileStore::open(directory.path()).unwrap();

            assert_eq!(
                account_storage_availability(),
                AccountStorageAvailability::Experimental
            );
            assert_eq!(
                store.availability(),
                AccountStorageAvailability::Experimental
            );
            assert_eq!(
                validate_account_storage_for_production(),
                Err(SecretStoreError::ProductionAccountStorageUnavailable {
                    availability: AccountStorageAvailability::Experimental,
                })
            );
            assert_eq!(
                store.validate_for_production(),
                Err(SecretStoreError::ProductionAccountStorageUnavailable {
                    availability: AccountStorageAvailability::Experimental,
                })
            );
        }

        #[test]
        fn secret_store_requires_owner_only_directory() {
            let directory = TestDirectory::new();
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o750)).unwrap();

            assert_eq!(
                SecretFileStore::open(directory.path()),
                Err(SecretStoreError::UnsafeSecretDirectory)
            );
        }

        #[test]
        fn test_directories_are_owned_by_the_effective_user() {
            let directory = TestDirectory::new();
            assert_eq!(
                fs::metadata(directory.path()).unwrap().uid(),
                effective_user_id()
            );
        }
    }
}
