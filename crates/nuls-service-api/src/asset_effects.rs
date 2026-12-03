//! Bounded, side-effect-free asset extraction. No RPC, database or VM execution.
//!
//! EVM effects come only from successful receipt logs. Custom VM inputs are
//! decoded only against caller-supplied SHA-256 attestations covering the block
//! height. Current code alone does not prove historical code identity. Address
//! normalization validates bytes; it NEVER changes their crypto-suite marker.

use std::collections::{BTreeMap, BTreeSet};

use nuls_api_bridge::{BlockView, ContractCodeView, ReceiptLogView, ReceiptView, TransactionView};
use nuls_core::{Address, AddressType, CryptoSuite, NulsHash};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const MOVE_FIXTURE_SHA256: &str =
    "1a103e5ba05e383dceeaad1788d17f7580c6c0c3035483e06d8c4f4ef1fef7a0";
pub const SVM_FIXTURE_SHA256: &str =
    "a9e29096c8da94ebcc80101bfee694b43536e5b06ff3ff01b0defa6de257e56f";
/// Exact reviewed 30-byte SBPF program. Opt-in is NOT deployment evidence.
pub const SVM_ACCEPTANCE_SHA256: &str =
    "3c4ccc4ad7cd6e9918069b270d6df8302897bb7ed22b81e43ce5526e5eb7c63d";
pub const SVM_ACCEPTANCE_MAX_HOLDERS: usize = 256;
pub const SVM_ACCEPTANCE_MAX_LEDGER_BYTES: usize = 22_626;
pub const WASM_FIXTURE_SHA256: &str =
    "4b113ffd62132414fbf154c16bf577f3f7f5cc9c6847bdde74985e370a8ee168";
pub const EVM_FIXTURE_SHA256: &str =
    "d9d255e2f30cfb75c381467f4d63ecd285ff98cd913dfa691dde79eb5b575eec";
// Compiled and tested locally, NOT automatically approved by the old deployed
// fixture allowlist. A reviewer must explicitly opt in via allow_fixture.
pub const EVM_ACCEPTANCE_SHA256: &str =
    "5d0220d53d8fb807b6bc9ab746ba56ea786234233bd3fc322c959a359919a327";
pub const MOVE_ACCEPTANCE_SHA256: &str =
    "5580099aefa094465d306a7ac7099a9998ec9cffb8b97570ffc6f8fa01619c8b";
/// Opt-in, locally VM-tested candidate. This is not evidence of a deployment.
pub const WASM_ACCEPTANCE_SHA256: &str =
    "1c512ee665409e3843d3692e3871a4a05a12c5597831358be4c689b0dc8a0af3";
pub const WASM_ACCEPTANCE_MAX_HOLDERS: usize = 256;
pub const WASM_ACCEPTANCE_MAX_LEDGER_BYTES: usize = 22_626;
pub const MOVE_ACCEPTANCE_MAX_HOLDERS: usize = 1024;
const TRANSFER_TOPIC: &str = "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const MAX_TRANSACTIONS: usize = 8_192;
const MAX_LOGS: usize = 10_000;
const MAX_HOLDERS: usize = 10_000;
const MAX_CODE_BYTES: usize = 1024 * 1024;
const MAX_MOVE_INPUT: usize = 4096;
const MAX_PROOFS: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetEffectKind {
    Mint,
    Transfer,
    Burn,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetEffectSource {
    ReceiptLog,
    VerifiedFixtureInput,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetEffect {
    pub asset_id: String,
    pub vm_type: String,
    pub implementation_id: String,
    pub kind: AssetEffectKind,
    pub from: Option<String>,
    pub to: Option<String>,
    pub amount: String,
    pub transaction_hash: String,
    pub block_hash: String,
    pub block_height: u64,
    pub transaction_index: u32,
    pub effect_index: u64,
    pub source: AssetEffectSource,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetImplementation {
    Erc20TransferLog,
    Erc721TransferLog,
    MarsEvmTestTokenV1,
    MarsEvmAcceptanceV1,
    NulsSvmTokenV1,
    NulsSvmAcceptanceV2,
    MoveBalanceFixtureV1,
    MoveNativeFungibleNulsV1,
    Nrc20WasmV2,
    NulsWasmAcceptanceV1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationCapabilities {
    pub mint: bool,
    pub transfer: bool,
    pub burn: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryCapabilities {
    pub balance: bool,
    pub supply: bool,
    pub metadata: bool,
    pub complete_holder_snapshot: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImplementationCapabilities {
    pub label: String,
    /// An event signature is not a contract-compliance certificate.
    pub standard_compliance_verified: bool,
    pub extractable: OperationCapabilities,
    /// None for generic EVM logs: logs cannot prove callable mint/burn methods.
    pub callable: Option<OperationCapabilities>,
    pub queries: QueryCapabilities,
    pub receipt_asset_events: bool,
    pub evidence: String,
}

impl AssetImplementation {
    pub fn id(self) -> &'static str {
        match self {
            Self::Erc20TransferLog => "evm-erc20-transfer-log",
            Self::Erc721TransferLog => "evm-erc721-transfer-log",
            Self::MarsEvmTestTokenV1 => "mars-evm-test-token-v1",
            Self::MarsEvmAcceptanceV1 => "mars-evm-acceptance-v1",
            Self::NulsSvmTokenV1 => "nuls-svm-nstk1-v1",
            Self::NulsSvmAcceptanceV2 => "nuls-svm-acceptance-v2",
            Self::MoveBalanceFixtureV1 => "nuls-move-balance-fixture-v1",
            Self::MoveNativeFungibleNulsV1 => "move-native-fungible-nuls-v1",
            Self::Nrc20WasmV2 => "nuls-wasm-nrc20-v2",
            Self::NulsWasmAcceptanceV1 => "nuls-wasm-acceptance-v1",
        }
    }

    pub fn vm_type(self) -> &'static str {
        match self {
            Self::Erc20TransferLog
            | Self::Erc721TransferLog
            | Self::MarsEvmTestTokenV1
            | Self::MarsEvmAcceptanceV1 => "evm",
            Self::NulsSvmTokenV1 | Self::NulsSvmAcceptanceV2 => "svm",
            Self::MoveBalanceFixtureV1 | Self::MoveNativeFungibleNulsV1 => "move",
            Self::Nrc20WasmV2 | Self::NulsWasmAcceptanceV1 => "wasm",
        }
    }

    pub fn capabilities(self) -> ImplementationCapabilities {
        let ops = OperationCapabilities {
            mint: true,
            transfer: true,
            burn: true,
        };
        let no_queries = QueryCapabilities {
            balance: false,
            supply: false,
            metadata: false,
            complete_holder_snapshot: false,
        };
        let (label, extractable, callable, queries, events, evidence) = match self {
            Self::Erc20TransferLog => ("ERC-20 Transfer event shape (not compliance proof)", ops, None, no_queries, true, "Receipt: exactly 3 topics and uint256 data; zero-address issuance/destruction convention"),
            Self::Erc721TransferLog => ("ERC-721 Transfer event shape (not compliance proof)", ops, None, no_queries, true, "Receipt: exactly 4 topics, empty data; token ID encoded in asset_id"),
            Self::MarsEvmTestTokenV1 => {
                let extraction = OperationCapabilities { mint: true, transfer: true, burn: false };
                ("Mars EVM test token (ERC-20-shaped, constructor issuance only)", extraction, Some(OperationCapabilities { mint: false, transfer: true, burn: false }), QueryCapabilities { balance: true, supply: true, metadata: true, complete_holder_snapshot: false }, true, "MarsTestToken.sol: constructor supply; transfer/transferFrom; no public mint/burn")
            }
            Self::MarsEvmAcceptanceV1 => ("ERC-20 acceptance token (locally tested, not production audited)", ops, Some(ops), QueryCapabilities { balance:true,supply:true,metadata:true,complete_holder_snapshot:false }, true, "MarsAcceptanceToken.sol: owner mint, holder burn, allowance burnFrom, uint256 supply; EVM logs only"),
            Self::NulsSvmTokenV1 => {
                let ops = OperationCapabilities { mint: true, transfer: true, burn: false };
                ("NULS NSTK1 custom token (not SPL Token)", ops, Some(ops), QueryCapabilities { balance: true, supply: true, metadata: false, complete_holder_snapshot: true }, false, "NSTI1 opcode 0 initializes once; opcode 1 transfers; NSTK1 account snapshot")
            }
            Self::NulsSvmAcceptanceV2 => ("NULSNativeFungibleSVM-full72-u128-v2 custom acceptance token (not SPL Token)",ops,Some(ops),QueryCapabilities {balance:true,supply:true,metadata:true,complete_holder_snapshot:true},false,"Exact canonical 30-byte SBPF; NSTI2 creation-owner initialize/mint and full72 caller transfer/true burn; NSTK2 sorted 256-holder u128 ledger; isolated CF1 VM tested; requires explicit consensus activation and successful post-activation creation; not deployment proof"),
            Self::MoveBalanceFixtureV1 => {
                let ops = OperationCapabilities { mint: true, transfer: false, burn: false };
                ("Move Balance resource fixture (not Move FA)", ops, Some(ops), QueryCapabilities { balance: true, ..no_queries }, false, "0x42::MarsTestToken::Balance{value:u64}; mint uses move_to; no aggregate supply")
            }
            Self::MoveNativeFungibleNulsV1 => ("MoveNativeFungibleNULS custom acceptance token (not Move FA)", ops, Some(ops), QueryCapabilities { balance:true,supply:true,metadata:true,complete_holder_snapshot:true }, false, "0x43::MarsAcceptanceToken: signer-proof authentication, per-owner Ledger, u64 mint/transfer/burn and atomic nonzero holder enumeration capped at 1024"),
            Self::Nrc20WasmV2 => {
                let ops = OperationCapabilities { mint: true, transfer: true, burn: false };
                ("NRC20-WASM-v2 custom token (not CW20)", ops, Some(ops), QueryCapabilities { balance: true, supply: true, metadata: true, complete_holder_snapshot: false }, false, "89-byte custom input; owner mint and authenticated caller transfer; 16-byte LE query output")
            }
            Self::NulsWasmAcceptanceV1 => ("NULSNativeFungibleWASM-u128-v1 custom acceptance token (not CW20)",ops,Some(ops),QueryCapabilities {balance:true,supply:true,metadata:true,complete_holder_snapshot:true},false,"NWAI1 input; creation-owner initialize/mint, runtime-caller transfer/burn; NWAL1 sorted 256-holder atomic ledger; SHA3-512 full-address validation; actual ABI-v2 VM tested, not deployed"),
        };
        ImplementationCapabilities {
            label: label.into(),
            standard_compliance_verified: false,
            extractable,
            callable,
            queries,
            receipt_asset_events: events,
            evidence: evidence.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetImplementationEvidence {
    pub asset_id: String,
    pub contract: String,
    pub implementation_id: String,
    pub vm_type: String,
    pub code_sha256: Option<String>,
    pub execution_address: Option<String>,
    pub creation_transaction_hash: Option<String>,
    pub capabilities: ImplementationCapabilities,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnsupportedReason {
    LimitExceeded,
    MalformedBlock,
    MissingHistoricalInputs,
    MissingReceipt,
    DuplicateReceipt,
    ReceiptAssociationMismatch,
    UnknownFingerprint,
    HistoricalCodeUnverified,
    VmMismatch,
    MalformedInput,
    UnsupportedOperation,
    MalformedLog,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsupportedProof {
    pub transaction_hash: Option<String>,
    pub contract: Option<String>,
    pub reason: UnsupportedReason,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractionReport {
    pub effects: Vec<AssetEffect>,
    pub implementations: Vec<AssetImplementationEvidence>,
    pub unsupported: Vec<UnsupportedProof>,
    pub historical_inputs_complete: bool,
    pub receipts_complete: bool,
    pub proofs_truncated: bool,
}

impl Default for ExtractionReport {
    fn default() -> Self {
        Self {
            effects: vec![],
            implementations: vec![],
            unsupported: vec![],
            historical_inputs_complete: true,
            receipts_complete: true,
            proofs_truncated: false,
        }
    }
}

impl ExtractionReport {
    /// Complete *extraction coverage*, not holder-state or standard-compliance
    /// proof. Registry/input errors must also prevent a "complete history" claim.
    pub fn is_complete(&self) -> bool {
        self.historical_inputs_complete
            && self.receipts_complete
            && self.unsupported.is_empty()
            && !self.proofs_truncated
    }

    fn proof(
        &mut self,
        tx: Option<&str>,
        contract: Option<&str>,
        reason: UnsupportedReason,
        detail: impl Into<String>,
    ) {
        if self.unsupported.len() == MAX_PROOFS {
            self.proofs_truncated = true;
            return;
        }
        self.unsupported.push(UnsupportedProof {
            transaction_hash: tx.map(|s| s.chars().take(130).collect()),
            contract: contract.map(|s| s.chars().take(160).collect()),
            reason,
            detail: detail.into(),
        });
    }

    fn implementation(
        &mut self,
        asset_id: &str,
        contract: &str,
        implementation: AssetImplementation,
        fingerprint: Option<&str>,
    ) {
        self.implementations.push(AssetImplementationEvidence {
            asset_id: asset_id.into(),
            contract: contract.into(),
            implementation_id: implementation.id().into(),
            vm_type: implementation.vm_type().into(),
            code_sha256: fingerprint.map(str::to_owned),
            execution_address: None,
            creation_transaction_hash: None,
            capabilities: implementation.capabilities(),
        });
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodeError(pub &'static str);
impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for DecodeError {}
type DecodeResult<T> = Result<T, DecodeError>;

/// Inclusive, explicitly attested code-validity interval. Never infer this
/// interval from a latest-state contractCode response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodeEvidence {
    pub first_height: u64,
    pub last_height: u64,
    pub historical_code_verified: bool,
}

#[derive(Debug, Clone)]
struct Program {
    fingerprint: String,
    vm_type: String,
    implementation: Option<AssetImplementation>,
    evidence: CodeEvidence,
    identity: DeploymentIdentity,
    deployment_owner: Option<String>,
}

/// Display identity and execution state scope are deliberately independent.
/// Creation hash disambiguates independently created suite-01/suite-06 programs
/// that otherwise share a published canonical address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeploymentIdentity {
    pub asset_id: String,
    pub published_address: String,
    pub execution_address: String,
    pub creation_transaction_hash: String,
    pub creation_height: u64,
}

/// Empty by default. The caller owns the trust decision for the fingerprint
/// allowlist AND historical deployment attestation; declarations are not proof.
#[derive(Debug, Clone, Default)]
pub struct AssetEffectsConfig {
    allowlist: BTreeMap<String, AssetImplementation>,
    registry: BTreeMap<String, Program>,
    evm_aliases: BTreeMap<String, Vec<String>>,
    svm_acceptance_activation_height: Option<u64>,
}

impl AssetEffectsConfig {
    pub fn with_audited_fixtures() -> Self {
        let mut config = Self::default();
        for (hash, implementation) in [
            (
                MOVE_FIXTURE_SHA256,
                AssetImplementation::MoveBalanceFixtureV1,
            ),
            (SVM_FIXTURE_SHA256, AssetImplementation::NulsSvmTokenV1),
            (WASM_FIXTURE_SHA256, AssetImplementation::Nrc20WasmV2),
            (EVM_FIXTURE_SHA256, AssetImplementation::MarsEvmTestTokenV1),
        ] {
            config.allowlist.insert(hash.into(), implementation);
        }
        config
    }

    /// For independently reviewed bytecode using exactly the named fixture ABI.
    /// A standard name such as "CW20"/"Move FA" cannot select a decoder.
    pub fn allow_fixture(
        &mut self,
        fingerprint: &str,
        implementation: AssetImplementation,
    ) -> DecodeResult<()> {
        if self.allowlist.len() >= MAX_TRANSACTIONS {
            return Err(DecodeError("fingerprint allowlist limit exceeded"));
        }
        if matches!(
            implementation,
            AssetImplementation::Erc20TransferLog | AssetImplementation::Erc721TransferLog
        ) {
            return Err(DecodeError("EVM inputs are never decoded"));
        }
        let hash = hex(&decode_hex(fingerprint, 32)?);
        if hash.len() != 64 {
            return Err(DecodeError("SHA-256 fingerprint must be exactly 32 bytes"));
        }
        if (implementation == AssetImplementation::NulsWasmAcceptanceV1)
            != (hash == WASM_ACCEPTANCE_SHA256)
        {
            return Err(DecodeError(
                "WASM acceptance fingerprint differs from reviewed binary",
            ));
        }
        if (implementation == AssetImplementation::NulsSvmAcceptanceV2)
            != (hash == SVM_ACCEPTANCE_SHA256)
        {
            return Err(DecodeError(
                "SVM v2 fingerprint differs from reviewed canonical program",
            ));
        }
        if self
            .allowlist
            .get(&hash)
            .is_some_and(|existing| *existing != implementation)
        {
            return Err(DecodeError("fingerprint already has a different decoder"));
        }
        self.allowlist.insert(hash, implementation);
        Ok(())
    }

    /// Enables only the exact reviewed hash; does not register or deploy code.
    pub fn opt_in_wasm_acceptance(&mut self) -> DecodeResult<()> {
        self.allow_fixture(
            WASM_ACCEPTANCE_SHA256,
            AssetImplementation::NulsWasmAcceptanceV1,
        )
    }

    /// Caller supplies a reviewed consensus activation height, not readiness
    /// inferred by this extractor. Does not register or enroll any deployment.
    pub fn opt_in_svm_acceptance(&mut self, activation_height: u64) -> DecodeResult<()> {
        if activation_height == 0
            || self
                .svm_acceptance_activation_height
                .is_some_and(|existing| existing != activation_height)
        {
            return Err(DecodeError(
                "SVM v2 activation height missing or conflicts with config",
            ));
        }
        self.allow_fixture(
            SVM_ACCEPTANCE_SHA256,
            AssetImplementation::NulsSvmAcceptanceV2,
        )?;
        self.svm_acceptance_activation_height = Some(activation_height);
        Ok(())
    }

    /// Unlike legacy fixtures, V2 additionally needs a successful, matching
    /// creation receipt at/after activation. Caller verifies canonical history;
    /// no code-view-only enrollment and no NSTI1/NSTK1 migration is permitted.
    pub fn register_svm_acceptance_deployment(
        &mut self,
        code: &ContractCodeView,
        creation: &TransactionView,
        creation_receipt: &ReceiptView,
        evidence: CodeEvidence,
    ) -> DecodeResult<DeploymentIdentity> {
        if code_sha256(&decode_hex(&code.code_hex, 30)?) != SVM_ACCEPTANCE_SHA256 {
            return Err(DecodeError("SVM v2 deployment bytecode is not canonical"));
        }
        self.register_deployment_inner(code, creation, evidence, Some(creation_receipt))
    }

    /// `creation` must be a verified canonical type-15 transaction retaining
    /// its ORIGINAL contract address, not a display-normalized projection.
    /// If upstream has already discarded that address, refuse registration.
    /// The caller must verify canonicality; this pure module cannot fetch it.
    pub fn register_deployment(
        &mut self,
        code: &ContractCodeView,
        creation: &TransactionView,
        evidence: CodeEvidence,
    ) -> DecodeResult<DeploymentIdentity> {
        self.register_deployment_inner(code, creation, evidence, None)
    }

    fn register_deployment_inner(
        &mut self,
        code: &ContractCodeView,
        creation: &TransactionView,
        evidence: CodeEvidence,
        svm_creation_receipt: Option<&ReceiptView>,
    ) -> DecodeResult<DeploymentIdentity> {
        if evidence.first_height > evidence.last_height {
            return Err(DecodeError("invalid code evidence interval"));
        }
        if self.registry.len() >= MAX_TRANSACTIONS {
            return Err(DecodeError("program registry limit exceeded"));
        }
        if creation.transaction_type != 15 {
            return Err(DecodeError(
                "deployment proof must be a CreateContract transaction (15)",
            ));
        }
        let creation_height = creation
            .block_height
            .ok_or(DecodeError("creation height missing"))?;
        if creation_height > evidence.first_height
            || creation
                .block_hash
                .as_deref()
                .map(hash_key)
                .transpose()?
                .is_none()
        {
            return Err(DecodeError(
                "creation is not confirmed at or before the code interval",
            ));
        }
        let creation_hash = hash_key(&creation.hash)?;
        let address = parse_address(
            creation
                .contract_address
                .as_deref()
                .ok_or(DecodeError("original creation execution address missing"))?,
        )?;
        if address.address_type() != AddressType::Contract {
            return Err(DecodeError("program must have a contract address"));
        }
        let published = address.with_crypto_suite(CryptoSuite::PqHigh);
        let code_address = parse_address(&code.address)?;
        if code_address != address && code_address != published {
            return Err(DecodeError(
                "code view address differs from verified deployment",
            ));
        }
        let bytes = decode_hex(&code.code_hex, MAX_CODE_BYTES)?;
        if bytes.is_empty() {
            return Err(DecodeError("empty deployed code is not proof"));
        }
        let fingerprint = code_sha256(&bytes);
        let implementation = self.allowlist.get(&fingerprint).copied();
        if fingerprint == SVM_ACCEPTANCE_SHA256 {
            let activation = self
                .svm_acceptance_activation_height
                .ok_or(DecodeError("SVM v2 activation is not explicitly opted in"))?;
            let receipt = svm_creation_receipt.ok_or(DecodeError(
                "SVM v2 requires verified successful creation receipt",
            ))?;
            if implementation != Some(AssetImplementation::NulsSvmAcceptanceV2)
                || !evidence.historical_code_verified
                || address.chain_id().get() != 2
                || creation_height < activation
                || !receipt.success
                || hash_key(&receipt.transaction_hash)? != creation_hash
                || receipt.block_height != creation_height
                || hash_key(&receipt.block_hash)?
                    != hash_key(
                        creation
                            .block_hash
                            .as_deref()
                            .ok_or(DecodeError("creation block identity missing"))?,
                    )?
                || receipt
                    .contract_address
                    .as_deref()
                    .map(parse_address)
                    .transpose()?
                    != Some(address)
                || receipt.log_count != 0
                || !receipt.logs.is_empty()
            {
                return Err(DecodeError(
                    "SVM v2 successful canonical post-activation creation binding invalid",
                ));
            }
        }
        let vm_type = code
            .vm_type
            .as_deref()
            .ok_or(DecodeError("code VM metadata is missing"))?;
        if creation.vm_type.as_deref() != Some(vm_type) {
            return Err(DecodeError("creation VM differs from code view"));
        }
        if !matches!(vm_type, "svm" | "move" | "wasm" | "evm") {
            return Err(DecodeError("unsupported code VM"));
        }
        if implementation.is_some_and(|i| i.vm_type() != vm_type) {
            return Err(DecodeError("code VM does not match allowlisted decoder"));
        }
        let deployment_owner = if matches!(
            implementation,
            Some(
                AssetImplementation::NulsWasmAcceptanceV1
                    | AssetImplementation::NulsSvmAcceptanceV2
            )
        ) {
            let owner = parse_address(
                &creation
                    .inputs
                    .first()
                    .ok_or(DecodeError("acceptance creation owner missing"))?
                    .address,
            )?;
            if owner.chain_id() != address.chain_id() {
                return Err(DecodeError("acceptance creation owner chain mismatch"));
            }
            Some(hex(owner.as_bytes()))
        } else {
            None
        };
        let key = hex(address.as_bytes());
        if self.registry.contains_key(&key) {
            return Err(DecodeError(
                "duplicate program registration; use separate configs for code epochs",
            ));
        }
        let identity = DeploymentIdentity {
            asset_id: format!(
                "vm-token:{vm_type}:{}:deployment:{creation_hash}",
                hex(published.as_bytes())
            ),
            published_address: hex(published.as_bytes()),
            execution_address: key.clone(),
            creation_transaction_hash: creation_hash,
            creation_height,
        };
        if vm_type == "evm" {
            self.evm_aliases
                .entry(evm_address_alias(&address))
                .or_default()
                .push(key.clone());
        }
        self.registry.insert(
            key,
            Program {
                fingerprint,
                vm_type: vm_type.into(),
                implementation,
                evidence,
                identity: identity.clone(),
                deployment_owner,
            },
        );
        Ok(identity)
    }

    pub fn deployment(&self, execution_address: &str) -> DecodeResult<&DeploymentIdentity> {
        self.registry
            .get(&normalize_state_address(execution_address)?)
            .map(|p| &p.identity)
            .ok_or(DecodeError("unknown original execution binding"))
    }

    /// Returns data for a PRIVATE query-only adapter to send directly, without
    /// normalizing contract_address through an API display alias resolver.
    /// No network call or unsigned state-changing simulation is performed here.
    pub fn runtime_probe(
        &self,
        asset_id: &str,
        height: u64,
        operation: RuntimeProbeOperation,
        owner: Option<&Address>,
    ) -> DecodeResult<PrivateRuntimeProbe> {
        if asset_id.len() > 512 {
            return Err(DecodeError("runtime probe asset identity exceeds bound"));
        }
        let direct = self.registry.values().find(|p| {
            p.identity.asset_id == asset_id
                || (p.implementation == Some(AssetImplementation::MoveNativeFungibleNulsV1)
                    && move_acceptance_ledger_from_asset_id(&p.identity.asset_id, asset_id)
                        .is_some())
        });
        let program = if let Some(program) = direct {
            program
        } else {
            let alias = asset_id
                .strip_prefix("erc20:")
                .ok_or(DecodeError("unknown asset deployment"))?;
            let keys = self
                .evm_aliases
                .get(alias)
                .ok_or(DecodeError("unknown EVM asset alias"))?;
            if keys.len() != 1 {
                return Err(DecodeError(
                    "ambiguous EVM alias; use creation-specific execution binding",
                ));
            }
            self.registry.get(&keys[0]).expect("registered EVM alias")
        };
        let implementation = program
            .implementation
            .ok_or(DecodeError("code fingerprint not allowlisted"))?;
        if !program.evidence.historical_code_verified
            || height < program.evidence.first_height
            || height > program.evidence.last_height
        {
            return Err(DecodeError(
                "runtime probe code identity not verified at requested height",
            ));
        }
        let address = parse_address(&program.identity.execution_address)?;
        if owner.is_some_and(|o| o.chain_id() != address.chain_id()) {
            return Err(DecodeError("probe owner chain mismatch"));
        }
        let input = match (implementation, operation) {
            (
                AssetImplementation::MarsEvmTestTokenV1 | AssetImplementation::MarsEvmAcceptanceV1,
                RuntimeProbeOperation::Balance,
            ) => evm_balance_probe_input(owner.ok_or(DecodeError("balance probe owner missing"))?),
            (
                AssetImplementation::MarsEvmTestTokenV1 | AssetImplementation::MarsEvmAcceptanceV1,
                RuntimeProbeOperation::Supply,
            ) => evm_supply_probe_input(),
            (
                AssetImplementation::MarsEvmTestTokenV1 | AssetImplementation::MarsEvmAcceptanceV1,
                RuntimeProbeOperation::Name,
            ) => {
                vec![0x06, 0xfd, 0xde, 0x03]
            }
            (
                AssetImplementation::MarsEvmTestTokenV1 | AssetImplementation::MarsEvmAcceptanceV1,
                RuntimeProbeOperation::Symbol,
            ) => {
                vec![0x95, 0xd8, 0x9b, 0x41]
            }
            (
                AssetImplementation::MarsEvmTestTokenV1 | AssetImplementation::MarsEvmAcceptanceV1,
                RuntimeProbeOperation::Decimals,
            ) => {
                vec![0x31, 0x3c, 0xe5, 0x67]
            }
            (AssetImplementation::Nrc20WasmV2, RuntimeProbeOperation::Balance) => {
                wasm_balance_probe_input(owner.ok_or(DecodeError("balance probe owner missing"))?)
            }
            (AssetImplementation::Nrc20WasmV2, RuntimeProbeOperation::Supply) => {
                wasm_supply_probe_input()
            }
            (AssetImplementation::Nrc20WasmV2, RuntimeProbeOperation::Metadata) => {
                wasm_metadata_probe_input()
            }
            (AssetImplementation::NulsWasmAcceptanceV1, operation) => {
                let op = match operation {
                    RuntimeProbeOperation::Balance => WasmAcceptanceOperation::Balance,
                    RuntimeProbeOperation::Supply => WasmAcceptanceOperation::Supply,
                    RuntimeProbeOperation::Metadata => WasmAcceptanceOperation::Metadata,
                    RuntimeProbeOperation::AccountSnapshot => WasmAcceptanceOperation::Snapshot,
                    _ => return Err(DecodeError("query unsupported by WASM acceptance guest")),
                };
                encode_wasm_acceptance_input(
                    op,
                    if op == WasmAcceptanceOperation::Balance {
                        Some(owner.ok_or(DecodeError("WASM balance probe owner missing"))?)
                    } else {
                        None
                    },
                    0,
                )?
            }
            (AssetImplementation::MoveBalanceFixtureV1, RuntimeProbeOperation::Balance) => {
                move_balance_probe_input(owner.ok_or(DecodeError("balance probe owner missing"))?)
            }
            (AssetImplementation::MoveNativeFungibleNulsV1, operation) => {
                let ledger =
                    move_acceptance_ledger_from_asset_id(&program.identity.asset_id, asset_id);
                move_acceptance_probe_input(operation, ledger, owner.map(move_owner_address))?
            }
            (AssetImplementation::NulsSvmTokenV1, RuntimeProbeOperation::AccountSnapshot) => {
                Vec::new()
            }
            (AssetImplementation::NulsSvmAcceptanceV2, operation) => {
                let op = match operation {
                    RuntimeProbeOperation::Balance => SvmAcceptanceOperation::Balance,
                    RuntimeProbeOperation::Supply => SvmAcceptanceOperation::Supply,
                    RuntimeProbeOperation::Metadata => SvmAcceptanceOperation::Metadata,
                    RuntimeProbeOperation::AccountSnapshot => SvmAcceptanceOperation::Snapshot,
                    _ => {
                        return Err(DecodeError(
                            "query unsupported by SVM v2 acceptance program",
                        ))
                    }
                };
                encode_svm_acceptance_input(
                    op,
                    if op == SvmAcceptanceOperation::Balance {
                        Some(owner.ok_or(DecodeError("SVM v2 balance probe owner missing"))?)
                    } else {
                        None
                    },
                    0,
                    address.chain_id().get(),
                )?
            }
            _ => return Err(DecodeError("query unsupported by verified fixture")),
        };
        if implementation.vm_type() == "move" && owner.is_none() {
            return Err(DecodeError("Move query requires a caller"));
        }
        Ok(PrivateRuntimeProbe {
            asset_id: asset_id.into(),
            published_address: program.identity.published_address.clone(),
            contract_address: program.identity.execution_address.clone(),
            caller_address: owner.map(|o| hex(o.as_bytes())).or_else(|| {
                (implementation == AssetImplementation::NulsSvmAcceptanceV2)
                    .then(|| program.deployment_owner.clone())
                    .flatten()
            }),
            input_hex: hex(&input),
            code_sha256: program.fingerprint.clone(),
            creation_transaction_hash: program.identity.creation_transaction_hash.clone(),
            method: if implementation == AssetImplementation::NulsSvmTokenV1
                && operation == RuntimeProbeOperation::AccountSnapshot
            {
                "nuls_v1_svmAccountData".into()
            } else if implementation.vm_type() == "evm" {
                "eth_call".into()
            } else {
                "nuls_v1_contractSimulate".into()
            },
            evm_contract_alias: (implementation.vm_type() == "evm")
                .then(|| evm_address_alias(&address)),
            gas_limit: if implementation == AssetImplementation::NulsSvmTokenV1
                && operation == RuntimeProbeOperation::AccountSnapshot
            {
                0
            } else if implementation == AssetImplementation::NulsWasmAcceptanceV1 {
                16_000_000
            } else if implementation == AssetImplementation::NulsSvmAcceptanceV2 {
                2_000_000
            } else {
                1_000_000
            },
            // Existing RPC queries latest even with historical code evidence.
            requested_code_height: height,
            state_is_latest_unanchored: true,
        })
    }

    /// Validates a current snapshot against this deployment's ORIGINAL owner.
    /// This checks content, not a historical state proof or at-height query.
    pub fn verify_wasm_acceptance_snapshot(
        &self,
        asset_id: &str,
        output: &[u8],
    ) -> DecodeResult<WasmAcceptanceSnapshot> {
        if asset_id.len() > 512 {
            return Err(DecodeError("asset identity exceeds bound"));
        }
        let program = self
            .registry
            .values()
            .find(|p| p.identity.asset_id == asset_id)
            .ok_or(DecodeError("unknown deployment for snapshot"))?;
        if program.implementation != Some(AssetImplementation::NulsWasmAcceptanceV1) {
            return Err(DecodeError(
                "snapshot requires reviewed WASM acceptance implementation",
            ));
        }
        let snapshot = decode_wasm_acceptance_snapshot(output)?;
        let contract = parse_address(&program.identity.execution_address)?;
        if snapshot.chain_id != contract.chain_id().get()
            || program.deployment_owner.as_deref() != Some(snapshot.authority.as_str())
        {
            return Err(DecodeError(
                "snapshot authority/chain differs from verified creation",
            ));
        }
        Ok(snapshot)
    }

    /// Full NSTK2 checksum/conservation check against the original deployment
    /// authority. Does not turn an unanchored latest-state query into history.
    pub fn verify_svm_acceptance_snapshot(
        &self,
        asset_id: &str,
        output: &[u8],
    ) -> DecodeResult<SvmAcceptanceSnapshot> {
        if asset_id.len() > 512 {
            return Err(DecodeError("asset identity exceeds bound"));
        }
        let program = self
            .registry
            .values()
            .find(|p| p.identity.asset_id == asset_id)
            .ok_or(DecodeError("unknown deployment for SVM v2 snapshot"))?;
        if program.implementation != Some(AssetImplementation::NulsSvmAcceptanceV2) {
            return Err(DecodeError(
                "snapshot requires reviewed SVM v2 acceptance implementation",
            ));
        }
        let snapshot = decode_svm_acceptance_snapshot(output)?;
        let contract = parse_address(&program.identity.execution_address)?;
        if snapshot.chain_id != contract.chain_id().get()
            || program.deployment_owner.as_deref() != Some(snapshot.authority.as_str())
        {
            return Err(DecodeError(
                "SVM v2 snapshot authority/chain differs from verified creation",
            ));
        }
        Ok(snapshot)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeProbeOperation {
    Balance,
    Supply,
    Metadata,
    AccountSnapshot,
    Name,
    Symbol,
    Decimals,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateRuntimeProbe {
    pub asset_id: String,
    pub published_address: String,
    /// ORIGINAL validated 72 bytes; do not replace with code view address.
    pub contract_address: String,
    pub caller_address: Option<String>,
    pub input_hex: String,
    pub gas_limit: u64,
    pub method: String,
    pub evm_contract_alias: Option<String>,
    pub code_sha256: String,
    pub creation_transaction_hash: String,
    pub requested_code_height: u64,
    pub state_is_latest_unanchored: bool,
}

pub fn code_sha256(code: &[u8]) -> String {
    hex(&Sha256::digest(code))
}

/// Accepts raw/prefixed hex or human addresses without changing address bytes.
pub fn normalize_state_address(value: &str) -> DecodeResult<String> {
    Ok(hex(parse_address(value)?.as_bytes()))
}

fn parse_address(value: &str) -> DecodeResult<Address> {
    if value.len() > 160 {
        return Err(DecodeError("address length exceeds bound"));
    }
    if value.starts_with(Address::MAINNET_PREFIX) || value.starts_with(Address::TESTNET_PREFIX) {
        Address::from_string_address(value).map_err(|_| DecodeError("invalid address"))
    } else {
        Address::try_from_slice(&decode_hex(value, 72)?).map_err(|_| DecodeError("invalid address"))
    }
}

fn decode_hex(value: &str, max_bytes: usize) -> DecodeResult<Vec<u8>> {
    let raw = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);
    if raw.len() > max_bytes.saturating_mul(2) || !raw.len().is_multiple_of(2) {
        return Err(DecodeError("hex length outside bounds"));
    }
    raw.as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let nibble = |c: u8| match c {
                b'0'..=b'9' => Some(c - b'0'),
                b'a'..=b'f' => Some(c - b'a' + 10),
                b'A'..=b'F' => Some(c - b'A' + 10),
                _ => None,
            };
            Ok(nibble(pair[0]).ok_or(DecodeError("invalid hex"))? * 16
                + nibble(pair[1]).ok_or(DecodeError("invalid hex"))?)
        })
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        result.push(DIGITS[(byte >> 4) as usize] as char);
        result.push(DIGITS[(byte & 15) as usize] as char);
    }
    result
}

fn hash_key(value: &str) -> DecodeResult<String> {
    let bytes = decode_hex(value, 64)?;
    if bytes.len() != 64 {
        return Err(DecodeError("native hash must be 64 bytes"));
    }
    Ok(hex(&bytes))
}

/// No partial output on structural block/receipt limit failure. Per-transaction
/// failures are explicit proofs; callers must inspect `report.is_complete()`
/// before treating extracted history as complete extraction coverage.
pub fn extract_asset_effects(
    block: &BlockView,
    receipts: &[ReceiptView],
    config: &AssetEffectsConfig,
) -> ExtractionReport {
    let mut report = ExtractionReport::default();
    let txs = block.transactions.as_deref();
    if block.transaction_hashes.len() > MAX_TRANSACTIONS
        || receipts.len() > MAX_TRANSACTIONS
        || txs.is_some_and(|t| t.len() > MAX_TRANSACTIONS)
        || receipts
            .iter()
            .try_fold(0usize, |n, r| n.checked_add(r.logs.len()))
            .is_none_or(|n| n > MAX_LOGS)
    {
        report.historical_inputs_complete = false;
        report.receipts_complete = false;
        report.proof(
            None,
            None,
            UnsupportedReason::LimitExceeded,
            "block transaction/receipt/log budget exceeded",
        );
        return report;
    }
    let Ok(block_hash) = hash_key(&block.header.hash) else {
        report.historical_inputs_complete = false;
        report.receipts_complete = false;
        report.proof(
            None,
            None,
            UnsupportedReason::MalformedBlock,
            "invalid block hash",
        );
        return report;
    };
    let mut positions = BTreeMap::new();
    for (index, hash) in block.transaction_hashes.iter().enumerate() {
        let Ok(key) = hash_key(hash) else {
            report.proof(
                None,
                None,
                UnsupportedReason::MalformedBlock,
                "invalid transaction hash",
            );
            report.historical_inputs_complete = false;
            report.receipts_complete = false;
            return report;
        };
        if positions.insert(key, index as u32).is_some() {
            report.proof(
                None,
                None,
                UnsupportedReason::MalformedBlock,
                "duplicate transaction hash in block",
            );
            report.historical_inputs_complete = false;
            report.receipts_complete = false;
            return report;
        }
    }
    if block.header.transaction_count as usize != positions.len()
        || txs.is_some_and(|t| {
            t.len() != positions.len()
                || t.iter().enumerate().any(|(i, tx)| {
                    hash_key(&tx.hash)
                        .ok()
                        .and_then(|h| positions.get(&h).copied())
                        != Some(i as u32)
                })
        })
    {
        report.historical_inputs_complete = false;
        report.receipts_complete = false;
        report.proof(
            None,
            None,
            UnsupportedReason::MalformedBlock,
            "transaction projection does not match ordered block membership",
        );
        return report;
    }
    if !block.body_available || txs.is_none() {
        report.historical_inputs_complete = false;
        report.proof(
            None,
            None,
            UnsupportedReason::MissingHistoricalInputs,
            "historical transaction body unavailable; only receipt-log extraction is possible",
        );
    }
    let mut by_hash = BTreeMap::new();
    let mut seen_receipts = BTreeSet::new();
    let mut duplicates = BTreeSet::new();
    for receipt in receipts {
        let Ok(key) = hash_key(&receipt.transaction_hash) else {
            report.receipts_complete = false;
            report.proof(
                None,
                None,
                UnsupportedReason::ReceiptAssociationMismatch,
                "invalid receipt transaction hash",
            );
            continue;
        };
        seen_receipts.insert(key.clone());
        if by_hash.insert(key.clone(), receipt).is_some() {
            duplicates.insert(key);
        }
    }
    let mut log_indices = BTreeSet::new();
    let mut duplicate_log_indices = BTreeSet::new();
    for (hash, receipt) in &by_hash {
        if !duplicates.contains(hash)
            && receipt.success
            && positions.get(hash) == Some(&receipt.transaction_index)
            && receipt.block_height == block.header.height
            && hash_key(&receipt.block_hash).ok().as_deref() == Some(&block_hash)
            && receipt.log_count as usize == receipt.logs.len()
        {
            for log in &receipt.logs {
                if !log_indices.insert(log.log_index) {
                    duplicate_log_indices.insert(log.log_index);
                }
            }
        }
    }
    for (hash, receipt) in by_hash {
        if duplicates.contains(&hash) {
            report.receipts_complete = false;
            report.proof(
                Some(&hash),
                None,
                UnsupportedReason::DuplicateReceipt,
                "ambiguous duplicate receipt; no effects accepted",
            );
            continue;
        }
        if positions.get(&hash) != Some(&receipt.transaction_index)
            || receipt.block_height != block.header.height
            || hash_key(&receipt.block_hash).ok().as_deref() != Some(&block_hash)
            || receipt.log_count as usize != receipt.logs.len()
        {
            report.receipts_complete = false;
            report.proof(
                Some(&hash),
                None,
                UnsupportedReason::ReceiptAssociationMismatch,
                "receipt is not associated with this block position",
            );
            continue;
        }
        if !receipt.success {
            continue;
        }
        let mut indices = BTreeSet::new();
        if receipt.logs.iter().any(|log| {
            !indices.insert(log.log_index) || duplicate_log_indices.contains(&log.log_index)
        }) {
            report.proof(
                Some(&hash),
                None,
                UnsupportedReason::MalformedLog,
                "duplicate block-global log index",
            );
            report.receipts_complete = false;
            continue;
        }
        for log in &receipt.logs {
            match decode_evm_log(log, receipt, &hash, &block_hash) {
                Ok(Some((mut effect, contract, mut implementation))) => {
                    let program = (implementation == AssetImplementation::Erc20TransferLog)
                        .then(|| verified_evm_program(config, &contract, receipt.block_height))
                        .flatten();
                    if let Some(program) = program {
                        implementation = program.implementation.expect("verified implementation");
                        let allowed = implementation.capabilities().extractable;
                        let supported = match effect.kind {
                            AssetEffectKind::Mint => allowed.mint,
                            AssetEffectKind::Transfer => allowed.transfer,
                            AssetEffectKind::Burn => allowed.burn,
                        };
                        if !supported {
                            report.proof(
                                Some(&hash),
                                Some(&contract),
                                UnsupportedReason::UnsupportedOperation,
                                "receipt operation contradicts verified EVM implementation",
                            );
                            continue;
                        }
                        effect.implementation_id = implementation.id().into();
                    }
                    report.implementation(&effect.asset_id, &contract, implementation, None);
                    if let Some(program) = program {
                        let proof = report.implementations.last_mut().expect("new proof");
                        proof.code_sha256 = Some(program.fingerprint.clone());
                        proof.execution_address = Some(program.identity.execution_address.clone());
                        proof.creation_transaction_hash =
                            Some(program.identity.creation_transaction_hash.clone());
                    }
                    report.effects.push(effect);
                }
                Ok(None) => {}
                Err(err) => report.proof(
                    Some(&hash),
                    Some(&log.address),
                    UnsupportedReason::MalformedLog,
                    err.to_string(),
                ),
            }
        }
        let Some(tx) = txs
            .filter(|_| block.body_available)
            .and_then(|t| t.get(receipt.transaction_index as usize))
        else {
            continue;
        };
        if tx.block_height.is_some_and(|h| h != block.header.height)
            || tx
                .block_hash
                .as_deref()
                .is_some_and(|h| hash_key(h).ok().as_deref() != Some(&block_hash))
        {
            report.historical_inputs_complete = false;
            report.proof(
                Some(&hash),
                tx.contract_address.as_deref(),
                UnsupportedReason::MalformedBlock,
                "transaction projection has conflicting block identity",
            );
            continue;
        }
        if tx.transaction_type != 16 {
            continue;
        }
        match tx.vm_type.as_deref() {
            Some("evm") => continue, // Never extract EVM calldata.
            Some("svm" | "move" | "wasm") => {}
            _ => {
                report.proof(
                    Some(&hash),
                    tx.contract_address.as_deref(),
                    UnsupportedReason::VmMismatch,
                    "missing or unknown call VM; no decoder guessed",
                );
                continue;
            }
        }
        extract_custom(tx, receipt, &hash, &block_hash, config, &mut report);
    }
    if let Some(txs) = txs {
        for tx in txs.iter().filter(|t| matches!(t.transaction_type, 15..=17)) {
            if let Ok(hash) = hash_key(&tx.hash) {
                if !seen_receipts.contains(&hash) {
                    report.receipts_complete = false;
                    report.proof(
                        Some(&hash),
                        tx.contract_address.as_deref(),
                        UnsupportedReason::MissingReceipt,
                        "contract receipt unavailable; no input-derived effect accepted",
                    );
                }
            }
        }
    }
    report.effects.sort_by(|a, b| {
        (
            a.block_height,
            a.transaction_index,
            a.effect_index,
            &a.asset_id,
        )
            .cmp(&(
                b.block_height,
                b.transaction_index,
                b.effect_index,
                &b.asset_id,
            ))
    });
    report.implementations.sort_by(|a, b| {
        (&a.asset_id, &a.implementation_id).cmp(&(&b.asset_id, &b.implementation_id))
    });
    report
        .implementations
        .dedup_by(|a, b| a.asset_id == b.asset_id && a.implementation_id == b.implementation_id);
    if report.effects.len() > MAX_LOGS || report.implementations.len() > MAX_LOGS {
        report.effects.clear();
        report.implementations.clear();
        report.historical_inputs_complete = false;
        report.receipts_complete = false;
        report.proof(
            None,
            None,
            UnsupportedReason::LimitExceeded,
            "combined effect/evidence output budget exceeded; no partial output",
        );
    }
    report
}

fn verified_evm_program<'a>(
    config: &'a AssetEffectsConfig,
    contract: &str,
    height: u64,
) -> Option<&'a Program> {
    let (_, alias) = decode_log_address(contract).ok()?;
    let keys = config.evm_aliases.get(&alias)?;
    if keys.len() != 1 {
        return None;
    }
    let program = config.registry.get(&keys[0])?;
    if program.implementation?.vm_type() != "evm"
        || !program.evidence.historical_code_verified
        || height < program.evidence.first_height
        || height > program.evidence.last_height
    {
        return None;
    }
    if let Ok(log_address) = parse_address(contract) {
        if log_address.chain_id()
            != parse_address(&program.identity.execution_address)
                .ok()?
                .chain_id()
        {
            return None;
        }
    }
    Some(program)
}

fn decode_evm_log(
    log: &ReceiptLogView,
    receipt: &ReceiptView,
    tx_hash: &str,
    block_hash: &str,
) -> DecodeResult<Option<(AssetEffect, String, AssetImplementation)>> {
    let Some(topic) = log.topics.first() else {
        return Ok(None);
    };
    if topic.len() > 66 || hex(&decode_hex(topic, 32)?) != TRANSFER_TOPIC {
        return Ok(None);
    }
    let implementation = match log.topics.len() {
        3 => AssetImplementation::Erc20TransferLog,
        4 => AssetImplementation::Erc721TransferLog,
        _ => return Err(DecodeError("Transfer log must have exactly 3 or 4 topics")),
    };
    let address = decode_log_address(&log.address)?;
    let from = decode_topic_address(&log.topics[1])?;
    let to = decode_topic_address(&log.topics[2])?;
    if from.is_none() && to.is_none() {
        return Err(DecodeError("Transfer cannot have both zero endpoints"));
    }
    let data = decode_hex(&log.data_hex, 32)?;
    let (asset_id, amount) = if implementation == AssetImplementation::Erc20TransferLog {
        if data.len() != 32 {
            return Err(DecodeError("ERC-20 Transfer amount must be 32 bytes"));
        }
        (format!("erc20:{}", address.1), uint_be_decimal(&data))
    } else {
        if !data.is_empty() {
            return Err(DecodeError("ERC-721 Transfer data must be empty"));
        }
        let id = decode_hex(&log.topics[3], 32)?;
        if id.len() != 32 {
            return Err(DecodeError("ERC-721 token id must be 32 bytes"));
        }
        (
            format!("nft:{}:{}", address.0, uint_be_decimal(&id)),
            "1".into(),
        )
    };
    let kind = if from.is_none() {
        AssetEffectKind::Mint
    } else if to.is_none() {
        AssetEffectKind::Burn
    } else {
        AssetEffectKind::Transfer
    };
    Ok(Some((
        AssetEffect {
            asset_id,
            vm_type: "evm".into(),
            implementation_id: implementation.id().into(),
            kind,
            from,
            to,
            amount,
            transaction_hash: tx_hash.into(),
            block_hash: block_hash.into(),
            block_height: receipt.block_height,
            transaction_index: receipt.transaction_index,
            effect_index: log.log_index,
            source: AssetEffectSource::ReceiptLog,
        },
        address.0,
        implementation,
    )))
}

fn decode_log_address(value: &str) -> DecodeResult<(String, String)> {
    if let Ok(bytes) = decode_hex(value, 20) {
        if bytes.len() == 20 {
            let alias = format!("0x{}", hex(&bytes));
            return Ok((alias.clone(), alias));
        }
    }
    let address = parse_address(value)?;
    if address.address_type() != AddressType::Contract {
        return Err(DecodeError("log emitter must be a contract"));
    }
    Ok((
        // Only EVM uses the final-20-byte ABI identity. Its display address can
        // be PQ-canonical without altering an execution key. Never apply this
        // transformation to the custom VM registry or private probe targets.
        hex(address.with_crypto_suite(CryptoSuite::PqHigh).as_bytes()),
        format!("0x{}", hex(&address.public_key_hash()[44..])),
    ))
}

fn decode_topic_address(value: &str) -> DecodeResult<Option<String>> {
    let bytes = decode_hex(value, 32)?;
    if bytes.len() != 32 || bytes[..12].iter().any(|b| *b != 0) {
        return Err(DecodeError("indexed address must be zero-padded 20 bytes"));
    }
    Ok(bytes[12..]
        .iter()
        .any(|b| *b != 0)
        .then(|| format!("0x{}", hex(&bytes[12..]))))
}

fn uint_be_decimal(bytes: &[u8]) -> String {
    let mut digits = vec![0u8];
    for &byte in bytes {
        let mut carry = byte as u16;
        for digit in &mut digits {
            carry += *digit as u16 * 256;
            *digit = (carry % 10) as u8;
            carry /= 10;
        }
        while carry > 0 {
            digits.push((carry % 10) as u8);
            carry /= 10;
        }
    }
    digits.iter().rev().map(|d| (b'0' + d) as char).collect()
}

fn extract_custom(
    tx: &TransactionView,
    receipt: &ReceiptView,
    tx_hash: &str,
    block_hash: &str,
    config: &AssetEffectsConfig,
    report: &mut ExtractionReport,
) {
    let Some(raw_contract) = tx.contract_address.as_deref() else {
        report.proof(
            Some(tx_hash),
            None,
            UnsupportedReason::MalformedInput,
            "custom call target missing",
        );
        return;
    };
    let Ok(contract) = normalize_state_address(raw_contract) else {
        report.proof(
            Some(tx_hash),
            Some(raw_contract),
            UnsupportedReason::MalformedInput,
            "invalid call target",
        );
        return;
    };
    let Some(program) = config.registry.get(&contract) else {
        report.proof(
            Some(tx_hash),
            Some(&contract),
            UnsupportedReason::UnknownFingerprint,
            "no code attestation for this exact address (suite retained)",
        );
        return;
    };
    let Some(implementation) = program.implementation else {
        report.proof(
            Some(tx_hash),
            Some(&contract),
            UnsupportedReason::UnknownFingerprint,
            format!("SHA-256 {} is not allowlisted", program.fingerprint),
        );
        return;
    };
    if tx.vm_type.as_deref() != Some(program.vm_type.as_str()) {
        report.proof(
            Some(tx_hash),
            Some(&contract),
            UnsupportedReason::VmMismatch,
            "transaction VM does not match attested program",
        );
        return;
    }
    if !program.evidence.historical_code_verified
        || receipt.block_height < program.evidence.first_height
        || receipt.block_height > program.evidence.last_height
    {
        report.proof(
            Some(tx_hash),
            Some(&contract),
            UnsupportedReason::HistoricalCodeUnverified,
            "code attestation does not prove implementation at this height",
        );
        return;
    }
    let mut asset_id = program.identity.asset_id.clone();
    let Some(input_hex) = tx.contract_input.as_deref() else {
        report.historical_inputs_complete = false;
        report.proof(
            Some(tx_hash),
            Some(&contract),
            UnsupportedReason::MissingHistoricalInputs,
            "historical call input missing; never substitute latest simulation",
        );
        return;
    };
    let input = match decode_hex(input_hex, MAX_MOVE_INPUT) {
        Ok(input) => input,
        Err(err) => {
            report.proof(
                Some(tx_hash),
                Some(&contract),
                UnsupportedReason::MalformedInput,
                err.to_string(),
            );
            return;
        }
    };
    if implementation == AssetImplementation::MoveNativeFungibleNulsV1 {
        match decode_move_acceptance_call(&input) {
            Ok(call) if call.function_name != "metadata" => {
                let ledger: [u8; 32] = call.args[0]
                    .as_slice()
                    .try_into()
                    .expect("validated ledger argument");
                asset_id = move_acceptance_asset_id(&program.identity.asset_id, &ledger)
                    .expect("bounded registered identity");
            }
            Ok(_) => {}
            Err(err) => {
                report.proof(
                    Some(tx_hash),
                    Some(&contract),
                    if err.0 == "unsupported fixture operation" {
                        UnsupportedReason::UnsupportedOperation
                    } else {
                        UnsupportedReason::MalformedInput
                    },
                    err.to_string(),
                );
                return;
            }
        }
    }
    report.implementation(
        &asset_id,
        &program.identity.published_address,
        implementation,
        Some(&program.fingerprint),
    );
    if let Some(evidence) = report.implementations.last_mut() {
        evidence.execution_address = Some(program.identity.execution_address.clone());
        evidence.creation_transaction_hash =
            Some(program.identity.creation_transaction_hash.clone());
    }
    let result = decode_custom_input(implementation, &input, tx, &contract);
    if implementation == AssetImplementation::NulsSvmAcceptanceV2 {
        let receipt_target_valid = match receipt
            .contract_address
            .as_deref()
            .map(normalize_state_address)
            .transpose()
        {
            Ok(None) => true,
            Ok(Some(target)) => target == contract,
            Err(_) => false,
        };
        if config
            .svm_acceptance_activation_height
            .is_none_or(|height| receipt.block_height < height)
            || !receipt_target_valid
        {
            report.proof(
                Some(tx_hash),
                Some(&contract),
                UnsupportedReason::ReceiptAssociationMismatch,
                "SVM v2 receipt activation/original execution target mismatch",
            );
            return;
        }
        if let Ok(frame) = decode_svm_acceptance_input(&input, 2) {
            if matches!(
                frame.operation,
                SvmAcceptanceOperation::Initialize | SvmAcceptanceOperation::Mint
            ) {
                let owner = caller(tx, &contract).map(|address| hex(address.as_bytes()));
                if owner.as_ref().ok().map(String::as_str) != program.deployment_owner.as_deref() {
                    report.proof(
                        Some(tx_hash),
                        Some(&contract),
                        UnsupportedReason::MalformedInput,
                        "SVM v2 owner operation caller differs from original deployment owner",
                    );
                    return;
                }
            }
        }
    }
    if implementation == AssetImplementation::NulsWasmAcceptanceV1 {
        if let Ok(frame) = decode_wasm_acceptance_input(&input) {
            if matches!(
                frame.operation,
                WasmAcceptanceOperation::Initialize | WasmAcceptanceOperation::Mint
            ) {
                let owner = caller(tx, &contract).map(|address| hex(address.as_bytes()));
                if owner.as_ref().ok().map(String::as_str) != program.deployment_owner.as_deref() {
                    report.proof(
                        Some(tx_hash),
                        Some(&contract),
                        UnsupportedReason::MalformedInput,
                        "WASM owner operation caller differs from verified deployment owner",
                    );
                    return;
                }
            }
        }
    }
    match result {
        Ok(Some((kind, from, to, amount))) => report.effects.push(AssetEffect {
            asset_id,
            vm_type: implementation.vm_type().into(),
            implementation_id: implementation.id().into(),
            kind,
            from,
            to,
            amount,
            transaction_hash: tx_hash.into(),
            block_hash: block_hash.into(),
            block_height: receipt.block_height,
            transaction_index: receipt.transaction_index,
            effect_index: 0,
            source: AssetEffectSource::VerifiedFixtureInput,
        }),
        Ok(None) => {}
        Err(err) => report.proof(
            Some(tx_hash),
            Some(&contract),
            if err.0 == "unsupported fixture operation" {
                UnsupportedReason::UnsupportedOperation
            } else {
                UnsupportedReason::MalformedInput
            },
            err.to_string(),
        ),
    }
}

type DecodedEffect = (AssetEffectKind, Option<String>, Option<String>, String);

fn caller(tx: &TransactionView, contract: &str) -> DecodeResult<Address> {
    let caller = parse_address(
        &tx.inputs
            .first()
            .ok_or(DecodeError("authenticated primary sender missing"))?
            .address,
    )?;
    let target = parse_address(contract)?;
    if caller.chain_id() != target.chain_id() {
        return Err(DecodeError("caller and contract chain differ"));
    }
    Ok(caller)
}

fn decode_custom_input(
    implementation: AssetImplementation,
    input: &[u8],
    tx: &TransactionView,
    contract: &str,
) -> DecodeResult<Option<DecodedEffect>> {
    match implementation {
        AssetImplementation::NulsSvmAcceptanceV2 => {
            let target = parse_address(contract)?;
            let frame = decode_svm_acceptance_input(input, target.chain_id().get())?;
            let sender = caller(tx, contract)?;
            let mint = frame.operation == SvmAcceptanceOperation::Mint;
            let burn = frame.operation == SvmAcceptanceOperation::Burn;
            if !matches!(
                frame.operation,
                SvmAcceptanceOperation::Mint
                    | SvmAcceptanceOperation::Transfer
                    | SvmAcceptanceOperation::Burn
            ) {
                return Ok(None); // Initialize is zero supply; queries are not events.
            }
            Ok(Some((
                if mint {
                    AssetEffectKind::Mint
                } else if burn {
                    AssetEffectKind::Burn
                } else {
                    AssetEffectKind::Transfer
                },
                (!mint).then(|| hex(sender.as_bytes())),
                frame
                    .recipient
                    .as_ref()
                    .map(|address| hex(address.as_bytes())),
                frame.amount.to_string(),
            )))
        }
        AssetImplementation::NulsWasmAcceptanceV1 => {
            let frame = decode_wasm_acceptance_input(input)?;
            let target = parse_address(contract)?;
            if frame
                .recipient
                .as_ref()
                .is_some_and(|recipient| recipient.chain_id() != target.chain_id())
            {
                return Err(DecodeError("WASM acceptance recipient chain mismatch"));
            }
            match frame.operation {
                WasmAcceptanceOperation::Initialize => {
                    caller(tx, contract)?;
                    Ok(None)
                }
                WasmAcceptanceOperation::Mint
                | WasmAcceptanceOperation::Transfer
                | WasmAcceptanceOperation::Burn => {
                    let from = caller(tx, contract)?;
                    let mint = frame.operation == WasmAcceptanceOperation::Mint;
                    let burn = frame.operation == WasmAcceptanceOperation::Burn;
                    Ok(Some((
                        if mint {
                            AssetEffectKind::Mint
                        } else if burn {
                            AssetEffectKind::Burn
                        } else {
                            AssetEffectKind::Transfer
                        },
                        (!mint).then(|| hex(from.as_bytes())),
                        frame
                            .recipient
                            .as_ref()
                            .map(|address| hex(address.as_bytes())),
                        frame.amount.to_string(),
                    )))
                }
                _ => Ok(None),
            }
        }
        AssetImplementation::Nrc20WasmV2 => {
            if input.len() != 89 {
                return Err(DecodeError("WASM fixture input must be 89 bytes"));
            }
            match input[0] {
                2 => {
                    let owner = Address::try_from_slice(&input[1..73])
                        .map_err(|_| DecodeError("invalid balance owner"))?;
                    if owner.chain_id() != parse_address(contract)?.chain_id() {
                        return Err(DecodeError("balance owner chain mismatch"));
                    }
                    return Ok(None);
                }
                3 | 4 => return Ok(None),
                0 | 1 => {}
                _ => return Err(DecodeError("unsupported fixture operation")),
            }
            let from = caller(tx, contract)?;
            let to = Address::try_from_slice(&input[1..73])
                .map_err(|_| DecodeError("invalid WASM recipient"))?;
            if to.chain_id() != from.chain_id() {
                return Err(DecodeError("recipient chain mismatch"));
            }
            let amount = u128::from_le_bytes(input[73..].try_into().expect("checked input length"));
            if amount == 0 {
                return Err(DecodeError("WASM amount must be positive"));
            }
            Ok(Some((
                if input[0] == 0 {
                    AssetEffectKind::Mint
                } else {
                    AssetEffectKind::Transfer
                },
                (input[0] == 1).then(|| hex(from.as_bytes())),
                Some(hex(to.as_bytes())),
                amount.to_string(),
            )))
        }
        AssetImplementation::NulsSvmTokenV1 => {
            if !input.starts_with(b"NSTI1\0") || input.len() < 7 {
                return Err(DecodeError("invalid NSTI1 instruction"));
            }
            let sender = caller(tx, contract)?;
            let key = sender.public_key_hash();
            let from = format!("svm:0x{}", hex(&key[..32]));
            match input[6] {
                0 => {
                    if input.len() != 48 {
                        return Err(DecodeError("NSTI1 initialize must be 48 bytes"));
                    }
                    if input[16..48] != key[..32] {
                        return Err(DecodeError(
                            "SVM authority does not match authenticated caller",
                        ));
                    }
                    let amount =
                        u64::from_le_bytes(input[8..16].try_into().expect("checked length"));
                    if amount == 0 {
                        return Err(DecodeError("SVM initial supply must be positive"));
                    }
                    Ok(Some((
                        AssetEffectKind::Mint,
                        None,
                        Some(from),
                        amount.to_string(),
                    )))
                }
                1 => {
                    if input.len() != 47 {
                        return Err(DecodeError("NSTI1 transfer must be 47 bytes"));
                    }
                    let amount =
                        u64::from_le_bytes(input[39..47].try_into().expect("checked length"));
                    if amount == 0 {
                        return Err(DecodeError("SVM transfer amount must be positive"));
                    }
                    Ok(Some((
                        AssetEffectKind::Transfer,
                        Some(from),
                        Some(format!("svm:0x{}", hex(&input[7..39]))),
                        amount.to_string(),
                    )))
                }
                _ => Err(DecodeError("unsupported fixture operation")),
            }
        }
        AssetImplementation::MoveBalanceFixtureV1 => {
            let call = decode_move_call(input)?;
            if call.module_name != "MarsTestToken"
                || call
                    .module_address
                    .is_some_and(|a| a != move_module_address())
                || !call.type_args.is_empty()
            {
                return Err(DecodeError("Move call does not target verified fixture"));
            }
            match call.function_name.as_str() {
                "balance_of" => {
                    if call.args.len() != 1 || call.args[0].len() != 32 {
                        return Err(DecodeError("Move balance_of requires one address argument"));
                    }
                    Ok(None)
                }
                "mint" => {
                    if call.args.len() != 1 || call.args[0].len() != 8 {
                        return Err(DecodeError(
                            "Move mint requires exactly one BCS u64; signer is injected",
                        ));
                    }
                    let sender = caller(tx, contract)?;
                    let amount = u64::from_le_bytes(
                        call.args[0].as_slice().try_into().expect("checked length"),
                    );
                    Ok(Some((
                        AssetEffectKind::Mint,
                        None,
                        Some(format!("move:0x{}", hex(&move_owner_address(&sender)))),
                        amount.to_string(),
                    )))
                }
                _ => Err(DecodeError("unsupported fixture operation")),
            }
        }
        AssetImplementation::MoveNativeFungibleNulsV1 => {
            let call = decode_move_acceptance_call(input)?;
            match call.function_name.as_str() {
                "initialize" => {
                    if call.args[0] != move_owner_address(&caller(tx, contract)?).to_vec() {
                        return Err(DecodeError(
                            "Move initialization owner does not match injected signer",
                        ));
                    }
                    Ok(None) // Ledger creation at zero supply is NOT a mint.
                }
                "mint" | "transfer" | "burn" => {
                    let sender = move_owner_address(&caller(tx, contract)?);
                    if call.args[1] != sender.to_vec() {
                        return Err(DecodeError(
                            "Move claimed sender does not match injected signer",
                        ));
                    }
                    if call.function_name == "mint" && call.args[0] != sender.to_vec() {
                        return Err(DecodeError("Move mint caller is not this ledger authority"));
                    }
                    let burn = call.function_name == "burn";
                    let amount = u64::from_le_bytes(
                        call.args[if burn { 2 } else { 3 }]
                            .as_slice()
                            .try_into()
                            .expect("validated u64 argument"),
                    );
                    if amount == 0 {
                        return Err(DecodeError("Move acceptance amount must be positive"));
                    }
                    let mint = call.function_name == "mint";
                    Ok(Some((
                        if mint {
                            AssetEffectKind::Mint
                        } else if burn {
                            AssetEffectKind::Burn
                        } else {
                            AssetEffectKind::Transfer
                        },
                        (!mint).then(|| format!("move:0x{}", hex(&sender))),
                        (!burn).then(|| format!("move:0x{}", hex(&call.args[2]))),
                        amount.to_string(),
                    )))
                }
                _ => Ok(None), // Strictly validated read-only operations below.
            }
        }
        _ => Err(DecodeError("EVM inputs are never decoded")),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SvmTokenState {
    pub decimals: u8,
    pub mint_authority: [u8; 32],
    pub total_supply: u64,
    pub holders: BTreeMap<String, u64>,
}

pub fn decode_nstk_state(bytes: &[u8], max_holders: usize) -> DecodeResult<SvmTokenState> {
    if max_holders > MAX_HOLDERS || bytes.len() < 51 || !bytes.starts_with(b"NSTK1\0") {
        return Err(DecodeError("NSTK1 header or holder bound invalid"));
    }
    let count = u32::from_le_bytes(bytes[47..51].try_into().expect("checked header")) as usize;
    if count > max_holders || bytes.len() != 51 + count * 40 {
        return Err(DecodeError("NSTK1 count/length limit mismatch"));
    }
    let total_supply = u64::from_le_bytes(bytes[39..47].try_into().expect("checked header"));
    let mut holders = BTreeMap::new();
    let mut sum = 0u64;
    for entry in bytes[51..].chunks_exact(40) {
        let amount = u64::from_le_bytes(entry[32..].try_into().expect("40-byte entry"));
        if amount == 0
            || holders
                .insert(format!("svm:0x{}", hex(&entry[..32])), amount)
                .is_some()
        {
            return Err(DecodeError("NSTK1 duplicate or zero holder"));
        }
        sum = sum
            .checked_add(amount)
            .ok_or(DecodeError("NSTK1 holder sum overflow"))?;
    }
    if sum != total_supply {
        return Err(DecodeError("NSTK1 holder sum differs from supply"));
    }
    Ok(SvmTokenState {
        decimals: bytes[6],
        mint_authority: bytes[7..39].try_into().expect("checked header"),
        total_supply,
        holders,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(rename_all = "snake_case")]
pub enum SvmAcceptanceOperation {
    Initialize = 0,
    Mint = 1,
    Transfer = 2,
    Burn = 3,
    Balance = 4,
    Supply = 5,
    Snapshot = 6,
    Metadata = 7,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SvmAcceptanceFrame {
    pub operation: SvmAcceptanceOperation,
    pub recipient: Option<Address>,
    pub amount: u128,
}

/// Native ContractCallData.input, NOT the engine's BCS SvmExecutionRequest.
/// Exact NSTI2: magic6 | opcode1 | recipient72 | amount:u128-LE.
pub fn decode_svm_acceptance_input(
    input: &[u8],
    chain_id: u16,
) -> DecodeResult<SvmAcceptanceFrame> {
    if chain_id != 2 || input.len() != 95 || &input[..6] != b"NSTI2\0" {
        return Err(DecodeError(
            "NSTI2 requires testnet chain 2 and exactly 95 bytes",
        ));
    }
    let operation = match input[6] {
        0 => SvmAcceptanceOperation::Initialize,
        1 => SvmAcceptanceOperation::Mint,
        2 => SvmAcceptanceOperation::Transfer,
        3 => SvmAcceptanceOperation::Burn,
        4 => SvmAcceptanceOperation::Balance,
        5 => SvmAcceptanceOperation::Supply,
        6 => SvmAcceptanceOperation::Snapshot,
        7 => SvmAcceptanceOperation::Metadata,
        _ => return Err(DecodeError("unsupported fixture operation")),
    };
    let addressed = matches!(
        operation,
        SvmAcceptanceOperation::Mint
            | SvmAcceptanceOperation::Transfer
            | SvmAcceptanceOperation::Balance
    );
    let recipient = if addressed {
        let address = Address::try_from_slice(&input[7..79])
            .map_err(|_| DecodeError("NSTI2 recipient full72 checksum/type/suite invalid"))?;
        if address.chain_id().get() != chain_id {
            return Err(DecodeError("NSTI2 recipient chain mismatch"));
        }
        Some(address)
    } else {
        if input[7..79].iter().any(|b| *b != 0) {
            return Err(DecodeError("NSTI2 reserved recipient must be zero"));
        }
        None
    };
    let amount = u128::from_le_bytes(input[79..95].try_into().expect("checked frame"));
    let mutation = matches!(
        operation,
        SvmAcceptanceOperation::Mint
            | SvmAcceptanceOperation::Transfer
            | SvmAcceptanceOperation::Burn
    );
    if (mutation && amount == 0) || (!mutation && amount != 0) {
        return Err(DecodeError("NSTI2 amount/reserved fields invalid"));
    }
    Ok(SvmAcceptanceFrame {
        operation,
        recipient,
        amount,
    })
}

pub fn encode_svm_acceptance_input(
    operation: SvmAcceptanceOperation,
    recipient: Option<&Address>,
    amount: u128,
    chain_id: u16,
) -> DecodeResult<Vec<u8>> {
    let mut input = b"NSTI2\0".to_vec();
    input.push(operation as u8);
    input.extend_from_slice(recipient.map(Address::as_bytes).unwrap_or(&[0; 72]));
    input.extend_from_slice(&amount.to_le_bytes());
    decode_svm_acceptance_input(&input, chain_id)?;
    Ok(input)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SvmAcceptanceSnapshot {
    pub chain_id: u16,
    pub authority: String,
    pub total_supply: u128,
    pub holders: BTreeMap<String, u128>,
}

/// Complete NSTK2 value: magic6 | chain:u16-LE | authority72 | supply:u128-LE
/// | count:u16-LE | (sorted full72 owner | positive u128-LE balance)*.
/// Byte-identities and their crypto-suite markers are never rewritten.
pub fn decode_svm_acceptance_snapshot(output: &[u8]) -> DecodeResult<SvmAcceptanceSnapshot> {
    if output.len() < 98
        || output.len() > SVM_ACCEPTANCE_MAX_LEDGER_BYTES
        || &output[..6] != b"NSTK2\0"
    {
        return Err(DecodeError("invalid NSTK2 header/size"));
    }
    let chain_id = u16::from_le_bytes(output[6..8].try_into().expect("checked header"));
    let authority = Address::try_from_slice(&output[8..80])
        .map_err(|_| DecodeError("invalid NSTK2 authority full72 checksum"))?;
    if chain_id != 2 || authority.chain_id().get() != chain_id {
        return Err(DecodeError("NSTK2 authority/testnet chain mismatch"));
    }
    let total_supply = u128::from_le_bytes(output[80..96].try_into().expect("checked header"));
    let count = u16::from_le_bytes(output[96..98].try_into().expect("checked header")) as usize;
    if count > SVM_ACCEPTANCE_MAX_HOLDERS || output.len() != 98 + count * 88 {
        return Err(DecodeError("NSTK2 count/length bound mismatch"));
    }
    let mut holders = BTreeMap::new();
    let mut previous: Option<[u8; 72]> = None;
    let mut sum = 0u128;
    for row in output[98..].chunks_exact(88) {
        let owner = Address::try_from_slice(&row[..72])
            .map_err(|_| DecodeError("invalid NSTK2 holder full72 checksum"))?;
        if owner.chain_id().get() != chain_id || previous.is_some_and(|p| p >= *owner.as_bytes()) {
            return Err(DecodeError(
                "NSTK2 holders must be same-chain sorted and unique",
            ));
        }
        let amount = u128::from_le_bytes(row[72..].try_into().expect("checked row"));
        if amount == 0 {
            return Err(DecodeError("NSTK2 zero holder is not canonical"));
        }
        sum = sum
            .checked_add(amount)
            .ok_or(DecodeError("NSTK2 holder sum overflow"))?;
        previous = Some(*owner.as_bytes());
        holders.insert(hex(owner.as_bytes()), amount);
    }
    if sum != total_supply {
        return Err(DecodeError("NSTK2 holder sum differs from supply"));
    }
    Ok(SvmAcceptanceSnapshot {
        chain_id,
        authority: hex(authority.as_bytes()),
        total_supply,
        holders,
    })
}

pub fn decode_svm_acceptance_amount_output(output: &[u8]) -> DecodeResult<u128> {
    Ok(u128::from_le_bytes(output.try_into().map_err(|_| {
        DecodeError("SVM v2 amount output must be 16 bytes")
    })?))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SvmAcceptanceMetadata {
    pub name: String,
    pub symbol: String,
    pub decimals: u8,
    pub standard: String,
    pub max_holders: u16,
}
pub fn decode_svm_acceptance_metadata(output: &[u8]) -> DecodeResult<SvmAcceptanceMetadata> {
    if output.len() > 1024 {
        return Err(DecodeError("SVM v2 metadata exceeds bound"));
    }
    let metadata: SvmAcceptanceMetadata = serde_json::from_slice(output)
        .map_err(|_| DecodeError("invalid SVM v2 acceptance metadata JSON"))?;
    if metadata.name != "NULS SVM V2 Acceptance Token"
        || metadata.symbol != "MAT-SVM"
        || metadata.decimals != 8
        || metadata.standard != "NULSNativeFungibleSVM-full72-u128-v2"
        || metadata.max_holders != 256
    {
        return Err(DecodeError("SVM v2 metadata differs from reviewed program"));
    }
    Ok(metadata)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MoveFixtureCall {
    pub module_name: String,
    pub function_name: String,
    pub module_address: Option<[u8; 32]>,
    pub type_args: Vec<String>,
    pub args: Vec<Vec<u8>>,
}

struct BcsReader<'a> {
    input: &'a [u8],
    offset: usize,
}
impl<'a> BcsReader<'a> {
    fn take(&mut self, n: usize) -> DecodeResult<&'a [u8]> {
        let end = self
            .offset
            .checked_add(n)
            .ok_or(DecodeError("BCS offset overflow"))?;
        let bytes = self
            .input
            .get(self.offset..end)
            .ok_or(DecodeError("truncated BCS"))?;
        self.offset = end;
        Ok(bytes)
    }
    fn len(&mut self, bound: usize) -> DecodeResult<usize> {
        let mut n = 0u32;
        for i in 0..5 {
            let b = self.take(1)?[0];
            if i == 4 && b > 15 {
                return Err(DecodeError("BCS ULEB128 overflow"));
            }
            n |= ((b & 127) as u32) << (7 * i);
            if b & 128 == 0 {
                if i > 0 && b == 0 {
                    return Err(DecodeError("noncanonical BCS ULEB128"));
                }
                return if n as usize <= bound {
                    Ok(n as usize)
                } else {
                    Err(DecodeError("BCS vector bound exceeded"))
                };
            }
        }
        Err(DecodeError("BCS ULEB128 overflow"))
    }
    fn bytes(&mut self, bound: usize) -> DecodeResult<Vec<u8>> {
        let n = self.len(bound)?;
        Ok(self.take(n)?.to_vec())
    }
    fn string(&mut self, bound: usize) -> DecodeResult<String> {
        String::from_utf8(self.bytes(bound)?).map_err(|_| DecodeError("BCS string is not UTF-8"))
    }
    fn finish(&self) -> DecodeResult<()> {
        if self.offset == self.input.len() {
            Ok(())
        } else {
            Err(DecodeError("trailing BCS bytes"))
        }
    }
}

pub fn decode_move_call(input: &[u8]) -> DecodeResult<MoveFixtureCall> {
    if input.len() > MAX_MOVE_INPUT {
        return Err(DecodeError("Move input bound exceeded"));
    }
    let mut r = BcsReader { input, offset: 0 };
    let module_name = r.string(128)?;
    let function_name = r.string(128)?;
    let module_address = match r.len(1)? {
        0 => None,
        1 => Some(r.take(32)?.try_into().expect("32 bytes")),
        _ => unreachable!(),
    };
    let type_count = r.len(8)?;
    let mut type_args = Vec::with_capacity(type_count);
    for _ in 0..type_count {
        type_args.push(r.string(128)?);
    }
    let count = r.len(8)?;
    let mut args = Vec::with_capacity(count);
    for _ in 0..count {
        args.push(r.bytes(256)?);
    }
    r.finish()?;
    Ok(MoveFixtureCall {
        module_name,
        function_name,
        module_address,
        type_args,
        args,
    })
}

fn decode_move_acceptance_call(input: &[u8]) -> DecodeResult<MoveFixtureCall> {
    let call = decode_move_call(input)?;
    let mut address = [0u8; 32];
    address[31] = 0x43;
    if call.module_name != "MarsAcceptanceToken"
        || call.module_address.is_some_and(|a| a != address)
        || !call.type_args.is_empty()
    {
        return Err(DecodeError("Move call does not target acceptance module"));
    }
    let shape: &[usize] = match call.function_name.as_str() {
        "initialize" => &[32],
        "mint" | "transfer" => &[32, 32, 32, 8],
        "burn" => &[32, 32, 8],
        "balance_of" => &[32, 32],
        "total_supply" | "holder_count" | "holders" => &[32],
        "metadata" => &[],
        _ => return Err(DecodeError("unsupported fixture operation")),
    };
    if call.args.len() != shape.len()
        || call
            .args
            .iter()
            .zip(shape)
            .any(|(arg, len)| arg.len() != *len)
    {
        return Err(DecodeError(
            "Move acceptance argument shape mismatch; signer must not be supplied",
        ));
    }
    Ok(call)
}

fn write_bcs_len(output: &mut Vec<u8>, mut n: usize) {
    loop {
        let mut byte = (n & 127) as u8;
        n >>= 7;
        if n != 0 {
            byte |= 128;
        }
        output.push(byte);
        if n == 0 {
            break;
        }
    }
}

/// Serialized adapter for this exact custom guest; performs no signing or RPC.
pub fn encode_move_acceptance_call(function: &str, args: &[Vec<u8>]) -> DecodeResult<Vec<u8>> {
    if function.len() > 128 || args.len() > 8 || args.iter().any(|a| a.len() > 256) {
        return Err(DecodeError("Move acceptance encoding bounds exceeded"));
    }
    let mut input = Vec::new();
    write_bcs_len(&mut input, 19);
    input.extend_from_slice(b"MarsAcceptanceToken");
    write_bcs_len(&mut input, function.len());
    input.extend_from_slice(function.as_bytes());
    input.extend_from_slice(&[0, 0]);
    write_bcs_len(&mut input, args.len());
    for arg in args {
        write_bcs_len(&mut input, arg.len());
        input.extend_from_slice(arg);
    }
    decode_move_acceptance_call(&input)?;
    Ok(input)
}

pub fn move_acceptance_asset_id(
    deployment_asset_id: &str,
    ledger_owner: &[u8; 32],
) -> DecodeResult<String> {
    if deployment_asset_id.len() > 384
        || !deployment_asset_id.starts_with("vm-token:move:")
        || !deployment_asset_id.contains(":deployment:")
    {
        return Err(DecodeError("invalid Move deployment asset identity"));
    }
    Ok(format!(
        "{deployment_asset_id}:ledger:0x{}",
        hex(ledger_owner)
    ))
}

fn move_acceptance_ledger_from_asset_id(base: &str, asset_id: &str) -> Option<[u8; 32]> {
    let suffix = asset_id.strip_prefix(base)?.strip_prefix(":ledger:0x")?;
    if suffix.len() != 64 {
        return None;
    }
    decode_hex(suffix, 32).ok()?.try_into().ok()
}

pub fn move_acceptance_probe_input(
    operation: RuntimeProbeOperation,
    ledger_owner: Option<[u8; 32]>,
    owner: Option<[u8; 32]>,
) -> DecodeResult<Vec<u8>> {
    if operation == RuntimeProbeOperation::Metadata {
        return encode_move_acceptance_call("metadata", &[]);
    }
    let ledger = ledger_owner.ok_or(DecodeError(
        "acceptance Move query requires explicit ledger asset identity",
    ))?;
    let (function, args) = match operation {
        RuntimeProbeOperation::Balance => (
            "balance_of",
            vec![
                ledger.to_vec(),
                owner
                    .ok_or(DecodeError("Move balance query owner missing"))?
                    .to_vec(),
            ],
        ),
        RuntimeProbeOperation::Supply => ("total_supply", vec![ledger.to_vec()]),
        RuntimeProbeOperation::AccountSnapshot => ("holders", vec![ledger.to_vec()]),
        _ => return Err(DecodeError("query unsupported by acceptance Move guest")),
    };
    encode_move_acceptance_call(function, &args)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MoveAcceptanceHolderSnapshot {
    pub total_supply: u64,
    pub holders: BTreeMap<String, u64>,
}

fn decode_move_return_values(
    output: &[u8],
    tags: &[&str],
    bound: usize,
) -> DecodeResult<Vec<Vec<u8>>> {
    if output.len() > bound {
        return Err(DecodeError("Move return output bound exceeded"));
    }
    let mut r = BcsReader {
        input: output,
        offset: 0,
    };
    if r.len(tags.len())? != tags.len() {
        return Err(DecodeError("Move return type count mismatch"));
    }
    for tag in tags {
        if r.string(64)? != *tag {
            return Err(DecodeError("Move return layout differs from expected ABI"));
        }
    }
    if r.len(tags.len())? != tags.len() {
        return Err(DecodeError("Move return value count mismatch"));
    }
    let mut values = Vec::with_capacity(tags.len());
    for _ in tags {
        values.push(r.bytes(bound)?);
    }
    r.finish()?;
    Ok(values)
}

/// One atomic full-holder read, not pages from potentially different blocks.
pub fn decode_move_acceptance_holders_output(
    output: &[u8],
) -> DecodeResult<MoveAcceptanceHolderSnapshot> {
    let values = decode_move_return_values(
        output,
        &["Vector(Address)", "Vector(U64)", "U64"],
        64 * 1024,
    )?;
    let mut owners = BcsReader {
        input: &values[0],
        offset: 0,
    };
    let count = owners.len(MOVE_ACCEPTANCE_MAX_HOLDERS)?;
    let mut balances = BcsReader {
        input: &values[1],
        offset: 0,
    };
    if balances.len(MOVE_ACCEPTANCE_MAX_HOLDERS)? != count {
        return Err(DecodeError("Move holder vectors differ in length"));
    }
    let supply = u64::from_le_bytes(
        values[2]
            .as_slice()
            .try_into()
            .map_err(|_| DecodeError("Move supply must be BCS u64"))?,
    );
    let mut holders = BTreeMap::new();
    let mut sum = 0u64;
    for _ in 0..count {
        let address = owners.take(32)?;
        let amount = u64::from_le_bytes(balances.take(8)?.try_into().expect("eight bytes"));
        if amount == 0
            || holders
                .insert(format!("move:0x{}", hex(address)), amount)
                .is_some()
        {
            return Err(DecodeError("Move duplicate or zero holder"));
        }
        sum = sum
            .checked_add(amount)
            .ok_or(DecodeError("Move holder sum overflow"))?;
    }
    owners.finish()?;
    balances.finish()?;
    if sum != supply {
        return Err(DecodeError("Move holder sum differs from supply"));
    }
    Ok(MoveAcceptanceHolderSnapshot {
        total_supply: supply,
        holders,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MoveAcceptanceMetadata {
    pub name: String,
    pub symbol: String,
    pub decimals: u8,
    pub standard: String,
}

pub fn decode_move_acceptance_metadata_output(
    output: &[u8],
) -> DecodeResult<MoveAcceptanceMetadata> {
    let values = decode_move_return_values(
        output,
        &["Vector(U8)", "Vector(U8)", "U8", "Vector(U8)"],
        1024,
    )?;
    let decode_string = |value: &[u8]| -> DecodeResult<String> {
        let mut r = BcsReader {
            input: value,
            offset: 0,
        };
        let text = r.string(128)?;
        r.finish()?;
        Ok(text)
    };
    let name = decode_string(&values[0])?;
    let symbol = decode_string(&values[1])?;
    let standard = decode_string(&values[3])?;
    if values[2].len() != 1 || standard != "MoveNativeFungibleNULS" {
        return Err(DecodeError("Move acceptance metadata ABI mismatch"));
    }
    Ok(MoveAcceptanceMetadata {
        name,
        symbol,
        decimals: values[2][0],
        standard,
    })
}

pub fn move_owner_address(owner: &Address) -> [u8; 32] {
    let mut preimage = b"nuls-mars:move-account:v1:".to_vec();
    preimage.extend_from_slice(&owner.chain_id().get().to_be_bytes());
    preimage.extend_from_slice(owner.as_bytes());
    NulsHash::digest(preimage).as_bytes()[..32]
        .try_into()
        .expect("digest length")
}

pub fn svm_owner_address(owner: &Address) -> [u8; 32] {
    owner.public_key_hash()[..32]
        .try_into()
        .expect("64-byte payload")
}

/// EVM aliases are ABI identities, NEVER substitutes for Move/WASM state keys.
pub fn evm_address_alias(address: &Address) -> String {
    format!("0x{}", hex(&address.public_key_hash()[44..]))
}
pub fn evm_balance_probe_input(owner: &Address) -> Vec<u8> {
    let mut input = vec![0x70, 0xa0, 0x82, 0x31];
    input.extend_from_slice(&[0; 12]);
    input.extend_from_slice(&owner.public_key_hash()[44..]);
    input
}
pub fn evm_supply_probe_input() -> Vec<u8> {
    vec![0x18, 0x16, 0x0d, 0xdd]
}

fn move_module_address() -> [u8; 32] {
    let mut address = [0; 32];
    address[31] = 0x42;
    address
}

/// BCS MoveVmCall for the fixture's read-only entry. A non-null NULS caller is
/// still required by the runtime; pass it separately in ContractSimulationRequest.
pub fn move_balance_probe_input(owner: &Address) -> Vec<u8> {
    let mut input = vec![13];
    input.extend_from_slice(b"MarsTestToken");
    input.push(10);
    input.extend_from_slice(b"balance_of");
    input.extend_from_slice(&[0, 0, 1, 32]);
    input.extend_from_slice(&move_owner_address(owner));
    input
}

/// Decode precisely the BCS MoveVmExecutionOutput shape returned by balance_of.
pub fn decode_move_balance_output(output: &[u8]) -> DecodeResult<u64> {
    if output.len() > 128 {
        return Err(DecodeError("Move balance output bound exceeded"));
    }
    let mut r = BcsReader {
        input: output,
        offset: 0,
    };
    if r.len(1)? != 1 || r.string(16)? != "U64" || r.len(1)? != 1 || r.len(8)? != 8 {
        return Err(DecodeError("Move balance output must contain one U64"));
    }
    let amount = u64::from_le_bytes(r.take(8)?.try_into().expect("8 bytes"));
    r.finish()?;
    Ok(amount)
}

pub fn wasm_balance_probe_input(owner: &Address) -> Vec<u8> {
    let mut input = vec![2];
    input.extend_from_slice(owner.as_bytes());
    input.extend_from_slice(&[0; 16]);
    input
}
pub fn wasm_supply_probe_input() -> Vec<u8> {
    let mut input = vec![0; 89];
    input[0] = 3;
    input
}
pub fn wasm_metadata_probe_input() -> Vec<u8> {
    let mut input = vec![0; 89];
    input[0] = 4;
    input
}
pub fn decode_wasm_amount_output(output: &[u8]) -> DecodeResult<u128> {
    Ok(u128::from_le_bytes(output.try_into().map_err(|_| {
        DecodeError("WASM amount output must be 16 bytes")
    })?))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(rename_all = "snake_case")]
pub enum WasmAcceptanceOperation {
    Initialize = 0,
    Mint = 1,
    Transfer = 2,
    Burn = 3,
    Balance = 4,
    Supply = 5,
    Snapshot = 6,
    Metadata = 7,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmAcceptanceFrame {
    pub operation: WasmAcceptanceOperation,
    pub recipient: Option<Address>,
    pub amount: u128,
}

/// Exact compiled guest protocol, including zero reserved fields and checksum.
pub fn decode_wasm_acceptance_input(input: &[u8]) -> DecodeResult<WasmAcceptanceFrame> {
    if input.len() != 95 || &input[..6] != b"NWAI1\0" {
        return Err(DecodeError(
            "WASM acceptance frame must be NWAI1 and 95 bytes",
        ));
    }
    let operation = match input[6] {
        0 => WasmAcceptanceOperation::Initialize,
        1 => WasmAcceptanceOperation::Mint,
        2 => WasmAcceptanceOperation::Transfer,
        3 => WasmAcceptanceOperation::Burn,
        4 => WasmAcceptanceOperation::Balance,
        5 => WasmAcceptanceOperation::Supply,
        6 => WasmAcceptanceOperation::Snapshot,
        7 => WasmAcceptanceOperation::Metadata,
        _ => return Err(DecodeError("unsupported fixture operation")),
    };
    let has_recipient = matches!(
        operation,
        WasmAcceptanceOperation::Mint
            | WasmAcceptanceOperation::Transfer
            | WasmAcceptanceOperation::Balance
    );
    let recipient =
        if has_recipient {
            Some(Address::try_from_slice(&input[7..79]).map_err(|_| {
                DecodeError("WASM acceptance recipient checksum/type/suite invalid")
            })?)
        } else {
            if input[7..79].iter().any(|b| *b != 0) {
                return Err(DecodeError("WASM acceptance unused recipient must be zero"));
            }
            None
        };
    let amount = u128::from_le_bytes(input[79..95].try_into().expect("checked frame length"));
    let mutation = matches!(
        operation,
        WasmAcceptanceOperation::Mint
            | WasmAcceptanceOperation::Transfer
            | WasmAcceptanceOperation::Burn
    );
    if (mutation && amount == 0) || (!mutation && amount != 0) {
        return Err(DecodeError(
            "WASM acceptance amount/reserved fields invalid",
        ));
    }
    Ok(WasmAcceptanceFrame {
        operation,
        recipient,
        amount,
    })
}

pub fn encode_wasm_acceptance_input(
    operation: WasmAcceptanceOperation,
    recipient: Option<&Address>,
    amount: u128,
) -> DecodeResult<Vec<u8>> {
    let mut input = b"NWAI1\0".to_vec();
    input.push(operation as u8);
    input.extend_from_slice(recipient.map(Address::as_bytes).unwrap_or(&[0; 72]));
    input.extend_from_slice(&amount.to_le_bytes());
    decode_wasm_acceptance_input(&input)?;
    Ok(input)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmAcceptanceSnapshot {
    pub chain_id: u16,
    pub authority: String,
    pub total_supply: u128,
    pub holders: BTreeMap<String, u128>,
}

/// Full atomic NWAL1 value: no truncated pages, sink burns, duplicate owners or
/// deficit clamping. Every address is nuls-core checksum-validated unchanged.
pub fn decode_wasm_acceptance_snapshot(output: &[u8]) -> DecodeResult<WasmAcceptanceSnapshot> {
    if output.len() < 98
        || output.len() > WASM_ACCEPTANCE_MAX_LEDGER_BYTES
        || &output[..6] != b"NWAL1\0"
    {
        return Err(DecodeError("invalid NWAL1 ledger header/size"));
    }
    let chain_id = u16::from_le_bytes(output[6..8].try_into().expect("checked header"));
    let authority = Address::try_from_slice(&output[8..80])
        .map_err(|_| DecodeError("invalid NWAL1 authority checksum"))?;
    if chain_id != authority.chain_id().get() {
        return Err(DecodeError("NWAL1 authority chain mismatch"));
    }
    let total_supply = u128::from_le_bytes(output[80..96].try_into().expect("checked header"));
    let count = u16::from_le_bytes(output[96..98].try_into().expect("checked header")) as usize;
    if count > WASM_ACCEPTANCE_MAX_HOLDERS || output.len() != 98 + count * 88 {
        return Err(DecodeError("NWAL1 count/length bound mismatch"));
    }
    let mut holders = BTreeMap::new();
    let mut sum = 0u128;
    let mut previous: Option<[u8; 72]> = None;
    for row in output[98..].chunks_exact(88) {
        let owner = Address::try_from_slice(&row[..72])
            .map_err(|_| DecodeError("invalid NWAL1 holder checksum"))?;
        if owner.chain_id().get() != chain_id || previous.is_some_and(|p| p >= *owner.as_bytes()) {
            return Err(DecodeError(
                "NWAL1 holders must be same-chain, unique and sorted",
            ));
        }
        let amount = u128::from_le_bytes(row[72..].try_into().expect("88-byte row"));
        if amount == 0 {
            return Err(DecodeError("NWAL1 zero holder is not canonical"));
        }
        sum = sum
            .checked_add(amount)
            .ok_or(DecodeError("NWAL1 holder sum overflow"))?;
        previous = Some(*owner.as_bytes());
        holders.insert(hex(owner.as_bytes()), amount);
    }
    if sum != total_supply {
        return Err(DecodeError("NWAL1 holder sum differs from supply"));
    }
    Ok(WasmAcceptanceSnapshot {
        chain_id,
        authority: hex(authority.as_bytes()),
        total_supply,
        holders,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WasmAcceptanceMetadata {
    pub name: String,
    pub symbol: String,
    pub decimals: u8,
    pub standard: String,
    pub max_holders: u16,
}
pub fn decode_wasm_acceptance_metadata(output: &[u8]) -> DecodeResult<WasmAcceptanceMetadata> {
    if output.len() > 1024 {
        return Err(DecodeError("WASM metadata exceeds bound"));
    }
    let metadata: WasmAcceptanceMetadata = serde_json::from_slice(output)
        .map_err(|_| DecodeError("invalid WASM acceptance metadata JSON"))?;
    if metadata.name != "Mars WASM Acceptance Token"
        || metadata.symbol != "MAT-WASM"
        || metadata.decimals != 8
        || metadata.standard != "NULSNativeFungibleWASM-u128-v1"
        || metadata.max_holders != 256
    {
        return Err(DecodeError("WASM metadata differs from reviewed guest"));
    }
    Ok(metadata)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nuls_api_bridge::{BlockHeaderView, TransactionCoinView};
    use nuls_core::ChainId;

    fn address(seed: u8, kind: AddressType, suite: CryptoSuite) -> Address {
        Address::from_public_key_hash(ChainId::new(2).unwrap(), kind, suite, [seed; 64])
    }
    fn owner() -> Address {
        address(7, AddressType::External, CryptoSuite::PqHigh)
    }
    fn contract() -> Address {
        address(9, AddressType::Contract, CryptoSuite::PqHigh)
    }
    fn hash(seed: u8) -> String {
        hex(&[seed; 64])
    }
    fn tx(seed: u8, vm: &str, target: Address, input: Option<Vec<u8>>) -> TransactionView {
        TransactionView {
            hash: hash(seed),
            transaction_type: 16,
            timestamp: 1,
            size_bytes: 1,
            block_hash: Some(hash(20)),
            block_height: Some(20),
            coinbase: None,
            inputs: vec![TransactionCoinView {
                address: hex(owner().as_bytes()),
                amount: "1".into(),
            }],
            outputs: vec![],
            contract_address: Some(hex(target.as_bytes())),
            vm_type: Some(vm.into()),
            contract_input: input.map(|b| hex(&b)),
        }
    }
    fn block(txs: Vec<TransactionView>) -> BlockView {
        BlockView {
            header: BlockHeaderView {
                hash: hash(20),
                parent_hash: hash(19),
                state_root: hash(0),
                merkle_root: hash(0),
                height: 20,
                time: 1,
                transaction_count: txs.len() as u32,
            },
            body_available: true,
            transaction_hashes: txs.iter().map(|t| t.hash.clone()).collect(),
            transactions: Some(txs),
        }
    }
    fn receipt(tx: &TransactionView, index: u32) -> ReceiptView {
        ReceiptView {
            transaction_hash: tx.hash.clone(),
            block_hash: hash(20),
            block_height: 20,
            transaction_index: index,
            success: true,
            gas_used: 1,
            effective_gas_price: "100".into(),
            contract_address: None,
            log_count: 0,
            logs: vec![],
        }
    }
    fn code(target: Address, vm: &str) -> ContractCodeView {
        // Synthetic attestation exercises the registry, not a VM interpreter.
        ContractCodeView {
            address: hex(target.as_bytes()),
            code_hex: hex(b"reviewed-fixture-test-bytes"),
            vm_type: Some(vm.into()),
        }
    }
    fn creation(target: Address, vm: &str, seed: u8) -> TransactionView {
        let mut tx = tx(seed, vm, target, None);
        tx.transaction_type = 15;
        tx.block_height = Some(10);
        tx.block_hash = Some(hash(10));
        tx
    }
    fn config(implementation: AssetImplementation, target: Address) -> AssetEffectsConfig {
        let mut config = AssetEffectsConfig::default();
        config
            .allow_fixture(&code_sha256(b"reviewed-fixture-test-bytes"), implementation)
            .unwrap();
        config
            .register_deployment(
                &code(target, implementation.vm_type()),
                &creation(target, implementation.vm_type(), 99),
                CodeEvidence {
                    first_height: 10,
                    last_height: 100,
                    historical_code_verified: true,
                },
            )
            .unwrap();
        config
    }
    fn custom(input: Option<Vec<u8>>, implementation: AssetImplementation) -> ExtractionReport {
        let tx = tx(1, implementation.vm_type(), contract(), input);
        extract_asset_effects(
            &block(vec![tx.clone()]),
            &[receipt(&tx, 0)],
            &config(implementation, contract()),
        )
    }
    fn wasm_input(op: u8, recipient: Address, amount: u128) -> Vec<u8> {
        let mut input = vec![op];
        input.extend_from_slice(recipient.as_bytes());
        input.extend_from_slice(&amount.to_le_bytes());
        input
    }
    fn move_call(function: &str, args: &[Vec<u8>]) -> Vec<u8> {
        assert!(function.len() < 128 && args.len() < 128);
        let mut input = vec![13];
        input.extend_from_slice(b"MarsTestToken");
        input.push(function.len() as u8);
        input.extend_from_slice(function.as_bytes());
        input.extend_from_slice(&[0, 0, args.len() as u8]);
        for arg in args {
            assert!(arg.len() < 128);
            input.push(arg.len() as u8);
            input.extend_from_slice(arg);
        }
        input
    }
    fn svm_init(amount: u64) -> Vec<u8> {
        let mut input = b"NSTI1\0".to_vec();
        input.extend_from_slice(&[0, 6]);
        input.extend_from_slice(&amount.to_le_bytes());
        input.extend_from_slice(&svm_owner_address(&owner()));
        input
    }
    fn svm_transfer(amount: u64) -> Vec<u8> {
        let mut input = b"NSTI1\0".to_vec();
        input.push(1);
        input.extend_from_slice(&[8; 32]);
        input.extend_from_slice(&amount.to_le_bytes());
        input
    }
    fn state(supply: u64, holders: &[([u8; 32], u64)]) -> Vec<u8> {
        let mut state = b"NSTK1\0".to_vec();
        state.push(6);
        state.extend_from_slice(&[7; 32]);
        state.extend_from_slice(&supply.to_le_bytes());
        state.extend_from_slice(&(holders.len() as u32).to_le_bytes());
        for (owner, amount) in holders {
            state.extend_from_slice(owner);
            state.extend_from_slice(&amount.to_le_bytes());
        }
        state
    }
    fn topic(seed: u8) -> String {
        let mut topic = [0; 32];
        topic[12..].fill(seed);
        hex(&topic)
    }
    fn log(from: u8, to: u8, amount: u64, index: u64) -> ReceiptLogView {
        let mut data = [0; 32];
        data[24..].copy_from_slice(&amount.to_be_bytes());
        ReceiptLogView {
            address: hex(contract().as_bytes()),
            topics: vec![TRANSFER_TOPIC.into(), topic(from), topic(to)],
            data_hex: hex(&data),
            log_index: index,
        }
    }
    fn evm_report(logs: Vec<ReceiptLogView>) -> ExtractionReport {
        let tx = tx(1, "evm", contract(), Some(vec![0x70, 0xa0, 0x82, 0x31]));
        let mut receipt = receipt(&tx, 0);
        receipt.log_count = logs.len() as u32;
        receipt.logs = logs;
        extract_asset_effects(&block(vec![tx]), &[receipt], &AssetEffectsConfig::default())
    }
    fn reason(report: &ExtractionReport, reason: UnsupportedReason) -> bool {
        report.unsupported.iter().any(|p| p.reason == reason)
    }

    #[test]
    fn evm_receipts_classify_mint_transfer_burn_and_preserve_zero_amount() {
        let report = evm_report(vec![
            log(0, 7, 10, 0),
            log(7, 8, 3, 1),
            log(8, 0, 2, 2),
            log(7, 8, 0, 3),
        ]);
        assert!(report.unsupported.is_empty());
        assert_eq!(
            report.effects.iter().map(|e| e.kind).collect::<Vec<_>>(),
            vec![
                AssetEffectKind::Mint,
                AssetEffectKind::Transfer,
                AssetEffectKind::Burn,
                AssetEffectKind::Transfer
            ]
        );
        assert!(report.effects[0].from.is_none());
        assert!(report.effects[2].to.is_none());
        assert_eq!(report.effects[3].amount, "0");
        assert_eq!(report.implementations.len(), 1);
        assert_eq!(report.effects[0].source, AssetEffectSource::ReceiptLog);
        assert_eq!(
            report.effects[0].asset_id,
            format!("erc20:{}", evm_address_alias(&contract()))
        );
    }

    #[test]
    fn evm_uint256_max_and_erc721_token_identity_are_lossless() {
        let mut erc20 = log(0, 7, 1, 0);
        erc20.data_hex = "ff".repeat(32);
        let mut nft = log(0, 7, 1, 1);
        nft.topics.push("ff".repeat(32));
        nft.data_hex.clear();
        let report = evm_report(vec![erc20, nft]);
        let max = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
        assert_eq!(report.effects[0].amount, max);
        assert_eq!(report.effects[1].amount, "1");
        assert!(report.effects[1].asset_id.ends_with(max));
        assert_eq!(
            report.effects[1].implementation_id,
            AssetImplementation::Erc721TransferLog.id()
        );
    }

    #[test]
    fn evm_strict_decoder_rejects_bad_padding_topic_count_and_data() {
        let mut padded = log(7, 8, 1, 0);
        padded.topics[1].replace_range(..2, "01");
        let mut excess = log(7, 8, 1, 1);
        excess.topics.extend([topic(1), topic(2)]);
        let mut short = log(7, 8, 1, 2);
        short.data_hex = "01".into();
        let mut nft_data = log(7, 8, 1, 3);
        nft_data.topics.push(topic(1));
        let both_zero = log(0, 0, 1, 4);
        for malformed in [padded, excess, short, nft_data, both_zero] {
            let report = evm_report(vec![malformed]);
            assert!(report.effects.is_empty());
            assert!(reason(&report, UnsupportedReason::MalformedLog));
        }
    }

    #[test]
    fn evm_calldata_without_logs_never_generates_an_effect() {
        let report = evm_report(vec![]);
        assert!(report.effects.is_empty());
        let mut other = log(7, 8, 1, 0);
        other.topics[0] = "11".repeat(32);
        assert!(evm_report(vec![other]).effects.is_empty());
    }

    #[test]
    fn reverted_receipts_never_generate_evm_or_custom_effects() {
        for vm in ["evm", "wasm"] {
            let tx = tx(1, vm, contract(), Some(wasm_input(0, owner(), 20)));
            let mut receipt = receipt(&tx, 0);
            receipt.success = false;
            receipt.logs = vec![log(0, 7, 1, 0)];
            receipt.log_count = 1;
            assert!(extract_asset_effects(
                &block(vec![tx]),
                &[receipt],
                &config(AssetImplementation::Nrc20WasmV2, contract())
            )
            .effects
            .is_empty());
        }
    }

    #[test]
    fn receipts_require_exact_membership_position_hash_height_and_count() {
        let tx = tx(1, "evm", contract(), None);
        let base = receipt(&tx, 0);
        for mutation in 0..5 {
            let mut receipt = base.clone();
            receipt.logs = vec![log(0, 7, 1, 0)];
            receipt.log_count = 1;
            match mutation {
                0 => receipt.block_height += 1,
                1 => receipt.block_hash = hash(8),
                2 => receipt.transaction_index = 1,
                3 => receipt.transaction_hash = hash(2),
                _ => receipt.log_count = 0,
            }
            let report = extract_asset_effects(
                &block(vec![tx.clone()]),
                &[receipt],
                &AssetEffectsConfig::default(),
            );
            assert!(report.effects.is_empty());
            assert!(!report.receipts_complete);
            assert!(reason(
                &report,
                UnsupportedReason::ReceiptAssociationMismatch
            ));
        }
    }

    #[test]
    fn duplicate_receipts_and_duplicate_block_log_indices_are_not_double_counted() {
        let tx1 = tx(1, "evm", contract(), None);
        let tx2 = tx(2, "evm", contract(), None);
        let mut r1 = receipt(&tx1, 0);
        r1.logs = vec![log(0, 7, 1, 0)];
        r1.log_count = 1;
        let mut r2 = receipt(&tx2, 1);
        r2.logs = vec![log(7, 8, 1, 0)];
        r2.log_count = 1;
        let report = extract_asset_effects(
            &block(vec![tx1.clone()]),
            &[r1.clone(), r1.clone()],
            &AssetEffectsConfig::default(),
        );
        assert!(report.effects.is_empty());
        assert!(reason(&report, UnsupportedReason::DuplicateReceipt));
        let report = extract_asset_effects(
            &block(vec![tx1, tx2]),
            &[r1, r2],
            &AssetEffectsConfig::default(),
        );
        assert!(report.effects.is_empty());
        assert!(reason(&report, UnsupportedReason::MalformedLog));
    }

    #[test]
    fn effects_are_ordered_by_execution_not_hash_or_receipt_input_order() {
        let first = tx(200, "evm", contract(), None);
        let second = tx(1, "evm", contract(), None);
        let mut r1 = receipt(&first, 0);
        r1.logs = vec![log(0, 7, 10, 0)];
        r1.log_count = 1;
        let mut r2 = receipt(&second, 1);
        r2.logs = vec![log(7, 8, 3, 1)];
        r2.log_count = 1;
        let block = block(vec![first.clone(), second.clone()]);
        let report = extract_asset_effects(
            &block,
            &[r2.clone(), r1.clone()],
            &AssetEffectsConfig::default(),
        );
        assert_eq!(
            report
                .effects
                .iter()
                .map(|e| e.transaction_hash.clone())
                .collect::<Vec<_>>(),
            vec![first.hash, second.hash]
        );
        assert_eq!(
            report,
            extract_asset_effects(&block, &[r1, r2], &AssetEffectsConfig::default())
        );
    }

    #[test]
    fn wasm_mint_transfer_self_transfer_and_read_filters_match_fixture() {
        let mint = custom(
            Some(wasm_input(0, owner(), u128::MAX)),
            AssetImplementation::Nrc20WasmV2,
        );
        assert_eq!(mint.effects[0].amount, u128::MAX.to_string());
        assert!(mint.effects[0].from.is_none());
        let transfer = custom(
            Some(wasm_input(1, owner(), 7)),
            AssetImplementation::Nrc20WasmV2,
        );
        assert_eq!(transfer.effects[0].from, transfer.effects[0].to);
        assert_eq!(transfer.effects[0].kind, AssetEffectKind::Transfer);
        for op in 2..=4 {
            assert!(custom(
                Some(wasm_input(op, owner(), 0)),
                AssetImplementation::Nrc20WasmV2
            )
            .effects
            .is_empty());
        }
    }

    #[test]
    fn wasm_rejects_wrong_length_invalid_recipient_and_zero_amount() {
        for input in [
            vec![],
            vec![0; 88],
            vec![0; 90],
            wasm_input(0, owner(), 0),
            vec![0; 89],
        ] {
            let report = custom(Some(input), AssetImplementation::Nrc20WasmV2);
            assert!(report.effects.is_empty());
            assert!(reason(&report, UnsupportedReason::MalformedInput));
        }
        let report = custom(
            Some(wasm_input(5, owner(), 1)),
            AssetImplementation::Nrc20WasmV2,
        );
        assert!(reason(&report, UnsupportedReason::UnsupportedOperation));
    }

    #[test]
    fn svm_initialization_and_transfer_use_authenticated_caller() {
        let init = custom(Some(svm_init(100)), AssetImplementation::NulsSvmTokenV1);
        assert_eq!(init.effects[0].amount, "100");
        assert_eq!(
            init.effects[0].to,
            Some(format!("svm:0x{}", hex(&svm_owner_address(&owner()))))
        );
        let transfer = custom(Some(svm_transfer(9)), AssetImplementation::NulsSvmTokenV1);
        assert_eq!(transfer.effects[0].from, init.effects[0].to);
        assert_eq!(transfer.effects[0].amount, "9");
        let mut spoof = svm_init(100);
        spoof[16] ^= 1;
        assert!(reason(
            &custom(Some(spoof), AssetImplementation::NulsSvmTokenV1),
            UnsupportedReason::MalformedInput
        ));
    }

    #[test]
    fn svm_rejects_zero_truncated_trailing_and_unknown_operations() {
        for input in [
            svm_init(0),
            svm_transfer(0),
            vec![0; 47],
            svm_init(5)[..47].to_vec(),
            [svm_transfer(1), vec![0]].concat(),
        ] {
            let report = custom(Some(input), AssetImplementation::NulsSvmTokenV1);
            assert!(report.effects.is_empty());
            assert!(reason(&report, UnsupportedReason::MalformedInput));
        }
        let mut input = svm_transfer(1);
        input[6] = 2;
        assert!(reason(
            &custom(Some(input), AssetImplementation::NulsSvmTokenV1),
            UnsupportedReason::UnsupportedOperation
        ));
    }

    #[test]
    fn nstk_snapshot_checks_duplicate_zero_overflow_sum_and_counts() {
        let valid = state(7, &[([1; 32], 3), ([2; 32], 4)]);
        let decoded = decode_nstk_state(&valid, 2).unwrap();
        assert_eq!(decoded.total_supply, 7);
        assert_eq!(decoded.holders.len(), 2);
        for invalid in [
            state(7, &[([1; 32], 3), ([1; 32], 4)]),
            state(0, &[([1; 32], 0)]),
            state(u64::MAX, &[([1; 32], u64::MAX), ([2; 32], 1)]),
            state(8, &[([1; 32], 7)]),
            valid[..valid.len() - 1].to_vec(),
            [valid.clone(), vec![0]].concat(),
        ] {
            assert!(decode_nstk_state(&invalid, 2).is_err());
        }
        assert!(decode_nstk_state(&valid, 1).is_err());
        assert!(decode_nstk_state(&valid, MAX_HOLDERS + 1).is_err());
        let mut huge = valid;
        huge[47..51].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(decode_nstk_state(&huge, 2).is_err());
    }

    #[test]
    fn move_mint_extracts_only_u64_and_does_not_fabricate_transfer_or_burn() {
        for amount in [0, u64::MAX] {
            let report = custom(
                Some(move_call("mint", &[amount.to_le_bytes().to_vec()])),
                AssetImplementation::MoveBalanceFixtureV1,
            );
            assert_eq!(report.effects[0].amount, amount.to_string());
            assert_eq!(report.effects[0].kind, AssetEffectKind::Mint);
            assert_eq!(
                report.effects[0].to,
                Some(format!("move:0x{}", hex(&move_owner_address(&owner()))))
            );
        }
        for function in ["transfer", "burn"] {
            let report = custom(
                Some(move_call(function, &[])),
                AssetImplementation::MoveBalanceFixtureV1,
            );
            assert!(report.effects.is_empty());
            assert!(reason(&report, UnsupportedReason::UnsupportedOperation));
        }
        assert!(custom(
            Some(move_balance_probe_input(&owner())),
            AssetImplementation::MoveBalanceFixtureV1
        )
        .effects
        .is_empty());
    }

    #[test]
    fn move_manual_bcs_rejects_trailing_noncanonical_overflow_and_bad_types() {
        let valid = move_call("mint", &[1u64.to_le_bytes().to_vec()]);
        for input in [
            vec![],
            vec![0x80, 0],
            vec![0xff; 5],
            [valid.clone(), vec![0]].concat(),
            valid[..valid.len() - 1].to_vec(),
            vec![0xff; MAX_MOVE_INPUT + 1],
        ] {
            assert!(decode_move_call(&input).is_err());
        }
        for args in [vec![], vec![vec![1; 7]], vec![vec![1; 8], vec![2; 32]]] {
            let report = custom(
                Some(move_call("mint", &args)),
                AssetImplementation::MoveBalanceFixtureV1,
            );
            assert!(report.effects.is_empty());
            assert!(reason(&report, UnsupportedReason::MalformedInput));
        }
        let mut wrong = valid.clone();
        wrong[1] = b'X';
        assert!(reason(
            &custom(Some(wrong), AssetImplementation::MoveBalanceFixtureV1),
            UnsupportedReason::MalformedInput
        ));
        // Option address is an exact 32-byte AccountAddress, not a vector.
        let option_index = 1 + 13 + 1 + 4;
        let mut explicit = valid;
        explicit[option_index] = 1;
        explicit.splice(option_index + 1..option_index + 1, move_module_address());
        assert_eq!(
            decode_move_call(&explicit).unwrap().module_address,
            Some(move_module_address())
        );
        assert_eq!(
            custom(
                Some(explicit.clone()),
                AssetImplementation::MoveBalanceFixtureV1
            )
            .effects
            .len(),
            1
        );
        explicit[option_index + 1] = 1;
        assert!(reason(
            &custom(Some(explicit), AssetImplementation::MoveBalanceFixtureV1),
            UnsupportedReason::MalformedInput
        ));
    }

    #[test]
    fn known_move_mapping_and_live_return_bcs_decode_exactly() {
        let owner=parse_address("02000101741f55c3a8749b1d533f135083012ec74634d62491be7b3f04ba6d6d656602da459afa933c1ff0646f07382106d709b3769b163a12717da7df1e0979b9acab07b90700a9").unwrap();
        assert_eq!(
            hex(&move_owner_address(&owner)),
            "91721fa019bff019c02f2bc4d79cc269fdeb9d26a8aa03de52e58b812bb18e88"
        );
        let output = decode_hex("0103553634010800e1f50500000000", 128).unwrap();
        assert_eq!(decode_move_balance_output(&output).unwrap(), 100_000_000);
        assert_eq!(
            decode_move_call(&move_balance_probe_input(&owner))
                .unwrap()
                .args,
            vec![move_owner_address(&owner).to_vec()]
        );
        for invalid in [
            vec![],
            [output.clone(), vec![0]].concat(),
            output[..output.len() - 1].to_vec(),
        ] {
            assert!(decode_move_balance_output(&invalid).is_err());
        }
        let mut wrong_type = output;
        wrong_type[2] = b'I';
        assert!(decode_move_balance_output(&wrong_type).is_err());
    }

    fn move_output(tags: &[&str], values: &[Vec<u8>]) -> Vec<u8> {
        let mut output = Vec::new();
        write_bcs_len(&mut output, tags.len());
        for tag in tags {
            write_bcs_len(&mut output, tag.len());
            output.extend_from_slice(tag.as_bytes());
        }
        write_bcs_len(&mut output, values.len());
        for value in values {
            write_bcs_len(&mut output, value.len());
            output.extend_from_slice(value);
        }
        output
    }
    fn move_holder_output(supply: u64, pairs: &[([u8; 32], u64)]) -> Vec<u8> {
        let mut owners = Vec::new();
        write_bcs_len(&mut owners, pairs.len());
        let mut balances = Vec::new();
        write_bcs_len(&mut balances, pairs.len());
        for (owner, amount) in pairs {
            owners.extend_from_slice(owner);
            balances.extend_from_slice(&amount.to_le_bytes());
        }
        move_output(
            &["Vector(Address)", "Vector(U64)", "U64"],
            &[owners, balances, supply.to_le_bytes().to_vec()],
        )
    }

    #[test]
    fn acceptance_move_snapshot_rejects_duplicate_zero_overflow_and_incomplete_totals() {
        let valid = move_holder_output(7, &[([1; 32], 3), ([2; 32], 4)]);
        let snapshot = decode_move_acceptance_holders_output(&valid).unwrap();
        assert_eq!(snapshot.total_supply, 7);
        assert_eq!(snapshot.holders.len(), 2);
        for invalid in [
            move_holder_output(7, &[([1; 32], 3), ([1; 32], 4)]),
            move_holder_output(0, &[([1; 32], 0)]),
            move_holder_output(u64::MAX, &[([1; 32], u64::MAX), ([2; 32], 1)]),
            move_holder_output(8, &[([1; 32], 7)]),
            [valid.clone(), vec![0]].concat(),
            valid[..valid.len() - 1].to_vec(),
        ] {
            assert!(decode_move_acceptance_holders_output(&invalid).is_err());
        }
        assert_eq!(
            decode_move_acceptance_holders_output(&move_holder_output(0, &[]))
                .unwrap()
                .total_supply,
            0
        );
        let mut too_many = Vec::new();
        write_bcs_len(&mut too_many, MOVE_ACCEPTANCE_MAX_HOLDERS + 1);
        assert!(decode_move_acceptance_holders_output(&move_output(
            &["Vector(Address)", "Vector(U64)", "U64"],
            &[too_many, vec![0], vec![0; 8]]
        ))
        .is_err());
    }

    #[test]
    fn acceptance_move_serialized_shapes_and_signer_claims_fail_closed() {
        let ledger = move_owner_address(&owner());
        let implementation = AssetImplementation::MoveNativeFungibleNulsV1;
        let mint = encode_move_acceptance_call(
            "mint",
            &[
                ledger.to_vec(),
                ledger.to_vec(),
                vec![8; 32],
                5u64.to_le_bytes().to_vec(),
            ],
        )
        .unwrap();
        let report = custom(Some(mint), implementation);
        assert!(report.is_complete());
        assert_eq!(report.effects[0].kind, AssetEffectKind::Mint);
        assert!(report.effects[0]
            .asset_id
            .ends_with(&format!(":ledger:0x{}", hex(&ledger))));
        let burn = encode_move_acceptance_call(
            "burn",
            &[
                ledger.to_vec(),
                ledger.to_vec(),
                1u64.to_le_bytes().to_vec(),
            ],
        )
        .unwrap();
        let report = custom(Some(burn), implementation);
        assert_eq!(report.effects[0].kind, AssetEffectKind::Burn);
        assert!(report.effects[0].to.is_none());
        for function in ["mint", "transfer", "burn", "holders"] {
            assert!(encode_move_acceptance_call(function, &[]).is_err());
        }
        assert!(encode_move_acceptance_call(
            "burn",
            &[ledger.to_vec(), ledger.to_vec(), vec![0; 7]]
        )
        .is_err());
        assert!(encode_move_acceptance_call("burnFrom", &[]).is_err());
        let spoof = encode_move_acceptance_call(
            "mint",
            &[
                ledger.to_vec(),
                vec![9; 32],
                vec![8; 32],
                5u64.to_le_bytes().to_vec(),
            ],
        )
        .unwrap();
        assert!(custom(Some(spoof), implementation).effects.is_empty());
        let init = encode_move_acceptance_call("initialize", &[ledger.to_vec()]).unwrap();
        assert!(custom(Some(init), implementation).effects.is_empty());
    }

    #[test]
    fn acceptance_move_ledgers_and_probes_are_explicit_not_contract_wide_guesses() {
        let implementation = AssetImplementation::MoveNativeFungibleNulsV1;
        let config = config(implementation, contract());
        let binding = config.deployment(&hex(contract().as_bytes())).unwrap();
        let first = move_acceptance_asset_id(&binding.asset_id, &[1; 32]).unwrap();
        let second = move_acceptance_asset_id(&binding.asset_id, &[2; 32]).unwrap();
        assert_ne!(first, second);
        let first_probe = config
            .runtime_probe(&first, 20, RuntimeProbeOperation::Supply, Some(&owner()))
            .unwrap();
        let second_probe = config
            .runtime_probe(&second, 20, RuntimeProbeOperation::Supply, Some(&owner()))
            .unwrap();
        assert_ne!(first_probe.input_hex, second_probe.input_hex);
        assert_eq!(first_probe.contract_address, second_probe.contract_address);
        assert!(config
            .runtime_probe(
                &binding.asset_id,
                20,
                RuntimeProbeOperation::Supply,
                Some(&owner())
            )
            .is_err());
        assert!(config
            .runtime_probe(&first, 20, RuntimeProbeOperation::Supply, None)
            .is_err());
        assert!(config
            .runtime_probe(
                &first,
                20,
                RuntimeProbeOperation::AccountSnapshot,
                Some(&owner())
            )
            .is_ok());
        assert!(!AssetEffectsConfig::with_audited_fixtures()
            .allowlist
            .contains_key(MOVE_ACCEPTANCE_SHA256));
        assert!(!AssetEffectsConfig::with_audited_fixtures()
            .allowlist
            .contains_key(EVM_ACCEPTANCE_SHA256));
        assert!(implementation.capabilities().extractable.burn);
        assert!(
            !AssetImplementation::MoveBalanceFixtureV1
                .capabilities()
                .extractable
                .burn
        );
    }

    #[test]
    fn evm_typed_evidence_is_not_attached_to_an_ambiguous_execution_alias() {
        let legacy = contract().with_crypto_suite(CryptoSuite::Ed25519);
        let mut config = config(AssetImplementation::MarsEvmAcceptanceV1, legacy);
        config
            .register_deployment(
                &code(contract(), "evm"),
                &creation(contract(), "evm", 98),
                CodeEvidence {
                    first_height: 10,
                    last_height: 100,
                    historical_code_verified: true,
                },
            )
            .unwrap();
        let asset_id = format!("erc20:{}", evm_address_alias(&contract()));
        assert!(config
            .runtime_probe(&asset_id, 20, RuntimeProbeOperation::Supply, None)
            .is_err());
        assert!(verified_evm_program(&config, &hex(contract().as_bytes()), 20).is_none());
    }

    #[test]
    fn unknown_full_fingerprint_and_wrong_vm_are_not_standard_guesses() {
        let tx = tx(1, "wasm", contract(), Some(wasm_input(0, owner(), 1)));
        let mut config = AssetEffectsConfig::with_audited_fixtures();
        config
            .register_deployment(
                &code(contract(), "wasm"),
                &creation(contract(), "wasm", 99),
                CodeEvidence {
                    first_height: 10,
                    last_height: 100,
                    historical_code_verified: true,
                },
            )
            .unwrap();
        let report = extract_asset_effects(&block(vec![tx.clone()]), &[receipt(&tx, 0)], &config);
        assert!(report.effects.is_empty());
        assert!(reason(&report, UnsupportedReason::UnknownFingerprint));
        assert!(config
            .allow_fixture(&WASM_FIXTURE_SHA256[..63], AssetImplementation::Nrc20WasmV2)
            .is_err());
        assert!(AssetEffectsConfig::default()
            .allow_fixture(WASM_FIXTURE_SHA256, AssetImplementation::Erc20TransferLog)
            .is_err());
        let mut config = AssetEffectsConfig::default();
        config
            .allow_fixture(
                &code_sha256(b"reviewed-fixture-test-bytes"),
                AssetImplementation::Nrc20WasmV2,
            )
            .unwrap();
        assert!(config
            .register_deployment(
                &code(contract(), "move"),
                &creation(contract(), "move", 99),
                CodeEvidence {
                    first_height: 10,
                    last_height: 100,
                    historical_code_verified: true
                }
            )
            .is_err());
        let mut wrong = tx.clone();
        wrong.vm_type = Some("move".into());
        assert!(reason(
            &extract_asset_effects(
                &block(vec![wrong.clone()]),
                &[receipt(&wrong, 0)],
                &super::tests::config(AssetImplementation::Nrc20WasmV2, contract())
            ),
            UnsupportedReason::VmMismatch
        ));
    }

    #[test]
    fn missing_historical_inputs_bodies_and_receipts_are_explicit() {
        let report = custom(None, AssetImplementation::Nrc20WasmV2);
        assert!(!report.historical_inputs_complete);
        assert!(reason(&report, UnsupportedReason::MissingHistoricalInputs));
        let tx = tx(1, "wasm", contract(), Some(wasm_input(0, owner(), 1)));
        let report = extract_asset_effects(
            &block(vec![tx.clone()]),
            &[],
            &config(AssetImplementation::Nrc20WasmV2, contract()),
        );
        assert!(!report.receipts_complete);
        assert!(report.effects.is_empty());
        assert!(reason(&report, UnsupportedReason::MissingReceipt));
        let mut block = block(vec![tx.clone()]);
        block.transactions = None;
        block.body_available = false;
        let report = extract_asset_effects(
            &block,
            &[receipt(&tx, 0)],
            &config(AssetImplementation::Nrc20WasmV2, contract()),
        );
        assert!(!report.historical_inputs_complete);
        assert!(report.effects.is_empty());
        let mut r = receipt(&tx, 0);
        r.logs = vec![log(0, 7, 1, 0)];
        r.log_count = 1;
        assert_eq!(
            extract_asset_effects(&block, &[r], &AssetEffectsConfig::default())
                .effects
                .len(),
            1
        );
    }

    #[test]
    fn historical_code_evidence_is_not_inferred_from_latest_code() {
        for evidence in [
            CodeEvidence {
                first_height: 10,
                last_height: 19,
                historical_code_verified: true,
            },
            CodeEvidence {
                first_height: 21,
                last_height: 100,
                historical_code_verified: true,
            },
            CodeEvidence {
                first_height: 10,
                last_height: 100,
                historical_code_verified: false,
            },
        ] {
            let mut config = AssetEffectsConfig::default();
            config
                .allow_fixture(
                    &code_sha256(b"reviewed-fixture-test-bytes"),
                    AssetImplementation::Nrc20WasmV2,
                )
                .unwrap();
            let binding = config
                .register_deployment(
                    &code(contract(), "wasm"),
                    &creation(contract(), "wasm", 99),
                    evidence,
                )
                .unwrap();
            let tx = tx(1, "wasm", contract(), Some(wasm_input(0, owner(), 1)));
            let report =
                extract_asset_effects(&block(vec![tx.clone()]), &[receipt(&tx, 0)], &config);
            assert!(report.effects.is_empty());
            assert!(reason(&report, UnsupportedReason::HistoricalCodeUnverified));
            assert!(config
                .runtime_probe(&binding.asset_id, 20, RuntimeProbeOperation::Supply, None)
                .is_err());
        }
    }

    #[test]
    fn missing_or_cross_chain_caller_is_not_inferred_from_outputs() {
        let mut tx = tx(1, "wasm", contract(), Some(wasm_input(1, owner(), 1)));
        tx.inputs.clear();
        tx.outputs = vec![TransactionCoinView {
            address: hex(owner().as_bytes()),
            amount: "1".into(),
        }];
        assert!(reason(
            &extract_asset_effects(
                &block(vec![tx.clone()]),
                &[receipt(&tx, 0)],
                &config(AssetImplementation::Nrc20WasmV2, contract())
            ),
            UnsupportedReason::MalformedInput
        ));
        tx.inputs = vec![TransactionCoinView {
            address: hex(Address::from_public_key_hash(
                ChainId::new(3).unwrap(),
                AddressType::External,
                CryptoSuite::PqHigh,
                [7; 64],
            )
            .as_bytes()),
            amount: "1".into(),
        }];
        assert!(reason(
            &extract_asset_effects(
                &block(vec![tx.clone()]),
                &[receipt(&tx, 0)],
                &config(AssetImplementation::Nrc20WasmV2, contract())
            ),
            UnsupportedReason::MalformedInput
        ));
    }

    #[test]
    fn capabilities_report_custom_interfaces_not_move_fa_spl_or_cw20() {
        let move_caps = AssetImplementation::MoveBalanceFixtureV1.capabilities();
        assert!(!move_caps.extractable.transfer);
        assert!(!move_caps.extractable.burn);
        assert!(!move_caps.queries.supply);
        let wasm_caps = AssetImplementation::Nrc20WasmV2.capabilities();
        assert!(wasm_caps.queries.supply);
        assert!(!wasm_caps.extractable.burn);
        assert!(!wasm_caps.queries.complete_holder_snapshot);
        let svm_caps = AssetImplementation::NulsSvmTokenV1.capabilities();
        assert!(svm_caps.queries.complete_holder_snapshot);
        assert!(!svm_caps.extractable.burn);
        for implementation in [
            AssetImplementation::MoveBalanceFixtureV1,
            AssetImplementation::NulsSvmTokenV1,
            AssetImplementation::Nrc20WasmV2,
        ] {
            assert!(!implementation.capabilities().standard_compliance_verified);
        }
        assert!(AssetImplementation::Erc20TransferLog
            .capabilities()
            .callable
            .is_none());
        assert!(
            !AssetImplementation::MarsEvmTestTokenV1
                .capabilities()
                .callable
                .unwrap()
                .mint
        );
    }

    #[test]
    fn wasm_legacy_root_gap_routes_original_execution_not_codeview_alias() {
        // Actual addresses/output bytes from the read-only investigation; this
        // tests routing and decoding only, not a fabricated live VM invocation.
        let legacy=parse_address("020002060000000000000000000000000000000000000000000000000000000000000000000000000000000000000000529fac4a68e7579d476051f5634b209a28ff2c4c47188408").unwrap();
        let published = legacy.with_crypto_suite(CryptoSuite::PqHigh);
        let mut config = AssetEffectsConfig::default();
        config
            .allow_fixture(
                &code_sha256(b"reviewed-fixture-test-bytes"),
                AssetImplementation::Nrc20WasmV2,
            )
            .unwrap();
        let identity = config
            .register_deployment(
                &code(published, "wasm"),
                &creation(legacy, "wasm", 99),
                CodeEvidence {
                    first_height: 10,
                    last_height: 100,
                    historical_code_verified: true,
                },
            )
            .unwrap();
        let probe = config
            .runtime_probe(&identity.asset_id, 20, RuntimeProbeOperation::Supply, None)
            .unwrap();
        assert_eq!(probe.contract_address, hex(legacy.as_bytes()));
        assert_eq!(probe.published_address, hex(published.as_bytes()));
        assert_ne!(probe.contract_address, probe.published_address);
        assert_eq!(probe.method, "nuls_v1_contractSimulate");
        assert_eq!(probe.input_hex, hex(&wasm_supply_probe_input()));
        assert!(probe.state_is_latest_unanchored);
        assert_eq!(
            decode_wasm_amount_output(&decode_hex("00e1f505000000000000000000000000", 16).unwrap())
                .unwrap(),
            100_000_000
        );
        assert_eq!(decode_wasm_amount_output(&[0; 16]).unwrap(), 0);
        assert!(config.deployment(&hex(published.as_bytes())).is_err());
        assert_eq!(
            normalize_state_address(&legacy.to_string_address()).unwrap(),
            hex(legacy.as_bytes())
        );
        let tx = tx(1, "wasm", legacy, Some(wasm_input(0, owner(), 1)));
        let report = extract_asset_effects(&block(vec![tx.clone()]), &[receipt(&tx, 0)], &config);
        assert_eq!(report.effects[0].asset_id, identity.asset_id);
        assert_eq!(
            report.implementations[0].execution_address,
            Some(hex(legacy.as_bytes()))
        );
    }

    #[test]
    fn independent_legacy_and_pq_deployments_never_merge() {
        let legacy = contract().with_crypto_suite(CryptoSuite::Ed25519);
        let pq = contract();
        let mut config = config(AssetImplementation::Nrc20WasmV2, legacy);
        let legacy_id = config.deployment(&hex(legacy.as_bytes())).unwrap().clone();
        let pq_id = config
            .register_deployment(
                &code(pq, "wasm"),
                &creation(pq, "wasm", 98),
                CodeEvidence {
                    first_height: 10,
                    last_height: 100,
                    historical_code_verified: true,
                },
            )
            .unwrap();
        assert_eq!(legacy_id.published_address, pq_id.published_address);
        assert_ne!(legacy_id.asset_id, pq_id.asset_id);
        assert_ne!(
            config
                .runtime_probe(&legacy_id.asset_id, 20, RuntimeProbeOperation::Supply, None)
                .unwrap()
                .contract_address,
            config
                .runtime_probe(&pq_id.asset_id, 20, RuntimeProbeOperation::Supply, None)
                .unwrap()
                .contract_address
        );
    }

    #[test]
    fn deployment_registration_requires_creation_not_only_a_codeview() {
        let mut config = AssetEffectsConfig::default();
        let evidence = CodeEvidence {
            first_height: 10,
            last_height: 100,
            historical_code_verified: true,
        };
        let mut creation = creation(contract(), "wasm", 99);
        creation.transaction_type = 3;
        assert!(config
            .register_deployment(&code(contract(), "wasm"), &creation, evidence)
            .is_err());
        creation.transaction_type = 15;
        creation.block_hash = None;
        assert!(config
            .register_deployment(&code(contract(), "wasm"), &creation, evidence)
            .is_err());
        creation.block_hash = Some(hash(10));
        assert!(config
            .register_deployment(
                &code(
                    address(2, AddressType::Contract, CryptoSuite::PqHigh),
                    "wasm"
                ),
                &creation,
                evidence
            )
            .is_err());
        creation.block_height = Some(11);
        assert!(config
            .register_deployment(&code(contract(), "wasm"), &creation, evidence)
            .is_err());
    }

    #[test]
    fn four_vm_probe_helpers_produce_exact_read_only_interfaces() {
        for implementation in [
            AssetImplementation::MarsEvmTestTokenV1,
            AssetImplementation::NulsSvmTokenV1,
            AssetImplementation::MoveBalanceFixtureV1,
            AssetImplementation::Nrc20WasmV2,
        ] {
            let config = config(implementation, contract());
            let identity = config.deployment(&hex(contract().as_bytes())).unwrap();
            let operation = if implementation == AssetImplementation::NulsSvmTokenV1 {
                RuntimeProbeOperation::AccountSnapshot
            } else {
                RuntimeProbeOperation::Balance
            };
            let probe = config
                .runtime_probe(&identity.asset_id, 20, operation, Some(&owner()))
                .unwrap();
            assert_eq!(probe.contract_address, hex(contract().as_bytes()));
            assert!(probe.state_is_latest_unanchored);
            match implementation {
                AssetImplementation::MarsEvmTestTokenV1 => {
                    assert_eq!(probe.method, "eth_call");
                    assert_eq!(probe.input_hex.len(), 72);
                    assert_eq!(
                        probe.evm_contract_alias,
                        Some(evm_address_alias(&contract()))
                    );
                }
                AssetImplementation::NulsSvmTokenV1 => {
                    assert_eq!(probe.method, "nuls_v1_svmAccountData");
                    assert!(probe.input_hex.is_empty());
                }
                AssetImplementation::MoveBalanceFixtureV1 => {
                    assert_eq!(
                        decode_move_call(&decode_hex(&probe.input_hex, 4096).unwrap())
                            .unwrap()
                            .function_name,
                        "balance_of"
                    );
                    assert!(config
                        .runtime_probe(&identity.asset_id, 20, RuntimeProbeOperation::Supply, None)
                        .is_err());
                }
                AssetImplementation::Nrc20WasmV2 => {
                    assert_eq!(
                        decode_hex(&probe.input_hex, 89).unwrap(),
                        wasm_balance_probe_input(&owner())
                    );
                    assert!(config
                        .runtime_probe(&identity.asset_id, 20, RuntimeProbeOperation::Balance, None)
                        .is_err());
                }
                _ => unreachable!(),
            }
        }
        assert_eq!(hex(&evm_supply_probe_input()), "18160ddd");
        assert_eq!(wasm_supply_probe_input().len(), 89);
        assert_eq!(wasm_metadata_probe_input()[0], 4);
        assert!(decode_wasm_amount_output(&[0; 15]).is_err());
        assert!(decode_wasm_amount_output(&[0; 17]).is_err());
    }

    #[test]
    fn extraction_limits_and_proof_output_are_bounded() {
        let mut block = block(vec![]);
        block.transaction_hashes = vec![hash(1); MAX_TRANSACTIONS + 1];
        let report = extract_asset_effects(&block, &[], &AssetEffectsConfig::default());
        assert!(report.effects.is_empty());
        assert!(reason(&report, UnsupportedReason::LimitExceeded));
        let mut report = ExtractionReport::default();
        for _ in 0..MAX_PROOFS + 10 {
            report.proof(None, None, UnsupportedReason::MalformedInput, "bounded");
        }
        assert_eq!(report.unsupported.len(), MAX_PROOFS);
        assert!(report.proofs_truncated);
    }

    #[test]
    fn hash_prefix_case_and_evm_display_alias_do_not_change_custom_scope() {
        let legacy = contract().with_crypto_suite(CryptoSuite::Ed25519);
        let mut nft = log(0, 7, 1, 0);
        nft.address = format!("0X{}", hex(legacy.as_bytes()).to_ascii_uppercase());
        nft.data_hex = "0x".into();
        nft.topics.push(topic(1));
        let tx = tx(1, "evm", contract(), None);
        let mut r = receipt(&tx, 0);
        r.transaction_hash = format!("0x{}", r.transaction_hash);
        r.block_hash = format!("0X{}", r.block_hash.to_ascii_uppercase());
        r.logs = vec![nft];
        r.log_count = 1;
        let report = extract_asset_effects(&block(vec![tx]), &[r], &AssetEffectsConfig::default());
        assert_eq!(report.effects.len(), 1);
        assert!(report.effects[0]
            .asset_id
            .starts_with(&format!("nft:{}:", hex(contract().as_bytes()))));
        assert_eq!(
            normalize_state_address(&hex(legacy.as_bytes())).unwrap(),
            hex(legacy.as_bytes())
        );
    }

    #[test]
    fn unknown_vm_has_explicit_unsupported_proof() {
        let tx = tx(1, "CW20", contract(), Some(wasm_input(0, owner(), 1)));
        let report = extract_asset_effects(
            &block(vec![tx.clone()]),
            &[receipt(&tx, 0)],
            &config(AssetImplementation::Nrc20WasmV2, contract()),
        );
        assert!(report.effects.is_empty());
        assert!(reason(&report, UnsupportedReason::VmMismatch));
        assert!(!report.is_complete());
        assert!(
            extract_asset_effects(&block(vec![]), &[], &AssetEffectsConfig::default())
                .is_complete()
        );
    }

    #[test]
    fn audited_fingerprints_are_full_sha256_and_bytecode_changes_fail_closed() {
        for fingerprint in [
            MOVE_FIXTURE_SHA256,
            SVM_FIXTURE_SHA256,
            WASM_FIXTURE_SHA256,
            EVM_FIXTURE_SHA256,
        ] {
            assert_eq!(decode_hex(fingerprint, 32).unwrap().len(), 32);
        }
        assert_eq!(
            code_sha256(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let mut config = AssetEffectsConfig::default();
        config
            .allow_fixture(
                &code_sha256(b"reviewed-fixture-test-bytes"),
                AssetImplementation::Nrc20WasmV2,
            )
            .unwrap();
        let mut changed = code(contract(), "wasm");
        changed.code_hex.push_str("00");
        let identity = config
            .register_deployment(
                &changed,
                &creation(contract(), "wasm", 99),
                CodeEvidence {
                    first_height: 10,
                    last_height: 100,
                    historical_code_verified: true,
                },
            )
            .unwrap();
        assert!(config
            .runtime_probe(&identity.asset_id, 20, RuntimeProbeOperation::Supply, None)
            .is_err());
        let tx = tx(1, "wasm", contract(), Some(wasm_input(0, owner(), 1)));
        assert!(reason(
            &extract_asset_effects(&block(vec![tx.clone()]), &[receipt(&tx, 0)], &config),
            UnsupportedReason::UnknownFingerprint
        ));
    }

    fn wasm_acceptance_snapshot_bytes(
        authority: Address,
        supply: u128,
        holders: &[(Address, u128)],
    ) -> Vec<u8> {
        let mut output = b"NWAL1\0".to_vec();
        output.extend_from_slice(&authority.chain_id().get().to_le_bytes());
        output.extend_from_slice(authority.as_bytes());
        output.extend_from_slice(&supply.to_le_bytes());
        output.extend_from_slice(&(holders.len() as u16).to_le_bytes());
        for (address, amount) in holders {
            output.extend_from_slice(address.as_bytes());
            output.extend_from_slice(&amount.to_le_bytes());
        }
        output
    }

    #[test]
    fn wasm_acceptance_explicit_opt_in_is_pinned_not_deployment_enrollment() {
        let mut config = AssetEffectsConfig::with_audited_fixtures();
        assert!(!config.allowlist.contains_key(WASM_ACCEPTANCE_SHA256));
        assert!(config
            .allow_fixture(&"00".repeat(32), AssetImplementation::NulsWasmAcceptanceV1)
            .is_err());
        assert!(config
            .allow_fixture(WASM_ACCEPTANCE_SHA256, AssetImplementation::Nrc20WasmV2)
            .is_err());
        config.opt_in_wasm_acceptance().unwrap();
        assert_eq!(
            config.allowlist.get(WASM_ACCEPTANCE_SHA256),
            Some(&AssetImplementation::NulsWasmAcceptanceV1)
        );
        assert!(config.registry.is_empty());
        assert!(config
            .runtime_probe(
                "vm-token:wasm:unknown",
                20,
                RuntimeProbeOperation::Supply,
                None
            )
            .is_err());
        let caps = AssetImplementation::NulsWasmAcceptanceV1.capabilities();
        assert!(caps.extractable.burn);
        assert!(caps.queries.complete_holder_snapshot);
        assert!(!caps.standard_compliance_verified);
        assert!(!caps.receipt_asset_events);
    }

    #[test]
    fn wasm_acceptance_frame_codec_preserves_full_identity_and_reserved_fields() {
        let legacy = owner().with_crypto_suite(CryptoSuite::Ed25519);
        for operation in [
            WasmAcceptanceOperation::Mint,
            WasmAcceptanceOperation::Transfer,
            WasmAcceptanceOperation::Balance,
        ] {
            let amount = if operation == WasmAcceptanceOperation::Balance {
                0
            } else {
                u128::MAX
            };
            let bytes = encode_wasm_acceptance_input(operation, Some(&legacy), amount).unwrap();
            let decoded = decode_wasm_acceptance_input(&bytes).unwrap();
            assert_eq!(bytes.len(), 95);
            assert_eq!(decoded.recipient, Some(legacy));
            assert_eq!(decoded.amount, amount);
        }
        for op in [
            WasmAcceptanceOperation::Initialize,
            WasmAcceptanceOperation::Supply,
            WasmAcceptanceOperation::Snapshot,
            WasmAcceptanceOperation::Metadata,
        ] {
            assert!(encode_wasm_acceptance_input(op, None, 0).is_ok());
            assert!(encode_wasm_acceptance_input(op, None, 1).is_err());
            assert!(encode_wasm_acceptance_input(op, Some(&legacy), 0).is_err());
        }
        assert!(encode_wasm_acceptance_input(WasmAcceptanceOperation::Burn, None, 1).is_ok());
        assert!(
            encode_wasm_acceptance_input(WasmAcceptanceOperation::Burn, Some(&legacy), 1).is_err()
        );
        assert!(
            encode_wasm_acceptance_input(WasmAcceptanceOperation::Mint, Some(&legacy), 0).is_err()
        );
        let valid =
            encode_wasm_acceptance_input(WasmAcceptanceOperation::Mint, Some(&legacy), 1).unwrap();
        for index in [7, 9, 10, 21, 75, 78] {
            let mut bad = valid.clone();
            bad[index] ^= 0x80;
            assert!(decode_wasm_acceptance_input(&bad).is_err());
        }
        for invalid in [
            vec![],
            vec![0; 89],
            valid[..94].to_vec(),
            [valid, vec![0]].concat(),
        ] {
            assert!(decode_wasm_acceptance_input(&invalid).is_err());
        }
    }

    #[test]
    fn wasm_acceptance_snapshot_rejects_duplicate_zero_overflow_deficits_and_wrong_checksum() {
        let a = address(1, AddressType::External, CryptoSuite::PqHigh);
        let b = address(2, AddressType::External, CryptoSuite::PqHigh);
        let valid = wasm_acceptance_snapshot_bytes(owner(), 7, &[(a, 3), (b, 4)]);
        let snapshot = decode_wasm_acceptance_snapshot(&valid).unwrap();
        assert_eq!(snapshot.total_supply, 7);
        assert_eq!(snapshot.holders.len(), 2);
        for invalid in [
            wasm_acceptance_snapshot_bytes(owner(), 7, &[(a, 3), (a, 4)]),
            wasm_acceptance_snapshot_bytes(owner(), 7, &[(b, 4), (a, 3)]),
            wasm_acceptance_snapshot_bytes(owner(), 0, &[(a, 0)]),
            wasm_acceptance_snapshot_bytes(owner(), u128::MAX, &[(a, u128::MAX), (b, 1)]),
            wasm_acceptance_snapshot_bytes(owner(), 8, &[(a, 7)]),
            valid[..valid.len() - 1].to_vec(),
            [valid.clone(), vec![0]].concat(),
        ] {
            assert!(decode_wasm_acceptance_snapshot(&invalid).is_err());
        }
        for index in [6, 8, 75, 79, 98 + 68] {
            let mut bad = valid.clone();
            bad[index] ^= 0x80;
            assert!(decode_wasm_acceptance_snapshot(&bad).is_err());
        }
        let mut overcount = wasm_acceptance_snapshot_bytes(owner(), 0, &[]);
        overcount[96..98].copy_from_slice(&257u16.to_le_bytes());
        assert!(decode_wasm_acceptance_snapshot(&overcount).is_err());
        assert_eq!(
            decode_wasm_acceptance_snapshot(&wasm_acceptance_snapshot_bytes(owner(), 0, &[]))
                .unwrap()
                .total_supply,
            0
        );
    }

    #[test]
    fn wasm_acceptance_metadata_is_bounded_and_exactly_custom_not_cw20() {
        let valid=br#"{"name":"Mars WASM Acceptance Token","symbol":"MAT-WASM","decimals":8,"standard":"NULSNativeFungibleWASM-u128-v1","maxHolders":256}"#;
        let metadata = decode_wasm_acceptance_metadata(valid).unwrap();
        assert_eq!(metadata.max_holders, 256);
        let mut wrong: serde_json::Value = serde_json::from_slice(valid).unwrap();
        wrong["standard"] = serde_json::json!("CW20");
        assert!(decode_wasm_acceptance_metadata(&serde_json::to_vec(&wrong).unwrap()).is_err());
        wrong["standard"] = serde_json::json!(metadata.standard);
        wrong["extra"] = serde_json::json!(true);
        assert!(decode_wasm_acceptance_metadata(&serde_json::to_vec(&wrong).unwrap()).is_err());
        assert!(decode_wasm_acceptance_metadata(&vec![b' '; 1025]).is_err());
    }

    fn svm_acceptance_code(target: Address) -> ContractCodeView {
        ContractCodeView {
            address: hex(target.as_bytes()),
            vm_type: Some("svm".into()),
            code_hex: "4e53564d3100950000009eb79f44b7000000000000009d00000000000000".into(),
        }
    }
    fn svm_creation_receipt(create: &TransactionView) -> ReceiptView {
        let mut result = receipt(create, 0);
        result.block_hash = create.block_hash.clone().unwrap();
        result.block_height = create.block_height.unwrap();
        result.contract_address = create.contract_address.clone();
        result
    }
    fn svm_acceptance_config(target: Address, original_owner: Address) -> AssetEffectsConfig {
        let mut cfg = AssetEffectsConfig::default();
        cfg.opt_in_svm_acceptance(10).unwrap();
        let mut create = creation(target, "svm", 99);
        create.inputs[0].address = hex(original_owner.as_bytes());
        cfg.register_svm_acceptance_deployment(
            &svm_acceptance_code(target),
            &create,
            &svm_creation_receipt(&create),
            CodeEvidence {
                first_height: 10,
                last_height: 100,
                historical_code_verified: true,
            },
        )
        .unwrap();
        cfg
    }
    fn svm_frame(
        operation: SvmAcceptanceOperation,
        recipient: Option<&Address>,
        amount: u128,
    ) -> Vec<u8> {
        encode_svm_acceptance_input(operation, recipient, amount, 2).unwrap()
    }
    fn svm_snapshot_bytes(
        authority: Address,
        supply: u128,
        holders: &[(Address, u128)],
    ) -> Vec<u8> {
        let mut bytes = b"NSTK2\0".to_vec();
        bytes.extend_from_slice(&authority.chain_id().get().to_le_bytes());
        bytes.extend_from_slice(authority.as_bytes());
        bytes.extend_from_slice(&supply.to_le_bytes());
        bytes.extend_from_slice(&(holders.len() as u16).to_le_bytes());
        for (address, amount) in holders {
            bytes.extend_from_slice(address.as_bytes());
            bytes.extend_from_slice(&amount.to_le_bytes());
        }
        bytes
    }

    #[test]
    fn svm_acceptance_opt_in_pins_exact_code_but_never_enrolls_deployment() {
        let mut cfg = AssetEffectsConfig::with_audited_fixtures();
        assert!(!cfg.allowlist.contains_key(SVM_ACCEPTANCE_SHA256));
        assert!(cfg.opt_in_svm_acceptance(0).is_err());
        assert!(cfg
            .allow_fixture(&"00".repeat(32), AssetImplementation::NulsSvmAcceptanceV2)
            .is_err());
        assert!(cfg
            .allow_fixture(SVM_ACCEPTANCE_SHA256, AssetImplementation::NulsSvmTokenV1)
            .is_err());
        cfg.opt_in_svm_acceptance(10).unwrap();
        assert!(cfg.registry.is_empty());
        assert!(cfg.opt_in_svm_acceptance(11).is_err());
        let create = creation(contract(), "svm", 99);
        let evidence = CodeEvidence {
            first_height: 10,
            last_height: 100,
            historical_code_verified: true,
        };
        assert!(cfg
            .register_deployment(&svm_acceptance_code(contract()), &create, evidence)
            .is_err());
        assert_eq!(
            code_sha256(&decode_hex(&svm_acceptance_code(contract()).code_hex, 30).unwrap()),
            SVM_ACCEPTANCE_SHA256
        );
        let caps = AssetImplementation::NulsSvmAcceptanceV2.capabilities();
        assert!(caps.extractable.mint && caps.extractable.transfer && caps.extractable.burn);
        assert!(caps.queries.complete_holder_snapshot);
        assert!(!caps.standard_compliance_verified && !caps.receipt_asset_events);
        assert!(caps.label.contains("not SPL"));
    }

    #[test]
    fn svm_acceptance_creation_requires_success_activation_original_address_and_history() {
        let create = creation(contract(), "svm", 99);
        let valid_receipt = svm_creation_receipt(&create);
        for mode in 0..12 {
            let mut cfg = AssetEffectsConfig::default();
            cfg.opt_in_svm_acceptance(if mode == 0 { 11 } else { 10 })
                .unwrap();
            let mut create = create.clone();
            let mut r = valid_receipt.clone();
            let mut code = svm_acceptance_code(contract());
            let mut evidence = CodeEvidence {
                first_height: 10,
                last_height: 100,
                historical_code_verified: true,
            };
            match mode {
                0 => {}
                1 => r.success = false,
                2 => r.transaction_hash = hash(98),
                3 => r.block_hash = hash(98),
                4 => r.block_height = 11,
                5 => r.contract_address = None,
                6 => {
                    r.contract_address = Some(hex(contract()
                        .with_crypto_suite(CryptoSuite::Ed25519)
                        .as_bytes()))
                }
                7 => evidence.historical_code_verified = false,
                8 => create.inputs.clear(),
                9 => code.code_hex.replace_range(10..12, "01"),
                10 => create.transaction_type = 16,
                _ => {
                    create.inputs[0].address = hex(Address::from_public_key_hash(
                        ChainId::new(1).unwrap(),
                        AddressType::External,
                        CryptoSuite::PqHigh,
                        [7; 64],
                    )
                    .as_bytes())
                }
            }
            assert!(
                cfg.register_svm_acceptance_deployment(&code, &create, &r, evidence)
                    .is_err(),
                "mode={mode}"
            );
            assert!(cfg.registry.is_empty());
        }
        let mut cfg = AssetEffectsConfig::default();
        assert!(cfg
            .register_svm_acceptance_deployment(
                &svm_acceptance_code(contract()),
                &create,
                &valid_receipt,
                CodeEvidence {
                    first_height: 10,
                    last_height: 100,
                    historical_code_verified: true
                }
            )
            .is_err());
    }

    #[test]
    fn svm_acceptance_native_serialized_receipts_extract_and_reconcile_real_operations() {
        let original_owner = owner().with_crypto_suite(CryptoSuite::Ed25519);
        let execution = contract().with_crypto_suite(CryptoSuite::Ed25519);
        let bob = address(8, AddressType::External, CryptoSuite::PqHigh);
        let cfg = svm_acceptance_config(execution, original_owner);
        let mut txs = vec![];
        let mut receipts = vec![];
        for (index, (who, op, to, amount, success)) in [
            (
                original_owner,
                SvmAcceptanceOperation::Initialize,
                None,
                0,
                true,
            ),
            (
                original_owner,
                SvmAcceptanceOperation::Mint,
                Some(original_owner),
                1000,
                true,
            ),
            (
                original_owner,
                SvmAcceptanceOperation::Transfer,
                Some(bob),
                275,
                true,
            ),
            (bob, SvmAcceptanceOperation::Burn, None, 75, true),
            (bob, SvmAcceptanceOperation::Burn, None, u128::MAX, false),
            (bob, SvmAcceptanceOperation::Supply, None, 0, true),
        ]
        .into_iter()
        .enumerate()
        {
            let mut t = tx(
                index as u8 + 1,
                "svm",
                execution,
                Some(svm_frame(op, to.as_ref(), amount)),
            );
            t.inputs[0].address = hex(who.as_bytes());
            // Actual native source projections are snake_case serde DTOs;
            // contract_input is the raw95 frame, NOT BCS account-request bytes.
            let t: TransactionView =
                serde_json::from_slice(&serde_json::to_vec(&t).unwrap()).unwrap();
            let r: ReceiptView = serde_json::from_value(serde_json::json!({
                "transaction_hash":t.hash,"block_hash":hash(20),"block_height":20,
                "transaction_index":index,"success":success,"gas_used":14000,
                "effective_gas_price":"1","contract_address":null,"log_count":0,"logs":[]
            }))
            .unwrap();
            txs.push(t);
            receipts.push(r);
        }
        let report = extract_asset_effects(&block(txs), &receipts, &cfg);
        assert!(report.is_complete(), "{:?}", report.unsupported);
        assert_eq!(report.effects.len(), 3);
        assert_eq!(
            report.effects.iter().map(|e| e.kind).collect::<Vec<_>>(),
            [
                AssetEffectKind::Mint,
                AssetEffectKind::Transfer,
                AssetEffectKind::Burn
            ]
        );
        assert_eq!(report.effects[1].from, Some(hex(original_owner.as_bytes())));
        assert_eq!(report.effects[2].from, Some(hex(bob.as_bytes())));
        assert_eq!(report.effects[2].to, None);
        let mut holders = BTreeMap::<String, u128>::new();
        let mut supply = 0u128;
        for effect in &report.effects {
            let n: u128 = effect.amount.parse().unwrap();
            if let Some(from) = &effect.from {
                let balance = holders.entry(from.clone()).or_default();
                *balance = balance.checked_sub(n).unwrap();
            }
            if let Some(to) = &effect.to {
                let balance = holders.entry(to.clone()).or_default();
                *balance = balance.checked_add(n).unwrap();
            }
            match effect.kind {
                AssetEffectKind::Mint => supply = supply.checked_add(n).unwrap(),
                AssetEffectKind::Burn => supply = supply.checked_sub(n).unwrap(),
                _ => {}
            }
        }
        assert_eq!(supply, 925);
        assert_eq!(holders.values().copied().sum::<u128>(), supply);
        let mut rows = vec![(original_owner, 725), (bob, 200)];
        rows.sort_by_key(|(a, _)| *a.as_bytes());
        let id = cfg.deployment(&hex(execution.as_bytes())).unwrap();
        assert_ne!(id.execution_address, id.published_address);
        let snapshot = cfg
            .verify_svm_acceptance_snapshot(
                &id.asset_id,
                &svm_snapshot_bytes(original_owner, supply, &rows),
            )
            .unwrap();
        assert_eq!(snapshot.holders, holders);
        assert_eq!(snapshot.total_supply, supply);
        assert_eq!(report.effects[0].asset_id, id.asset_id);
    }

    #[test]
    fn svm_acceptance_caller_checksum_chain_input_and_receipt_guards_fail_closed() {
        let legacy_owner = owner().with_crypto_suite(CryptoSuite::Ed25519);
        let cfg = svm_acceptance_config(contract(), legacy_owner);
        for mode in 0..9 {
            let mut t = tx(
                1,
                "svm",
                contract(),
                Some(svm_frame(SvmAcceptanceOperation::Mint, Some(&owner()), 5)),
            );
            t.inputs[0].address = hex(legacy_owner.as_bytes());
            let mut r = receipt(&t, 0);
            match mode {
                0 => t.inputs[0].address = hex(owner().as_bytes()), // same payload, different suite
                1 => t.inputs.clear(),
                2 => {
                    let mut input = decode_hex(t.contract_input.as_deref().unwrap(), 95).unwrap();
                    input[78] ^= 1;
                    t.contract_input = Some(hex(&input));
                }
                3 => {
                    let mut input = decode_hex(t.contract_input.as_deref().unwrap(), 95).unwrap();
                    let other = Address::from_public_key_hash(
                        ChainId::new(1).unwrap(),
                        AddressType::External,
                        CryptoSuite::PqHigh,
                        [7; 64],
                    );
                    input[7..79].copy_from_slice(other.as_bytes());
                    t.contract_input = Some(hex(&input));
                }
                4 => t.contract_input = None,
                5 => r.transaction_index = 1,
                6 => {
                    r.contract_address =
                        Some(hex(
                            address(10, AddressType::Contract, CryptoSuite::PqHigh).as_bytes()
                        ))
                }
                7 => {
                    t.contract_address = Some(hex(contract()
                        .with_crypto_suite(CryptoSuite::Ed25519)
                        .as_bytes()))
                }
                _ => {
                    t.inputs[0].address = hex(owner().as_bytes());
                    t.inputs.push(TransactionCoinView {
                        address: hex(legacy_owner.as_bytes()),
                        amount: "1".into(),
                    });
                }
            }
            let report = extract_asset_effects(&block(vec![t]), &[r], &cfg);
            assert!(report.effects.is_empty(), "mode={mode}");
            assert!(!report.is_complete(), "mode={mode}");
        }
        let t = tx(
            1,
            "svm",
            contract(),
            Some(svm_frame(SvmAcceptanceOperation::Mint, Some(&owner()), 5)),
        );
        let report = extract_asset_effects(
            &block(vec![t.clone()]),
            &[receipt(&t, 0)],
            &AssetEffectsConfig::default(),
        );
        assert!(report.effects.is_empty());
        assert!(reason(&report, UnsupportedReason::UnknownFingerprint));
    }

    #[test]
    fn svm_acceptance_frame_queries_reserved_fields_and_u128_are_exact() {
        let legacy = owner().with_crypto_suite(CryptoSuite::Ed25519);
        let valid = svm_frame(SvmAcceptanceOperation::Mint, Some(&legacy), u128::MAX);
        let decoded = decode_svm_acceptance_input(&valid, 2).unwrap();
        assert_eq!(decoded.recipient, Some(legacy));
        assert_eq!(decoded.amount, u128::MAX);
        assert!(decode_svm_acceptance_input(&valid, 1).is_err());
        for invalid in [
            vec![],
            vec![0; 95],
            valid[..94].to_vec(),
            [valid, vec![0]].concat(),
        ] {
            assert!(decode_svm_acceptance_input(&invalid, 2).is_err());
        }
        for op in [
            SvmAcceptanceOperation::Initialize,
            SvmAcceptanceOperation::Supply,
            SvmAcceptanceOperation::Snapshot,
            SvmAcceptanceOperation::Metadata,
        ] {
            assert!(encode_svm_acceptance_input(op, None, 0, 2).is_ok());
            assert!(encode_svm_acceptance_input(op, Some(&legacy), 0, 2).is_err());
            assert!(encode_svm_acceptance_input(op, None, 1, 2).is_err());
        }
        assert!(encode_svm_acceptance_input(SvmAcceptanceOperation::Burn, None, 0, 2).is_err());
        assert_eq!(
            decode_svm_acceptance_amount_output(&u128::MAX.to_le_bytes()).unwrap(),
            u128::MAX
        );
        assert!(decode_svm_acceptance_amount_output(&[0; 15]).is_err());
    }

    #[test]
    fn svm_acceptance_complete_snapshot_enforces_sorted256_conservation_and_identity() {
        let a = address(1, AddressType::External, CryptoSuite::PqHigh);
        let b = address(2, AddressType::External, CryptoSuite::PqHigh);
        let good = svm_snapshot_bytes(owner(), 7, &[(a, 3), (b, 4)]);
        for invalid in [
            svm_snapshot_bytes(owner(), 7, &[(a, 3), (a, 4)]),
            svm_snapshot_bytes(owner(), 7, &[(b, 4), (a, 3)]),
            svm_snapshot_bytes(owner(), 0, &[(a, 0)]),
            svm_snapshot_bytes(owner(), u128::MAX, &[(a, u128::MAX), (b, 1)]),
            svm_snapshot_bytes(owner(), 8, &[(a, 7)]),
            good[..good.len() - 1].to_vec(),
            [good.clone(), vec![0]].concat(),
        ] {
            assert!(decode_svm_acceptance_snapshot(&invalid).is_err());
        }
        for index in [6, 8, 79, 98 + 71] {
            let mut bad = good.clone();
            bad[index] ^= 1;
            assert!(decode_svm_acceptance_snapshot(&bad).is_err());
        }
        let mut count = svm_snapshot_bytes(owner(), 0, &[]);
        count[96..98].copy_from_slice(&257u16.to_le_bytes());
        assert!(decode_svm_acceptance_snapshot(&count).is_err());
        let rows: Vec<_> = (0..=255)
            .map(|seed| (address(seed, AddressType::External, CryptoSuite::PqHigh), 1))
            .collect();
        let full =
            decode_svm_acceptance_snapshot(&svm_snapshot_bytes(owner(), 256, &rows)).unwrap();
        assert_eq!(full.holders.len(), 256);
        let cfg = svm_acceptance_config(contract(), owner());
        let id = cfg.deployment(&hex(contract().as_bytes())).unwrap();
        assert!(cfg
            .verify_svm_acceptance_snapshot(&id.asset_id, &good)
            .is_ok());
        assert!(cfg
            .verify_svm_acceptance_snapshot(
                &id.asset_id,
                &svm_snapshot_bytes(
                    owner().with_crypto_suite(CryptoSuite::Ed25519),
                    7,
                    &[(a, 3), (b, 4)]
                )
            )
            .is_err());
    }

    #[test]
    fn svm_acceptance_private_probes_preserve_execution_caller_and_metadata_truth() {
        let execution = contract().with_crypto_suite(CryptoSuite::Ed25519);
        let original = owner().with_crypto_suite(CryptoSuite::Ed25519);
        let cfg = svm_acceptance_config(execution, original);
        let id = cfg.deployment(&hex(execution.as_bytes())).unwrap();
        for (operation, expected) in [
            (
                RuntimeProbeOperation::Supply,
                SvmAcceptanceOperation::Supply,
            ),
            (
                RuntimeProbeOperation::AccountSnapshot,
                SvmAcceptanceOperation::Snapshot,
            ),
            (
                RuntimeProbeOperation::Metadata,
                SvmAcceptanceOperation::Metadata,
            ),
        ] {
            let probe = cfg
                .runtime_probe(&id.asset_id, 20, operation, None)
                .unwrap();
            assert_eq!(probe.contract_address, hex(execution.as_bytes()));
            assert_eq!(probe.caller_address, Some(hex(original.as_bytes())));
            assert_eq!(probe.method, "nuls_v1_contractSimulate");
            assert_eq!(probe.gas_limit, 2_000_000);
            assert!(probe.state_is_latest_unanchored);
            assert_eq!(
                decode_svm_acceptance_input(&decode_hex(&probe.input_hex, 95).unwrap(), 2)
                    .unwrap()
                    .operation,
                expected
            );
        }
        assert!(cfg
            .runtime_probe(&id.asset_id, 9, RuntimeProbeOperation::Supply, None)
            .is_err());
        assert!(cfg
            .runtime_probe(&id.asset_id, 20, RuntimeProbeOperation::Balance, None)
            .is_err());
        let meta=br#"{"name":"NULS SVM V2 Acceptance Token","symbol":"MAT-SVM","decimals":8,"standard":"NULSNativeFungibleSVM-full72-u128-v2","maxHolders":256}"#;
        assert_eq!(decode_svm_acceptance_metadata(meta).unwrap().decimals, 8);
        let wrong = String::from_utf8(meta.to_vec())
            .unwrap()
            .replace("NULSNativeFungibleSVM-full72-u128-v2", "SPL Token");
        assert!(decode_svm_acceptance_metadata(wrong.as_bytes()).is_err());
        assert!(decode_svm_acceptance_metadata(&vec![b' '; 1025]).is_err());
    }

    #[test]
    fn malformed_block_membership_and_old_call_type_are_rejected() {
        let mut tx = tx(1, "wasm", contract(), Some(wasm_input(0, owner(), 1)));
        tx.transaction_type = 4;
        assert!(extract_asset_effects(
            &block(vec![tx.clone()]),
            &[receipt(&tx, 0)],
            &config(AssetImplementation::Nrc20WasmV2, contract())
        )
        .effects
        .is_empty());
        let mut block = block(vec![tx.clone()]);
        block.transaction_hashes[0] = hash(2);
        assert!(reason(
            &extract_asset_effects(&block, &[receipt(&tx, 0)], &AssetEffectsConfig::default()),
            UnsupportedReason::MalformedBlock
        ));
        block.transaction_hashes = vec![tx.hash.clone(), tx.hash];
        assert!(reason(
            &extract_asset_effects(&block, &[], &AssetEffectsConfig::default()),
            UnsupportedReason::MalformedBlock
        ));
    }
}
